"""Windows evidence collector: runner summaries and single cells become reports that qualify accepts or refuses."""

from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


collect = load("windows_collect", "tools/windows/collect.py")
qualify = load("windows_qualify_for_collect", "tools/windows/qualify.py")

REVISION = "a" * 40
OTHER = "b" * 40
CARGO = "test result: ok. {passed} passed; 0 failed; {ignored} ignored; 0 measured; 0 filtered out; finished in 1.00s"


def run_folder(root, context="ssh", revision_line=f"revision={REVISION}", suites=None, revision=REVISION):
    """A results folder the way tools/windows/run-windows-all.ps1 writes it, with the full revision line."""
    run = root / f"run-{context}"
    run.mkdir(parents=True)
    identity = f"Context={context} User=TESTHOST\\dev Elevated={context == 'task'}"
    setup = [f"{identity} OS=Arm64 Process=Arm64", REVISION[:7], f"host: {qualify.ARM}"]
    if revision_line:
        setup.append(revision_line)
    (run / "setup.log").write_text("\n".join(setup) + "\n", encoding="utf-8")
    for suite, status in (suites or {"approved-roots": "PASS", "durable-state": "NOT RUN"}).items():
        header = [f"Suite={suite} {identity}", f"revision={revision}"]
        if status == "NOT RUN":
            lines = header + ["Status=NOT RUN (see Q:\\suites\\ssh\\run-x\\setup.log)"]
        else:
            log = f"Q:\\suites\\{context}\\run-1234\\{suite}.log"
            result = [f"Exit {0 if status == 'PASS' else 101} | cargo test --locked -p nacre --test {suite.replace('-', '_')}",
                      CARGO.format(passed=4, ignored=0)]
            lines = header + [f"Log={log}", *result, f"Status={status}"]
            (run / f"{suite}.log").write_text("\n".join(header + result) + "\n", encoding="utf-8")
        (run / f"{suite}.summary.txt").write_text("\n".join(lines) + "\n", encoding="utf-8-sig")
    return run


def verdict(folder, revision=REVISION):
    report = qualify.load(folder / "report.json")
    cell = qualify.identity(report)
    try:
        qualify.check_report(folder, report, revision, cell)
        return cell, "verified"
    except qualify.Refusal as error:
        return cell, error.kind


class RunnerTest(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.out = self.root / "evidence"

    def test_runner_summaries_become_reports_qualify_checks(self):
        runs = [run_folder(self.root, context) for context in ("ssh", "task", "standard")]
        written = collect.collect_runner(runs, REVISION, self.out, "windows-arm64", qualify.ARM)
        self.assertEqual(len(written), 6)
        results = dict(verdict(folder) for folder in written)
        for context in ("ssh", "task", "standard"):
            cell = ("suite:approved-roots", "windows-arm64", qualify.ARM, context)
            self.assertIn(cell, qualify.matrix())
            self.assertEqual(results[cell], "verified")
            self.assertEqual(results[("suite:durable-state", "windows-arm64", qualify.ARM, context)], "skipped")
        report = json.loads((written[0] / "report.json").read_text())
        self.assertEqual(report["counts"], {"passed": 4, "failed": 0, "ignored": 0, "skipped": 0})
        self.assertEqual(report["revision"], REVISION)
        self.assertEqual(sorted(report["logs"]), ["approved-roots.log", "setup.log"])
        self.assertEqual(report["commands"], ["cargo test --locked -p nacre --test approved_roots"])

    def test_a_failed_suite_is_reported_failed(self):
        run = run_folder(self.root, suites={"daemon-startup": "FAIL"})
        (folder,) = collect.collect_runner([run], REVISION, self.out, "windows-arm64", qualify.ARM)
        self.assertEqual(json.loads((folder / "report.json").read_text())["status"], "fail")
        self.assertEqual(verdict(folder)[1], "failed")

    def test_a_short_missing_or_other_revision_is_refused(self):
        for line, reason in ((None, "no revision"), (f"revision={REVISION[:7]}", "short revision"),
                             (f"revision={OTHER}", "expected")):
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as scratch:
                run = run_folder(Path(scratch), revision_line=line)
                with self.assertRaisesRegex(collect.CollectError, reason):
                    collect.collect_runner([run], REVISION, Path(scratch) / "out", "windows-arm64", qualify.ARM)

    def test_never_overwrites_and_refuses_duplicate_contexts(self):
        run = run_folder(self.root)
        collect.collect_runner([run], REVISION, self.out, "windows-arm64", qualify.ARM)
        with self.assertRaisesRegex(collect.CollectError, "already exists"):
            collect.collect_runner([run], REVISION, self.out, "windows-arm64", qualify.ARM)
        other = self.root / "again"
        twin = run_folder(other)
        with self.assertRaisesRegex(collect.CollectError, "two runs"):
            collect.collect_runner([run, twin], REVISION, self.root / "fresh", "windows-arm64", qualify.ARM)

    def test_a_suite_log_missing_from_the_copy_is_refused(self):
        run = run_folder(self.root, suites={"client-interfaces": "PASS"})
        (run / "client-interfaces.log").unlink()
        with self.assertRaisesRegex(collect.CollectError, "missing"):
            collect.collect_runner([run], REVISION, self.out, "windows-arm64", qualify.ARM)

    def test_old_log_and_summary_are_each_refused(self):
        run = run_folder(self.root, suites={"approved-roots": "PASS"})
        old = run_folder(self.root / "old", suites={"approved-roots": "PASS"}, revision=OTHER)
        for name in ("approved-roots.log", "approved-roots.summary.txt"):
            with self.subTest(name=name):
                path = run / name
                current = path.read_bytes()
                path.write_bytes((old / name).read_bytes())
                with self.assertRaisesRegex(collect.CollectError, f"{name}.*expected {REVISION}"):
                    collect.collect_runner([run], REVISION, self.out, "windows-arm64", qualify.ARM)
                path.write_bytes(current)

    def test_runner_context_elevation_and_platform_must_match(self):
        run = run_folder(self.root, suites={"approved-roots": "PASS"})
        task = run_folder(self.root, "task", suites={"approved-roots": "PASS"})
        summary = run / "approved-roots.summary.txt"
        setup = run / "setup.log"
        good_summary = summary.read_text(encoding="utf-8-sig")
        good_setup = setup.read_text(encoding="utf-8")
        task_summary = (task / summary.name).read_text(encoding="utf-8-sig")
        for header, metadata, host, target, reason in (
            (task_summary, good_setup, "windows-arm64", qualify.ARM, "context"),
            (good_summary.replace("Elevated=False", "Elevated=True"), good_setup,
             "windows-arm64", qualify.ARM, "elevation"),
            (good_summary, good_setup.replace("Process=Arm64", "Process=X64"),
             "windows-arm64", qualify.ARM, "architecture"),
            (good_summary, good_setup, "windows-x64", qualify.X64, "architecture"),
            (good_summary, good_setup.replace(f"host: {qualify.ARM}", f"host: {qualify.X64}"),
             "windows-arm64", qualify.ARM, "Rust host"),
            (good_summary, good_setup, "windows-arm64", qualify.X64, "Rust host"),
        ):
            with self.subTest(reason=reason):
                summary.write_text(header, encoding="utf-8")
                setup.write_text(metadata, encoding="utf-8")
                with self.assertRaisesRegex(collect.CollectError, reason):
                    collect.collect_runner([run], REVISION, self.out, host, target)

    def test_same_revision_suite_log_from_another_context_is_refused(self):
        run = run_folder(self.root, suites={"approved-roots": "PASS"})
        task = run_folder(self.root, "task", suites={"approved-roots": "PASS"})
        (run / "approved-roots.log").write_bytes((task / "approved-roots.log").read_bytes())
        with self.assertRaisesRegex(collect.CollectError, "context or elevation"):
            collect.collect_runner([run], REVISION, self.out, "windows-arm64", qualify.ARM)

    def test_command_line_requires_a_full_revision(self):
        run = run_folder(self.root)
        with redirect_stderr(io.StringIO()) as errors:
            code = collect.main(["runner", "--run", str(run), "--revision", REVISION[:12], "--out", str(self.out)])
        self.assertEqual(code, 2)
        self.assertIn("full lowercase SHA", errors.getvalue())
        with redirect_stdout(io.StringIO()) as printed:
            code = collect.main(["runner", "--run", str(run), "--revision", REVISION, "--out", str(self.out)])
        self.assertEqual(code, 0)
        self.assertEqual(len(printed.getvalue().splitlines()), 2)


class CellTest(unittest.TestCase):
    def test_explicit_failure_cannot_be_collected_as_a_pass_with_green_cargo_totals(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            verify = root / "verify.log"
            tests = root / "windows_bundle.log"
            receipt = f"revision={REVISION} sha256={'a' * 64}"
            tests.write_text(f"{receipt}\n{CARGO.format(passed=15, ignored=0)}\n", encoding="utf-8")
            for index, failure in enumerate(("status=fail check=dashboard-ticket", "Exit -1 | verify.ps1")):
                with self.subTest(failure=failure):
                    verify.write_text(f"{receipt}\n{failure}\n", encoding="utf-8")
                    folder = collect.collect_cell("agenthub", "windows-arm64", qualify.ARM, None, REVISION,
                                                  "pass", [verify, tests], root / str(index))
                    report = qualify.load(folder / "report.json")
                    self.assertEqual(report["counts"]["failed"], 1)
                    self.assertEqual(verdict(folder)[1], "failed")

    def test_report_and_case_insensitive_log_collisions_are_refused_before_copying(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            for names in (("report.json",), ("Report.JSON",), ("Run.log", "run.log")):
                with self.subTest(names=names):
                    logs = []
                    for index, name in enumerate(names):
                        log = root / str(index) / name
                        log.parent.mkdir(exist_ok=True)
                        log.write_text(f"revision={REVISION}\nExit 0 | test\n", encoding="utf-8")
                        logs.append(log)
                    out = root / "out"
                    with self.assertRaisesRegex(collect.CollectError, "reserved|duplicate"):
                        collect.collect_cell("native-suite", "windows-arm64", qualify.ARM, None, REVISION,
                                             "pass", logs, out)
                    self.assertFalse(out.exists())

    def test_agenthub_refuses_mismatched_or_missing_artifact_digests(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            verify = root / "verify.log"
            tests = root / "windows_bundle.log"
            digest = "a" * 64
            verify.write_text(f"revision={REVISION} sha256={digest}\nstatus=pass check=size\n", encoding="utf-8")
            for label, recorded in (("different", f" sha256={'b' * 64}"), ("absent", "")):
                with self.subTest(label=label):
                    tests.write_text(f"revision={REVISION}{recorded}\n{CARGO.format(passed=15, ignored=0)}\n",
                                     encoding="utf-8")
                    folder = collect.collect_cell("agenthub", "windows-arm64", qualify.ARM, None, REVISION, "pass",
                                                  [verify, tests], root / label)
                    self.assertEqual(verdict(folder)[1], "artifact-mismatch")

    def test_agenthub_cell_from_verify_and_test_logs(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            verify = root / "verify.log"
            receipt = f"revision={REVISION} sha256={'a' * 64}"
            verify.write_text(f"{receipt}\nstatus=pass check=size detail=108573552\n"
                              "status=pass check=mcp\n", encoding="utf-8")
            tests = root / "windows_bundle.log"
            tests.write_text(f"{receipt}\n{CARGO.format(passed=15, ignored=0)}\n", encoding="utf-8")
            folder = collect.collect_cell("agenthub", "windows-arm64", qualify.ARM, None, REVISION, "pass",
                                          [verify, tests], root / "out")
            report = json.loads((folder / "report.json").read_text())
            self.assertEqual(report["counts"]["passed"], 15)
            self.assertEqual(verdict(folder), (("agenthub", "windows-arm64", qualify.ARM, None), "verified"))
            # verify.ps1 without -Data prints "status=not run", which qualify refuses as skipped.
            verify.write_text(f"{receipt}\nstatus=pass check=size\nstatus=not run check=lifecycle\n",
                              encoding="utf-8")
            folder = collect.collect_cell("agenthub", "windows-arm64", qualify.ARM, None, REVISION, "pass",
                                          [verify, tests], root / "again")
            self.assertEqual(verdict(folder)[1], "skipped")


if __name__ == "__main__":
    unittest.main()
