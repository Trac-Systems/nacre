"""Windows release evidence: one fault per refusal in otherwise complete passing evidence."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("windows_qualify", ROOT / "tools/windows/qualify.py")
qualify = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(qualify)

REVISION = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True,
                          check=True).stdout.strip()
OTHER = "0" * 40
CARGO = "test result: ok. {passed} passed; 0 failed; {ignored} ignored; 0 measured; 0 filtered out; finished in 0.01s"
ARM_CUDA = ("cuda", "windows-arm64", qualify.ARM, None)
ARM_SUITE = ("native-suite", "windows-arm64", qualify.ARM, None)
ROOTS_SSH = ("suite:approved-roots", "windows-arm64", qualify.ARM, "ssh")
X64_SUITE = ("native-suite", "windows-x64", qualify.X64, None)
SMOKE = ("emulated-smoke", "windows-arm64", qualify.X64, None)


def folder_name(cell):
    return "-".join(part for part in cell if part).replace(":", "_")


def write_report(root, cell, *, name=None, revision=REVISION, log_revision=None, passed=3, ignored=0,
                 extra_log="", **fields):
    """Write one report and its log the way a collector would, then return its folder."""
    folder = root / (name or folder_name(cell))
    folder.mkdir(parents=True)
    log_revision = revision if log_revision is None else log_revision
    lines = [f"revision={log_revision} host={cell[1]} target={cell[2]}"] if log_revision else []
    lines += [CARGO.format(passed=passed, ignored=ignored)]
    data = ("\n".join(lines) + "\n" + extra_log).encode()
    (folder / "run.log").write_bytes(data)
    report = dict(schema=qualify.SCHEMA, revision=revision, evidence=cell[0], host=cell[1], target=cell[2],
                  status="pass", counts=dict(passed=passed, failed=0, ignored=ignored, skipped=0),
                  logs={"run.log": hashlib.sha256(data).hexdigest()}, commands=["cargo test --locked"])
    if cell[0] == "agenthub" and log_revision:
        receipt = f"revision={log_revision} target={cell[2]} sha256={'a' * 64}\n".encode()
        logs = {"run.log": receipt + data, "verify.log": receipt + b"status=pass check=size\n"}
        for filename, contents in logs.items():
            (folder / filename).write_bytes(contents)
            report["logs"][filename] = hashlib.sha256(contents).hexdigest()
    if cell[3]:
        report["context"] = cell[3]
    report.update(fields)
    (folder / "report.json").write_text(json.dumps(report), encoding="utf-8")
    return folder


def edit_report(folder, **fields):
    path = folder / "report.json"
    report = json.loads(path.read_text(encoding="utf-8"))
    report.update(fields)
    path.write_text(json.dumps(report), encoding="utf-8")


def required():
    return [cell for cell, gap in qualify.matrix().items() if not gap]


class Qualify(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.evidence = Path(self.temp.name) / "ci-results"
        self.folders = {cell: write_report(self.evidence, cell) for cell in required()}

    def run_main(self, *extra):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = qualify.main(["--revision", REVISION, "--evidence", str(self.evidence), *extra])
            except SystemExit as error:
                code = error.code
        return code, out.getvalue(), err.getvalue()

    def record(self):
        return qualify.qualify(self.evidence, REVISION)

    def row(self, record, cell):
        evidence, host, target, context = cell
        rows = [row for row in record["cells"] if (row["evidence"], row["host"], row["target"],
                                                   row.get("context")) == cell]
        self.assertEqual(len(rows), 1)
        return rows[0]

    def assert_open(self, cell, status, kind):
        record = self.record()
        self.assertEqual(record["verdict"], "OPEN")
        row = self.row(record, cell)
        self.assertEqual(row["status"], status, row)
        self.assertTrue(row["reason"].startswith(f"{kind}:"), row)
        if status != "absent":
            self.assertIn(kind, [entry["kind"] for entry in record["refused"]])
        return record

    def test_matrix_covers_the_plan_and_marks_only_native_intel_amd_as_the_gap(self):
        cells = qualify.matrix()
        gaps = {cell for cell, gap in cells.items() if gap}
        self.assertTrue(gaps)
        self.assertEqual({(cell[1], cell[2]) for cell in gaps}, {("windows-x64", qualify.X64)})
        self.assertTrue(all(gap == qualify.GAP_REASON for gap in cells.values() if gap))
        needed = {ARM_SUITE, ARM_CUDA, SMOKE, ROOTS_SSH, ("cuda", "linux", qualify.LINUX, None),
                  ("unix", "macos", qualify.MAC, None), ("unix", "linux", qualify.LINUX, None),
                  ("agenthub", "windows-arm64", qualify.ARM, None),
                  ("power-cut:ledger", "windows-arm64", qualify.ARM, None),
                  ("power-cut:archive", "windows-arm64", qualify.ARM, None),
                  ("collision", "windows-arm64", qualify.ARM, None),
                  ("fixture-comparison", "windows-arm64", qualify.ARM, None),
                  ("cpu-comparison", "windows-arm64", qualify.ARM, None)}
        needed |= {("cross", host, target, None) for host in ("macos", "linux") for target in qualify.NATIVE.values()}
        needed |= {(f"suite:{suite}", "windows-arm64", qualify.ARM, None)
                   for suite in qualify.SUITES if suite not in qualify.CONTEXT_SUITES}
        needed |= {(f"suite:{suite}", "windows-arm64", qualify.ARM, context)
                   for suite in qualify.CONTEXT_SUITES for context in qualify.CONTEXTS}
        self.assertEqual(set(required()), needed)
        # ARM64 CUDA stays required: only native Intel/AMD Windows is accepted.
        self.assertIsNone(cells[ARM_CUDA])

    def test_complete_folder_qualifies_and_lists_every_accepted_gap(self):
        record_path = Path(self.temp.name) / "qualification.json"
        code, out, err = self.run_main("--record", str(record_path))
        self.assertEqual(code, 0, out + err)
        record = json.loads(record_path.read_text(encoding="utf-8"))
        self.assertEqual(record["verdict"], "QUALIFIED")
        self.assertEqual(record["refused"], [])
        gaps = [row for row in record["cells"] if row["status"] == "accepted-gap"]
        self.assertEqual(len(gaps), sum(1 for gap in qualify.matrix().values() if gap))
        self.assertTrue(all(row["host"] == "windows-x64" and row["reason"] == qualify.GAP_REASON for row in gaps))
        self.assertEqual(record["totals"], {"accepted-gap": len(gaps), "verified": len(required())})
        self.assertIn(json.dumps(dict(evidence="native-suite", host="windows-x64", reason=qualify.GAP_REASON,
                                      status="accepted-gap", target=qualify.X64), sort_keys=True), out)
        last = out.splitlines()[-1]
        self.assertTrue(last.startswith(f"QUALIFIED {REVISION}:"), last)
        self.assertIn(f"Accepted gap, not verified: {len(gaps)} native Intel/AMD Windows cells", last)
        # The record is never overwritten.
        code, _, err = self.run_main("--record", str(record_path))
        self.assertEqual(code, 2)
        self.assertIn("already exists", err)

    def test_absent_cell_is_open(self):
        shutil.rmtree(self.folders[ARM_CUDA])
        code, out, _ = self.run_main()
        self.assertEqual(code, 1)
        self.assertTrue(out.splitlines()[-1].startswith("OPEN "))
        self.assert_open(ARM_CUDA, "absent", "absent")

    def test_absent_context_is_open(self):
        shutil.rmtree(self.folders[ROOTS_SSH])
        self.assert_open(ROOTS_SSH, "absent", "absent")

    def test_empty_or_missing_folder_is_open(self):
        shutil.rmtree(self.evidence)
        record = self.record()
        self.assertEqual(record["verdict"], "OPEN")
        self.assertIn("absent", [entry["kind"] for entry in record["refused"]])
        self.evidence.mkdir()
        record = self.record()
        self.assertEqual(record["verdict"], "OPEN")
        self.assertEqual(record["totals"]["absent"], len(required()))

    def test_duplicate_reports_refuse_the_cell(self):
        write_report(self.evidence, ARM_SUITE, name="again/native")
        record = self.assert_open(ARM_SUITE, "refused", "duplicate")
        self.assertEqual(sum(entry["kind"] == "duplicate" for entry in record["refused"]), 2)

    def test_stale_copy_beside_a_current_report_is_a_duplicate(self):
        write_report(self.evidence, ARM_SUITE, name="yesterday", revision=OTHER)
        self.assert_open(ARM_SUITE, "refused", "duplicate")

    def test_report_from_another_revision_is_stale(self):
        edit_report(self.folders[ARM_SUITE], revision=OTHER)
        self.assert_open(ARM_SUITE, "refused", "stale")

    def test_log_from_another_revision_is_stale(self):
        shutil.rmtree(self.folders[ARM_SUITE])
        write_report(self.evidence, ARM_SUITE, log_revision=OTHER)
        self.assert_open(ARM_SUITE, "refused", "stale")

    def test_log_mixing_revisions_is_stale(self):
        shutil.rmtree(self.folders[ARM_SUITE])
        write_report(self.evidence, ARM_SUITE, extra_log=f"revision={OTHER}\n")
        self.assert_open(ARM_SUITE, "refused", "stale")

    def test_log_without_a_revision_is_stale(self):
        shutil.rmtree(self.folders[ARM_SUITE])
        write_report(self.evidence, ARM_SUITE, log_revision="")
        self.assert_open(ARM_SUITE, "refused", "stale")

    def test_skipped_status_is_refused(self):
        edit_report(self.folders[ARM_CUDA], status="skipped")
        self.assert_open(ARM_CUDA, "refused", "skipped")

    def test_skipped_count_is_refused(self):
        edit_report(self.folders[ROOTS_SSH], counts=dict(passed=3, failed=0, ignored=0, skipped=1))
        self.assert_open(ROOTS_SSH, "refused", "skipped")

    def test_multiline_json_skip_is_refused(self):
        shutil.rmtree(self.folders[ARM_SUITE])
        for value in ("false", "true", "1"):
            with self.subTest(value=value):
                folder = write_report(self.evidence, ARM_SUITE, extra_log=f'{{\n  "skipped":\n    {value}\n}}\n')
                if value == "false":
                    self.assertEqual(self.record()["verdict"], "QUALIFIED")
                else:
                    self.assert_open(ARM_SUITE, "refused", "skipped")
                shutil.rmtree(folder)

    def test_explicit_failures_override_green_agenthub_report_and_cargo_totals(self):
        cell = ("agenthub", "windows-arm64", qualify.ARM, None)
        for failure in ("status=fail check=dashboard-ticket", "Exit 101 | verify.ps1"):
            with self.subTest(failure=failure):
                shutil.rmtree(self.folders[cell])
                write_report(self.evidence, cell, extra_log=f"{failure}\n")
                self.assert_open(cell, "failed", "failed")

    @unittest.skipUnless(hasattr(sys, "set_int_max_str_digits"), "Python has no JSON integer digit limit")
    def test_oversized_json_integer_yields_open_record(self):
        path = self.folders[ARM_SUITE] / "report.json"
        path.write_text(path.read_text(encoding="utf-8").replace('"passed": 3', '"passed": ' + "1" * 4301),
                        encoding="utf-8")
        limit = sys.get_int_max_str_digits()
        self.addCleanup(sys.set_int_max_str_digits, limit)
        sys.set_int_max_str_digits(4300)
        record_path = Path(self.temp.name) / "qualification.json"
        code, out, err = self.run_main("--record", str(record_path))
        self.assertEqual(code, 1, out + err)
        record = json.loads(record_path.read_text(encoding="utf-8"))
        self.assertEqual(record["verdict"], "OPEN")
        self.assertEqual([entry["kind"] for entry in record["refused"]], ["malformed"])

    def test_nothing_passed_is_refused_as_skipped(self):
        shutil.rmtree(self.folders[ARM_SUITE])
        write_report(self.evidence, ARM_SUITE, passed=0)
        self.assert_open(ARM_SUITE, "refused", "skipped")

    def test_ignored_device_case_is_refused_as_skipped(self):
        shutil.rmtree(self.folders[ARM_CUDA])
        write_report(self.evidence, ARM_CUDA, ignored=1)
        self.assert_open(ARM_CUDA, "refused", "skipped")

    def test_ignored_suite_cases_are_allowed_when_cargo_agrees(self):
        shutil.rmtree(self.folders[ROOTS_SSH])
        write_report(self.evidence, ROOTS_SSH, passed=12, ignored=1)
        record = self.record()
        self.assertEqual(record["verdict"], "QUALIFIED")
        self.assertEqual(self.row(record, ROOTS_SSH)["counts"], dict(passed=12, failed=0, ignored=1, skipped=0))

    def test_skip_records_in_logs_are_refused(self):
        for line in ("skipped: missing-msvc-sdk", "Status=SKIPPED", "Status=NOT RUN (see setup.log)", '{"test": "cuda", "skipped": true}',
                     "test_dll (test_windows_work.Case.test_dll) ... skipped 'no DLL'", "OK (skipped=2)"):
            with self.subTest(line=line):
                cross = ("cross", "linux", qualify.ARM, None)
                shutil.rmtree(self.folders[cross])
                self.folders[cross] = write_report(self.evidence, cross, extra_log=line + "\n")
                self.assert_open(cross, "refused", "skipped")

    def test_failed_report_keeps_the_release_open(self):
        edit_report(self.folders[ARM_SUITE], status="fail", counts=dict(passed=2, failed=1, ignored=0, skipped=0))
        self.assert_open(ARM_SUITE, "failed", "failed")

    def test_pass_with_failures_is_malformed(self):
        edit_report(self.folders[ARM_SUITE], counts=dict(passed=3, failed=1, ignored=0, skipped=0))
        self.assert_open(ARM_SUITE, "refused", "malformed")

    def test_counts_must_match_cargo_results(self):
        edit_report(self.folders[ARM_SUITE], counts=dict(passed=4, failed=0, ignored=0, skipped=0))
        self.assert_open(ARM_SUITE, "refused", "malformed")

    def test_changed_missing_and_escaping_logs_are_refused(self):
        folder = self.folders[ARM_SUITE]
        (folder / "run.log").write_bytes((folder / "run.log").read_bytes() + b"edited\n")
        self.assert_open(ARM_SUITE, "refused", "changed-log")
        (folder / "run.log").unlink()
        self.assert_open(ARM_SUITE, "refused", "missing-log")
        edit_report(folder, logs={"../outside.log": "0" * 64})
        self.assert_open(ARM_SUITE, "refused", "malformed")
        edit_report(folder, logs={})
        self.assert_open(ARM_SUITE, "refused", "malformed")

    def test_emulated_run_cannot_claim_a_native_cell(self):
        write_report(self.evidence, ("native-suite", "windows-arm64", qualify.X64, None), name="emulated-as-native")
        record = self.record()
        self.assertEqual(record["verdict"], "OPEN")
        self.assertEqual([entry["kind"] for entry in record["refused"]], ["unknown-cell"])

    def test_unknown_or_missing_context_is_refused(self):
        write_report(self.evidence, ("suite:approved-roots", "windows-arm64", qualify.ARM, "admin"), name="admin")
        write_report(self.evidence, ("suite:host-measurement", "windows-arm64", qualify.ARM, "ssh"), name="measurement-ssh")
        write_report(self.evidence, ("suite:durable-state", "windows-arm64", qualify.ARM, None), name="state-none")
        record = self.record()
        self.assertEqual(record["verdict"], "OPEN")
        self.assertEqual([entry["kind"] for entry in record["refused"]], ["unknown-cell"] * 3)

    def test_malformed_reports_are_refused(self):
        cases = {
            "schema": lambda folder: edit_report(folder, schema="nacre.windows.report/0"),
            "extra": lambda folder: edit_report(folder, green=True),
            "duplicate-key": lambda folder: (folder / "report.json").write_text(
                (folder / "report.json").read_text(encoding="utf-8")[:-1] + ', "status": "pass"}', encoding="utf-8"),
            "not-json": lambda folder: (folder / "report.json").write_text("{", encoding="utf-8"),
        }
        for name, damage in cases.items():
            with self.subTest(case=name):
                folder = write_report(self.evidence, ARM_SUITE, name=f"bad-{name}")
                damage(folder)
                record = self.record()
                self.assertEqual(record["verdict"], "OPEN")
                self.assertIn("malformed", [entry["kind"] for entry in record["refused"]])
                shutil.rmtree(folder)

    def test_gap_cell_evidence_is_checked_not_ignored(self):
        folder = write_report(self.evidence, X64_SUITE)
        record = self.record()
        self.assertEqual(record["verdict"], "QUALIFIED")
        self.assertEqual(self.row(record, X64_SUITE)["status"], "verified")
        edit_report(folder, revision=OTHER)
        self.assert_open(X64_SUITE, "refused", "stale")

    def test_revision_must_be_a_full_commit(self):
        for revision in (REVISION[:7], REVISION.upper(), "f" * 40):
            with self.subTest(revision=revision):
                err = io.StringIO()
                with redirect_stderr(err), self.assertRaises(SystemExit) as raised:
                    qualify.main(["--revision", revision, "--evidence", str(self.evidence)])
                self.assertEqual(raised.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
