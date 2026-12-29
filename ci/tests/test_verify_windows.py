"""Regression cases for Windows CI evidence and workspace inventory."""

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import re
import runpy
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

verify = runpy.run_path(str(Path(__file__).resolve().parents[1] / "verify-windows.py"))
cross_listings = runpy.run_path(str(Path(__file__).with_name("cross-platform-test-listings.py")))
BUILD_FINISHED = '{"reason":"build-finished","success":true}\n'


def result_summary(passed, ignored=0, filtered=0):
    return (f"test result: ok. {passed} passed; 0 failed; {ignored} ignored; "
            f"0 measured; {filtered} filtered out; finished in 0.01s\n")


def cargo_harness(package, name, mode, cases, *, kind="test", filtered=0, stdout="", target=None):
    profile = f"{target}/debug/deps/" if target else ""
    executable = f"C:/build (fixture)/{profile}{name}.exe"
    artifact = dict(reason="compiler-artifact", package_id=f"{package}@0.0.1",
                    target=dict(kind=[kind], name=name), profile=dict(test=True),
                    executable=executable)
    header = f"{json.dumps(artifact)}\n     Running tests/{name}.rs ({executable})\n"
    if mode == "tests":
        rows = [f"test {test} ... {status}\n" for test, status in cases]
        ignored = sum(status == "ignored" for _, status in cases)
        return header + "".join(rows) + stdout + result_summary(len(cases) - ignored, ignored, filtered)
    rows = [f"{test}: test\n" for test, status in cases if mode == "test-list" or status == "ignored"]
    return header + "".join(rows) + f"{len(rows)} tests, 0 benchmarks\n"


def cargo_complete(mode, text):
    return text + verify["RUST_COMPLETION"] + mode + "\n"


def cargo_doctests(package, harness, mode):
    artifact = dict(reason="compiler-artifact", package_id=f"{package}@0.0.1",
                    target=dict(kind=["lib"], name=harness), profile=dict(test=False), executable=None)
    summary = "running 0 tests\n" + result_summary(0) if mode == "tests" else "0 tests, 0 benchmarks\n"
    return f"{json.dumps(artifact)}\n   Doc-tests {harness}\n{summary}"


def selected_header(cargo_args, test_args, harness, target=None):
    executable = (f'D:\\build (fixture)\\{target}\\debug\\deps\\integration.exe'
                  if target else 'target/debug/deps/integration-123')
    command = f"cargo test --locked --target {target} {cargo_args} -- {test_args}\n" if target else ""
    return command + f"     Running {harness} ({executable})\n\n"


def named_run(passed, ignored=(), *, filtered=0):
    count = len(passed) + len(ignored)
    noun = "test" if count == 1 else "tests"
    return (f"running {count} {noun}\n"
            + "".join(f"test {name} ... ok\n" for name in passed)
            + "".join(f"test {name} ... ignored, requires fixture\n" for name in ignored)
            + "\nsuccesses:\n\n" + result_summary(len(passed), len(ignored), filtered))


def loader_fixture(directory, target):
    arch = "x64" if target.startswith("x86_64") else "arm64"
    machine = verify["MACHINES"][target]
    addons_root = "C:/checkout/sidecar/node_modules"
    for pid, runtime, exe in (
        (41, "Bare", f"{addons_root}/bare-runtime-win32-{arch}/bin/bare.exe"),
        (42, "Node", "C:/tools/node.exe"),
    ):
        prefix = directory / f"{runtime.lower()}-loader"
        addons = sorted(f"{addons_root}/{path}" for path in verify["addon_paths"](arch, runtime))
        report = dict(runtime=runtime, arch=arch, pid=pid, executable=exe, addons=addons)
        terminal = verify["BARE_RESULT"] + "\n" if runtime == "Bare" else ""
        Path(f"{prefix}-output.log").write_text(json.dumps(report) + "\n" + terminal, encoding="utf-8")
        Path(f"{prefix}-error.log").write_text("", encoding="utf-8")
        images = [dict(path=path, machine=machine, import_count=1,
                       imports=[["iat", "kernel32.dll", "Example", 4096, exe]])
                  for path in [exe, *addons]]
        verify["write_json"](prefix.with_suffix(".json"),
                             dict(runtime=runtime, pid=pid, image_count=len(images), images=images))


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.write("rust-doctests.json", "[]\n")
        capture = redirect_stdout(io.StringIO())
        capture.__enter__()
        self.addCleanup(capture.__exit__, None, None, None)

    def write(self, name, content):
        path = self.directory / name
        path.write_text(content, encoding="utf-8")
        return path

    def test_native_cell_reports_missing_fixtures_even_when_cargo_fails_before_completion(self):
        check = verify["check_receipt"]
        result = dict(kind="native", revision="fixture-revision", steps={"tests": 101})
        for log in ("tests.log", "host-crash-child.log", "store-crash-child.log", "remote-pipe.log"):
            for message, variable in verify["FIXTURE_PANICS"].items():
                with self.subTest(log=log, message=message):
                    path = self.write(log, f"thread 'case' (42) panicked at crates\\test.rs:44:9:\n"
                                      f"{message}\ntest result: FAILED.\n")
                    with self.assertRaisesRegex(ValueError, "missing or invalid Windows fixture " + variable):
                        check(self.directory, result, result["revision"], ("tests",))
                    path.unlink()
        thread = "powercut_guest_driver"
        source, sites = verify["fixture_unwrap_sites"](thread)
        ((line, column),) = sites.keys()
        path = self.write("host-crash-child.log", f"thread '{thread}' panicked at {source}:{line}:{column}:\n"
                          "called `Option::unwrap()` on a `None` value\n")
        with self.assertRaisesRegex(ValueError, "NACRE_TEST_CRASH_ROOT"):
            check(self.directory, result, result["revision"], ("tests",))
        path.unlink()
        self.write("tests.log", "test result: FAILED.\n")
        with self.assertRaisesRegex(ValueError, "tests = 101"):
            check(self.directory, result, result["revision"], ("tests",))
        verify["check_native_fixture_panics"]("NACRE_TEST_FILE_ROOT=D:/files", Path("tests.log"))

    def test_crash_child_fixture_diagnostics_match_the_source_and_panic(self):
        check = verify["check_native_fixture_panics"]
        log = Path("crash.log")
        option = "called `Option::unwrap()` on a `None` value"
        result = "called `Result::unwrap()` on an `Err` value: "
        parse_error = result + "ParseIntError { kind: InvalidDigit }"
        for thread in verify["FIXTURE_UNWRAPS"]:
            source, sites = verify["fixture_unwrap_sites"](thread)
            path = "D:\\checkout\\" + source.replace("/", "\\")
            for (line, column), (variable, expected, problem) in sites.items():
                with self.subTest(thread=thread, variable=variable, problem=problem):
                    message = next(msg for msg in (option, result + "NotPresent", parse_error)
                                   if re.fullmatch(expected, msg))
                    header = f"thread '{thread}' (42) panicked at {path}:{line}:{column}:\n"
                    with self.assertRaisesRegex(ValueError, f"{problem} Windows fixture {variable}"):
                        check(header + message + "\n", log)
                    for changed in (
                        header + message + " followed by unrelated text\n",
                        header + "fixture regression at the same line\n",
                        header.replace(f":{line}:{column}", f":{line}:{column + 1}") + message,
                        header.replace(f":{line}:{column}", ":873:68") + message,
                        header.replace("crates\\", "other-crates\\") + message,
                    ):
                        with self.assertRaisesRegex(ValueError, "unexpected Windows crash child panic"):
                            check(changed, log)

    def test_native_fixture_receipt_requires_verified_paths_and_distinct_sids(self):
        check = verify["check_fixture_receipt"]
        target = next(iter(verify["MACHINES"]))
        values = {name: "D:/fixtures/" + name for name in verify["WINDOWS_FIXTURES"]}
        values.update(NACRE_TEST_FILE_OTHER_ROOT="E:/other", NACRE_TEST_QUOTA_ROOT="E:/quota",
                      NACRE_TEST_FILE_UNSUPPORTED_ROOT="F:/")
        receipt = dict(revision="revision", target=target, owner_sid="S-1-5-21-2-3-4-1001",
                       observer_sid="S-1-5-21-2-3-4-1002", variables=values)
        with self.assertRaisesRegex(ValueError, "missing fixtures.json"):
            check(self.directory, "revision", target)
        records = "\n".join(f"{key}={value}" for key, value in values.items()) + "\n"
        terminal = "Windows fixture checks passed\n"
        self.write("fixture-setup.log", records + terminal)
        self.write("fixtures.json", json.dumps(receipt))
        check(self.directory, "revision", target)
        with self.assertRaisesRegex(ValueError, "revision and target"):
            check(self.directory, "stale", target)
        receipt["observer_sid"] = receipt["owner_sid"]
        self.write("fixtures.json", json.dumps(receipt))
        with self.assertRaisesRegex(ValueError, "distinct"):
            check(self.directory, "revision", target)
        receipt["observer_sid"] = "S-1-5-21-2-3-4-1002"
        self.write("fixtures.json", json.dumps(receipt))
        self.write("fixture-setup.log", records)
        with self.assertRaisesRegex(ValueError, "terminal fixture check"):
            check(self.directory, "revision", target)
        del values["NACRE_TEST_FILE_ROOT"]
        self.write("fixtures.json", json.dumps(receipt))
        with self.assertRaisesRegex(ValueError, "NACRE_TEST_FILE_ROOT"):
            check(self.directory, "revision", target)

    def test_remote_pipe_is_the_only_workspace_filter_and_needs_its_own_receipt(self):
        cases = verify["FOCUSED_NATIVE"]
        remote = cases["remote-pipe"]
        for mode in verify["RUST_CAPTURES"]:
            harnesses = []
            for name, (package, kind, harness, case) in cases.items():
                deferred = name == "remote-pipe" and mode == "tests"
                rows = [("local_probe", "ok")] if deferred else [(case, "ok")]
                if name == "remote-pipe" and not deferred:
                    rows.insert(0, ("local_probe", "ok"))
                for child in (verify["HOST_CRASH_CHILD"], verify["STORE_CRASH_CHILD"]):
                    if child[:3] == (package, kind, harness):
                        rows.append((child[-1], "ignored"))
                harnesses.append(cargo_harness(package, harness, mode, rows, kind=kind, filtered=int(deferred)))
            self.write(f"{mode}.log", cargo_complete(mode, BUILD_FINISHED + "".join(harnesses)))

        for name, (package, kind, harness, case) in cases.items():
            if name != "remote-pipe":
                log = cargo_harness(package, harness, "tests", [(case, "ok")], kind=kind, filtered=3)
                self.write(f"{name}.log", cargo_complete(name, BUILD_FINISHED + log))
        self.write("result.json", json.dumps({"steps": {"remote-pipe": 1}}))
        self.assertEqual(verify["rust_results"](self.directory, native=True, allow_open_remote=True)[remote], "open")
        with self.assertRaisesRegex(OSError, "remote-pipe.log"):
            verify["rust_results"](self.directory, native=True)

        package, kind, harness, case = remote
        log = cargo_harness(package, harness, "tests", [(case, "ok")], kind=kind, filtered=1)
        self.write("remote-pipe.log", cargo_complete("remote-pipe", BUILD_FINISHED + log))
        with self.assertRaisesRegex(ValueError, "remote control and denials"):
            verify["rust_results"](self.directory, native=True)
        outcome = ("same-SID remote control/API/sidecar opens: expected success/access denied/access denied, "
                   "observed [0, 5, 5]\n")
        log = cargo_harness(package, harness, "tests", [(case, "ok")], kind=kind, filtered=1, stdout=outcome)
        self.write("remote-pipe.log", cargo_complete("remote-pipe", BUILD_FINISHED + log))
        self.assertEqual(verify["rust_results"](self.directory, native=True)[remote], "ok")
        tests = self.directory / "tests.log"
        tests.write_text(tests.read_text().replace("1 filtered out", "2 filtered out"))
        with self.assertRaisesRegex(ValueError, "summary expected"):
            verify["rust_results"](self.directory, native=True)

    def test_cold_evidence_requires_same_revision_cut_and_acknowledgement(self):
        target = next(iter(verify["MACHINES"]))
        header = f"revision=revision target={target}\n"
        check = verify["cold_evidence"]
        ledger = "LEDGER ACK example 2\nLEDGER CUT example Acknowledged 1\nLEDGER VERIFIED example 2\n"
        check(self.write("ledger-cold-power.log", header + ledger), "revision", target)
        with self.assertRaisesRegex(ValueError, "acknowledgement"):
            check(self.write("ledger-cold-power.log", header + ledger.replace("VERIFIED example 2", "VERIFIED example 1")),
                  "revision", target)
        archive = ("ARCHIVE TRIAL install ack\nARCHIVE ACK source height=1\nARCHIVE ACK target height=2\n"
               "ARCHIVE CUT acknowledged target\nARCHIVE VERIFIED acknowledgement=target\n")
        check(self.write("archive-cold-power.log", header + archive), "revision", target)
        with self.assertRaisesRegex(ValueError, "matching prepare, cut or verification"):
            check(self.write("archive-cold-power.log", header + archive.replace("ARCHIVE CUT", "ARCHIVE WAIT")), "revision", target)

    def test_cold_evidence_rejects_missing_or_out_of_order_records(self):
        target = next(iter(verify["MACHINES"]))
        header = f"revision=revision target={target}\n"
        install = ("ARCHIVE TRIAL install ack\nARCHIVE ACK source height=1\nARCHIVE ACK target height=2\n"
                   "ARCHIVE CUT acknowledged target\nARCHIVE VERIFIED acknowledgement=target\n")
        for name, records, error in (
            ("ledger", "LEDGER CUT fixture Acknowledged 1\nLEDGER VERIFIED fixture 0\n", "acknowledgement"),
            ("archive", install + "ARCHIVE TRIAL rollback 2", "rollback 2"),
            ("archive", install + "ARCHIVE TRIAL rollback 2\nARCHIVE ACK source height=2\n"
             "ARCHIVE VERIFIED acknowledgement=source\nARCHIVE CUT step 2 (flush)\n", "rollback 2"),
        ):
            with self.subTest(records=records), self.assertRaisesRegex(ValueError, error):
                verify["cold_evidence"](self.write(f"{name}-cold-power.log", header + records), "revision", target)

    def integration_fixture(self, target=None):
        ignored = sorted(verify["INTEGRATION_TESTS"])
        ordinary = sorted(verify["WINDOWS_INTEGRATION_TESTS"]) if target else []

        def header(args):
            return selected_header("-p nacre-p2p --test integration", args, "tests/integration.rs", target)

        for filename, names, flags in (
            ("p2p-list.log", ignored + ordinary, "--list"),
            ("p2p-ignored-list.log", ignored, "--ignored --list"),
        ):
            self.write(filename, header(flags) + "".join(f"{name}: test\n" for name in names)
                       + f"\n{len(names)} tests, 0 benchmarks\n")
        serial = "--test-threads=1 --show-output"
        if target:
            self.write("p2p-ordinary.log", header(serial) + named_run(ordinary, ignored))
        return self.write("p2p-integration.log", header("--ignored " + serial)
                          + named_run(ignored, filtered=len(ordinary)))

    def test_incomplete_integration_and_trailing_diagnostics(self):
        path = self.integration_fixture()
        output = path.read_text()
        case = "test local_publish_deliver_home_router_off ... ok\n"
        summary = result_summary(11)
        for text, diagnostic in (
            (output.replace(case, ""), "named test outcomes: missing"),
            (output.replace(case, "test local_publish_deliver ... ok\n"), "local_publish_deliver"),
            (output.replace(case, "test local_publish_deliver_home_router_off ... ignored\n"), "named test outcomes"),
            (output.replace(summary, ""), "expected one final success summary"),
            (output, None),
            (output + case, "unexpected"),
            (output + summary, "expected one final success summary"),
            (output + "FAILED\n", "Rust test run failed"),
            (output + "error: test failed, to rerun pass\n", "Rust test run failed"),
            (output + "error: trailing I/O failure\n", "Cargo error diagnostic"),
            (output + "test result: FAILED. 7 passed; 1 failed;\n", "Rust test run failed"),
            (output + "skipped: runtime unavailable\n", "runtime skip: skipped: runtime unavailable"),
            (output + "bind skipped: unavailable\n", "runtime skip"),
        ):
            with self.subTest(diagnostic=diagnostic):
                path.write_text(text, encoding="utf-8")
                if diagnostic:
                    with self.assertRaisesRegex(ValueError, diagnostic):
                        verify["integration"](path)
                else:
                    verify["integration"](path)

    def test_integration_checks_paired_listings_filters_and_native_target(self):
        for target in verify["MACHINES"]:
            with self.subTest(target=target):
                path = self.integration_fixture(target)
                verify["integration"](path, target)
                other = next(machine for machine in verify["MACHINES"] if machine != target)
                for wrong_target in (None, other):
                    with self.assertRaisesRegex(ValueError, "expected Cargo command"):
                        verify["integration"](path, wrong_target)
                for filename, before, after, diagnostic in (
                    ("p2p-list.log", "windows::win_sidecar_clock_and_domain_hex: test\n", "", "integration listing"),
                    ("p2p-ignored-list.log", "11 tests, 0 benchmarks", "0 tests, 0 benchmarks", "final listing"),
                    ("p2p-ignored-list.log", "11 tests, 0 benchmarks",
                     "unexpected: benchmark\n11 tests, 0 benchmarks", "unexpected"),
                    ("p2p-ignored-list.log", " --ignored --list", " --list", "expected Cargo command"),
                    ("p2p-ordinary.log", "0 filtered out", "4 filtered out", "final success summary"),
                    ("p2p-integration.log", "4 filtered out", "0 filtered out", "final success summary"),
                ):
                    source = self.directory / filename
                    original = source.read_text()
                    source.write_text(original.replace(before, after), encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, diagnostic):
                        verify["integration"](path, target)
                    source.write_text(original, encoding="utf-8")

    def test_fixture_manifest_covers_native_p2p_and_the_round_trip_wallet_transfer(self):
        manifest = verify["ROOT"] / "tools/windows/fixtures/suites.psd1"
        source = manifest.read_text(encoding="utf-8")
        integration = re.search(
            r"Package = 'nacre-p2p'; Target = 'integration';[^\n]*\n\s*Expected = @\(([^)]*)\)", source)
        self.assertIsNotNone(integration)
        names = re.findall(r"'([^']+)'", integration[1])
        self.assertEqual(len(names), 15)
        self.assertEqual(set(names), verify["INTEGRATION_TESTS"] | verify["WINDOWS_INTEGRATION_TESTS"])
        wallet = re.search(r"wallet_file_exchange = @\{.*?Exchange = @\((.*?)\n\s*\)", source, re.S)
        self.assertIsNotNone(wallet)
        entries = [re.findall(r"'([^']+)'", row) for row in wallet[1].splitlines() if row.strip()]
        self.assertEqual(entries, [["Unix", "write"], ["Unix", "Windows", "unix.nbe"],
                                   ["Windows", "exchange"], ["Windows", "Unix", "windows.nbe"], ["Unix", "read"]])

    def test_native_named_cli_and_supervisor_steps_require_their_selected_test(self):
        target = next(iter(verify["MACHINES"]))
        for phase, (package, harness, case) in verify["NATIVE_NAMED_TESTS"].items():
            features = " --features fixture-verifier" if phase == "fixture-verifier" else ""
            selection = f"--test {harness}" if harness else "--lib"
            name = case if harness else f"supervisor::windows::tests::{case}"
            heading = f"tests/{harness}.rs" if harness else "unittests src/lib.rs"
            header = selected_header(f"-p {package}{features} {selection}",
                                     f"{name} --exact --test-threads=1 --show-output", heading, target)
            self.write(f"{phase}.log", header + named_run([name], filtered=12))
        verify["native_named_tests"](self.directory, target)
        path = self.directory / "daemon-cli.log"
        output = path.read_text()
        for observed, diagnostic in (
            (output.replace("--exact", "--ignored"), "expected Cargo command"),
            (output.replace("tests/cli.rs", "tests/integration.rs"), "tests/cli.rs harness"),
            (output.replace(" ... ok\n", " ... ignored\n"), "named test outcomes"),
            (output.split("running 1 test")[0] + named_run([]), "named test outcomes"),
        ):
            path.write_text(observed, encoding="utf-8")
            with self.assertRaisesRegex(ValueError, diagnostic):
                verify["native_named_tests"](self.directory, target)

    def test_daemon_steps_are_required_by_platform(self):
        cases = verify["DAEMON_TESTS"]
        extra = verify["MACOS_DAEMON_TESTS"]
        for case in cases + extra:
            if case in extra and case == extra[0]:
                verify["daemon_tests"](self.directory, "ubuntu-24.04")
                with self.assertRaisesRegex(OSError, case):
                    verify["daemon_tests"](self.directory, "macos-15")
            header = selected_header("", "", "unittests src/main.rs")
            name = f"local::daemon::tests::{case}"
            self.write(f"{case.split('::')[-1]}.log", header + named_run([name], filtered=9))
        verify["daemon_tests"](self.directory, "macos-15")
        with self.assertRaisesRegex(ValueError, "belongs on macOS"):
            verify["daemon_tests"](self.directory, "ubuntu-24.04")
        with self.assertRaisesRegex(ValueError, "must name a Unix runner"):
            verify["daemon_tests"](self.directory, "windows-2025")

    def test_sidecar_requires_exact_release_markers(self):
        markers = (
            "Bare managed channel leave handles rejected promises and respects the flush option",
            "Bare home router options passed for both constructors",
            "mixed simultaneous opens peers 32; close peers 31; reconnect peers 32",
        )
        output = "".join(f"{marker}\n" * count for marker, count in verify["SIDECAR_MARKERS"].items())
        verify["sidecar_tests"](self.write("sidecar.log", output))
        for marker in markers:
            for replacement in ("", f"{marker} (stale)\n", f"{marker}\n{marker}\n"):
                with self.subTest(marker=marker, replacement=replacement):
                    log = self.write("sidecar.log", output.replace(f"{marker}\n", replacement))
                    with self.assertRaisesRegex(ValueError, "sidecar marker"):
                        verify["sidecar_tests"](log)

    def test_cargo_summary_counts_catch_rows_missing_from_both_logs(self):
        cases = [(f"case_{index}", "ok") for index in range(6)]
        for size in (4, 5, 6, 7):
            with self.subTest(size=size):
                for mode in ("test-list", "ignored-list", "tests"):
                    text = cargo_harness("nacre-codec", "addresses", mode, cases)
                    for name, _ in cases[size:]:
                        text = text.replace(f"{name}: test\n", "").replace(f"test {name} ... ok\n", "")
                    if size == 7 and mode != "ignored-list":
                        extra = "extra: test" if mode == "test-list" else "test extra ... ok"
                        lines = text.splitlines()
                        lines.insert(-1, extra)
                        text = "\n".join(lines) + "\n"
                    self.write(mode + ".log", cargo_complete(mode, BUILD_FINISHED + text))
                if size == 6:
                    self.assertEqual(len(verify["rust_results"](self.directory)), size)
                else:
                    with self.assertRaisesRegex(ValueError, "summary expected"):
                        verify["rust_results"](self.directory)

    def test_cargo_requires_final_events_and_each_harness_summary(self):
        for mode in ("test-list", "ignored-list", "tests"):
            self.write(mode + ".log", cargo_complete(mode, BUILD_FINISHED +
                       cargo_harness("nacre-codec", "addresses", mode, [("one", "ok")])))
        path = self.directory / "tests.log"
        complete = verify["rust_capture"](self.directory, "tests") + "\n"
        for content, diagnostic in (
            ("\n".join(complete.splitlines()[:-1]) + "\n", "incomplete Cargo harness"),
            (complete.replace(BUILD_FINISHED, ""), "expected one Cargo build-finished"),
            (complete + BUILD_FINISHED, "observed 2"),
            (complete.replace("true", "false", 1), "unsuccessful Cargo build-finished"),
            (complete + "FAILED\n", "Rust test run failed"),
            (complete + "error: test failed, to rerun pass\n", "Rust test run failed"),
            *((complete + f"running {count} tests\n", "unexpected start") for count in (0, 1, 2)),
        ):
            with self.subTest(diagnostic=diagnostic):
                path.write_text(cargo_complete("tests", content))
                with self.assertRaisesRegex(ValueError, diagnostic):
                    verify["rust_results"](self.directory)

    def test_child_stdout_cannot_satisfy_or_duplicate_its_parent_execution(self):
        case = "supervisor::tests::first_reader_preserves_descriptor_pressure_and_recovers"
        for mode in ("test-list", "ignored-list"):
            listing = cargo_harness("nacre-p2p", "nacre_p2p", mode, [(case, "ok")], kind="lib")
            self.write(f"{mode}.log", cargo_complete(mode, BUILD_FINISHED + listing))
        child = (f"\nrunning 1 test\nfree=0 first-reader errno=24\nfree=2 reader acquired\ntest {case} ... ok\n\n"
                 + result_summary(1, filtered=52))
        captured = f"\nsuccesses:\n\n---- {case} stdout ----\n{child}\nsuccesses:\n    {case}\n\n"
        run = cargo_harness("nacre-p2p", "nacre_p2p", "tests", [(case, "ok")], kind="lib", stdout=captured)
        path = self.write("tests.log", cargo_complete("tests", BUILD_FINISHED + run))
        self.assertEqual(list(verify["rust_results"](self.directory).values()), ["ok"])
        for content, diagnostic in (
            (run.replace(captured, child), "unexpected start"),
            (run.replace(child, child.replace(f"test {case}", "test unrelated")), "successful subprocess"),
            (run.replace(child, child.replace(" ... ok\n", " ... FAILED\nok\n")), "successful subprocess"),
            (run.replace(child, child + child), "successful subprocess"),
            (run.replace(child, child.replace("1 passed", "0 passed")), "successful subprocess"),
            (run.replace(f"test {case} ... ok\n", "", 1), "unexpected stdout"),
        ):
            with self.subTest(diagnostic=diagnostic):
                path.write_text(cargo_complete("tests", BUILD_FINISHED + content), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, diagnostic):
                    verify["rust_results"](self.directory)

        log = Path("named.log")
        verify["named_test_result"](log, (f"running 1 test\ntest {case} ... ok\n" + captured
                                          + result_summary(1)).splitlines(), (case,))

    def test_doctests_required_even_if_all_three_captures_agree(self):
        self.write("rust-doctests.json", '[["nacre-codec","doc","nacre_codec"]]\n')
        for missing in range(4):
            for index, mode in enumerate(verify["RUST_CAPTURES"]):
                text = BUILD_FINISHED + cargo_harness("nacre-codec", "addresses", mode, [("one", "ok")])
                if index >= missing:
                    text += cargo_doctests("nacre-codec", "nacre_codec", mode)
                self.write(mode + ".log", cargo_complete(mode, text))
            with self.subTest(missing=missing):
                if missing:
                    diagnostic = "Cargo listing harnesses differ" if missing == 1 else "Cargo listings doctest harnesses"
                    with self.assertRaisesRegex(ValueError, diagnostic):
                        verify["rust_results"](self.directory)
                else:
                    verify["rust_results"](self.directory)
        complete = verify["RUST_COMPLETION"] + "tests\n"
        for tail in ("", complete * 2):
            self.write("tests.log", text + tail)
            with self.assertRaisesRegex(ValueError, "terminal Cargo completion"):
                verify["rust_results"](self.directory)

    def test_compile_fail_doctest_stdout_uses_the_listed_name(self):
        case = "crates/nacre-store/src/patch.rs - patch::Release (line 29)"
        self.write("rust-doctests.json", '[["nacre-store","doc","nacre_store"]]\n')
        for mode, body in (
            ("test-list", f"{case}: test\n1 test, 0 benchmarks\n"),
            ("ignored-list", "0 tests, 0 benchmarks\n"),
            ("tests", f"running 1 test\ntest {case} - compile fail ... ok\n"
                      f"\nsuccesses:\n\n---- {case} stdout ----\nerror[E0308]: mismatched types\n"
                      f"\nsuccesses:\n    {case}\n\n" + result_summary(1)),
        ):
            harness = cargo_doctests("nacre-store", "nacre_store", "test-list")
            capture = BUILD_FINISHED + harness.replace("0 tests, 0 benchmarks\n", body)
            self.write(f"{mode}.log", cargo_complete(mode, capture))
        self.assertEqual(list(verify["rust_results"](self.directory).values()), ["ok"])

    def test_sidecar_fixtures_require_exact_identities_and_one_terminal_completion(self):
        identity = ("win_bare_file_identity lstat dev=bigint ino=bigint fstat dev=bigint ino=bigint\n"
                    "win_bare_file_identity path matches handle expected=true observed=true\n")
        complete = "Bare sidecar fixture tests passed\n"
        for text in (identity, identity.replace("bigint", "number") + complete,
                     identity + complete + "Uncaught FileError: fixture\n", identity + complete * 2):
            with self.assertRaisesRegex(ValueError, "exact Windows file identities"):
                verify["sidecar_fixtures"](self.write("sidecar-fixtures.log", text))
        verify["sidecar_fixtures"](self.write("sidecar-fixtures.log", identity + complete))

    def test_bare_requires_one_clean_terminal_runtime_marker_in_both_captures(self):
        marker = verify["BARE_RESULT"] + "\n"
        prefix = "".join(f"runtime boundary {index}\n" for index in range(18))
        full = prefix + marker
        phase = self.write("bare-runtime.log", full)
        capture = self.write("bare-runtime-output.log", full)
        verify["bare_runtime"](phase, capture)
        for path in (phase, capture):
            for text, diagnostic in (
                ("", "expected one terminal runtime floor success marker"),
                (marker, "expected 19 runtime lines, observed 1"),
                (prefix, "expected one terminal runtime floor success marker"),
                (full + marker, "expected one terminal runtime floor success marker"),
                ("\n" + full, "expected 19 runtime lines, observed 20"),
                (full + "FAILED\n", "Bare runtime failed or skipped"),
                (full + "Uncaught FileError: fixture\n", "Bare runtime failed or skipped"),
                (prefix + "skipped: fixture\n" + marker, "runtime skip: skipped: fixture"),
                (full.replace("boundary 0", "different boundary"), "Bare runtime phase and output captures differ"),
            ):
                with self.subTest(path=path.name, diagnostic=diagnostic):
                    path.write_text(text)
                    with self.assertRaisesRegex(ValueError, diagnostic):
                        verify["bare_runtime"](phase, capture)
            path.write_text(full)

    def test_alias_outcomes_must_come_from_passing_named_test(self):
        key = verify["STORE_ALIAS_TEST"]
        rows = verify["STORE_ALIAS_OUTCOMES"]
        header = f"---- {key[-1]} stdout ----\n"
        for outcomes in ((), rows[:1], rows, rows + rows[:1]):
            path = self.write("tests.log", header + "".join(line + "(fixture)\n" for line in outcomes))
            if outcomes == rows:
                verify["store_alias_outcomes"](path, {key: "ok"})
                with self.assertRaisesRegex(ValueError, "passing store alias test"):
                    verify["store_alias_outcomes"](path, {})
            else:
                with self.assertRaisesRegex(ValueError, "outcome"):
                    verify["store_alias_outcomes"](path, {key: "ok"})

    def test_loader_requires_both_processes_and_resolved_imports(self):
        for target in verify["MACHINES"]:
            loader_fixture(self.directory, target)
            verify["sidecar_loader"](self.directory, target)
            report = self.directory / "bare-loader-output.log"
            original_report = report.read_text()
            report.write_text(original_report.splitlines()[0] + "\n" + original_report)
            with self.assertRaisesRegex(ValueError, "expected one process report, observed 2"):
                verify["sidecar_loader"](self.directory, target)
            report.write_text(original_report)
            record = self.directory / "bare-loader.json"
            original = record.read_text()
            missing = json.loads(original)
            missing["images"] = [image for image in missing["images"]
                                 if not image["path"].endswith("/bare-buffer.bare")]
            missing["image_count"] = len(missing["images"])
            record.write_text(json.dumps(missing))
            with self.assertRaisesRegex(ValueError, "missing loaded addon paths.*bare-buffer"):
                verify["sidecar_loader"](self.directory, target)
            unresolved = json.loads(original)
            unresolved["images"][0]["imports"].clear()
            record.write_text(json.dumps(unresolved))
            with self.assertRaisesRegex(ValueError, "incomplete resolved imports"):
                verify["sidecar_loader"](self.directory, target)
            record.write_text(original)
            (self.directory / "node-loader.json").unlink()
            with self.assertRaises(FileNotFoundError):
                verify["sidecar_loader"](self.directory, target)

    def test_loader_resolves_delay_exports_and_forwarded_ordinals(self):
        resolve_export = runpy.run_path(str(Path(__file__).with_name("audit-sidecar-loader.py")))["resolve_export"]
        bare = Path("bare.exe")
        system = Path("KERNELBASE.dll")
        images = {
            bare: SimpleNamespace(exports={"native": None, "ordinal": "kernelbase.#7",
                                           "cycle": "bare.exe.cycle"}),
            system: SimpleNamespace(exports={"#7": None, "forwarded": "bare.exe.native"}),
        }
        self.assertEqual(resolve_export(images, "bare.exe", "native"), bare)
        self.assertEqual(resolve_export(images, "BARE.exe", "ordinal"), system)
        self.assertEqual(resolve_export(images, "kernelbase.dll", "forwarded"), bare)
        with self.assertRaisesRegex(ValueError, "missing export #8"):
            resolve_export(images, "kernelbase.dll", "#8")
        with self.assertRaisesRegex(ValueError, "forwarder cycle"):
            resolve_export(images, "bare.exe", "cycle")

    def test_python_matches_counts_verbose_rows_and_outcomes(self):
        rows = ("test_a (module.Case.test_a) ... ok\n"
                "test_b (module.Case.test_b)\nDescription of the second test. ... ok\n")
        for count in (1, 2, 3):
            with self.subTest(count=count):
                path = self.write("python.log", f"{rows}\nRan {count} tests in 0.01s\n\nOK\n")
                if count == 2:
                    verify["python_tests"](path)
                else:
                    with self.assertRaisesRegex(ValueError, "verbose outcomes"):
                        verify["python_tests"](path)
        for status in ("FAIL", "ERROR", "skipped 'fixture'"):
            with self.subTest(status=status), self.assertRaisesRegex(ValueError, "verbose outcomes"):
                output = rows.replace(" ... ok\n", f" ... {status}\n", 1)
                verify["python_tests"](self.write("python.log", output + "\nRan 2 tests in 0.02s\n\nOK\n"))
        for summary in ("", "Ran 2 tests in 0.01s\n\nOK\n" * 2):
            with self.subTest(summary=summary), self.assertRaises(ValueError):
                verify["python_tests"](self.write("python.log", rows + summary))

    def test_compiler_selection_checks_both_languages_and_generator(self):
        cache_id = "aws-lc-sys-18abad/out/build/CMakeCache.txt"
        cache = self.directory / cache_id
        cache.parent.mkdir(parents=True)
        compiler = "C:/Program Files/LLVM/bin/clang-cl.exe"
        configured = cache.parent / "CMakeFiles/4.2.0"
        configured.mkdir(parents=True)
        output = self.directory / "aws-lc-cmake.log"
        selection = f"AWS-LC selected compiler: {compiler}\n"
        self.write("toolchain.log", selection)

        def settings(c=compiler, cxx=compiler, generator="Ninja"):
            cache.write_text(f"CMAKE_GENERATOR:INTERNAL={generator}\n")
            for language, path in (("C", c), ("CXX", cxx)):
                (configured / f"CMake{language}Compiler.cmake").write_text(
                    f'set(CMAKE_{language}_COMPILER "{path}")\n')

        for key, wrong in (("c", "C:/old/clang-cl.exe"), ("cxx", "C:/old/clang-cl.exe"),
                           ("generator", "Visual Studio 17 2022")):
            with self.subTest(key=key):
                settings(**{key: wrong})
                with self.assertRaisesRegex(ValueError, "expected"):
                    verify["aws_lc_cmake"](self.directory, compiler, output)
        settings()
        verify["aws_lc_cmake"](self.directory, compiler, output)
        verify["check_aws_lc_receipt"](self.directory, "toolchain.log")
        for count in (0, 2):
            with self.subTest(selected=count), self.assertRaisesRegex(ValueError, "one selected AWS-LC compiler"):
                self.write("toolchain.log", selection * count)
                verify["check_aws_lc_receipt"](self.directory, "toolchain.log")
        self.write("toolchain.log", selection)
        receipt = json.loads(output.read_text())
        receipt[cache_id]["c"] = "C:/old/clang-cl.exe"
        self.write(output.name, json.dumps(receipt))
        with self.assertRaisesRegex(ValueError, "observed 'C:/old/clang-cl.exe'"):
            verify["check_aws_lc_receipt"](self.directory, "toolchain.log")
        config = configured / "CMakeCCompiler.cmake"
        config_text = config.read_text()
        config.unlink()
        with self.assertRaisesRegex(ValueError, "configured C compiler, observed 0"):
            verify["aws_lc_cmake"](self.directory, compiler, output)
        config.write_text(config_text)
        duplicate = configured.with_name("4.2.1")
        duplicate.mkdir()
        (duplicate / config.name).write_text(config_text)
        with self.assertRaisesRegex(ValueError, "configured C compiler, observed 2"):
            verify["aws_lc_cmake"](self.directory, compiler, output)

    def test_prefixed_cmake_environment_is_refused_before_selection(self):
        for target in verify["MACHINES"]:
            for key in ("CMAKE", "CMAKE_TOOLCHAIN_FILE", "CMAKE_GENERATOR", "CMAKE_BUILDER"):
                for suffix in ("", "_" + target.replace("-", "_"), "_" + target):
                    name = f"AWS_LC_SYS_{key}{suffix}"
                    with self.subTest(name=name), self.assertRaisesRegex(ValueError, name):
                        verify["check_compiler_env"]({name: "other"})
        verify["check_compiler_env"]({"CC": "clang-cl"})

    def test_cross_inventory_uses_the_hashed_host_rlib_after_a_cache_hit(self):
        deps = self.directory / "debug/deps"
        deps.mkdir(parents=True)
        root_rlib = self.write("debug/libnacre_host.rlib", "earlier features")
        host_rlib = self.write("debug/deps/libnacre_host-123abc.rlib", "dev features")
        windows_rlib = self.write("debug/deps/libwindows_sys-123abc.rlib", "dev features")
        records = [
            {"reason": "compiler-artifact", "target": {"name": "nacre_host"},
             "filenames": [str(root_rlib), str(host_rlib.with_suffix(".rmeta"))]},
            {"reason": "compiler-artifact", "target": {"name": "windows_sys"},
             "filenames": [str(windows_rlib)]},
        ]
        with patch("subprocess.check_output", return_value="\n".join(map(json.dumps, records))):
            libraries = cross_listings["cargo_libraries"]([], "x86_64-pc-windows-msvc", True)
        self.assertEqual(libraries, {"nacre_host": host_rlib.resolve(), "windows_sys": windows_rlib.resolve()})

    def test_split_windows_root_must_not_contain_unix_receipts(self):
        unix = self.directory / "unix"
        unix.mkdir()
        windows = self.directory / "windows"
        windows.mkdir()
        runner, target = next(iter(verify["UNIX"].items()))
        unix_receipt = dict(kind="unix", runner=runner, target=target, revision="revision", steps={"tests": 1})
        self.write("windows/result.json", json.dumps(unix_receipt))
        with self.assertRaisesRegex(ValueError, "Unix receipts belong under --unix-results"):
            verify["verify_results"](windows, unix, "revision")


if __name__ == "__main__":
    unittest.main()
