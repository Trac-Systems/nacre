"""Collected Windows and Unix receipts, with one fault per rejection case."""

from collections import defaultdict
from contextlib import ExitStack, contextmanager, redirect_stdout
import io
import json
import runpy
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

from test_verify_windows import (
    BUILD_FINISHED,
    cargo_complete,
    cargo_doctests,
    cargo_harness,
    loader_fixture,
    named_run,
    result_summary,
    selected_header,
    verify,
)

ROOT = Path(__file__).resolve().parents[2]
REVISION = verify["git"]("rev-parse", "HEAD").decode().strip()
WINDOWS = ("native", "windows-2025", "x86_64-pc-windows-msvc")
WINDOWS_ARM = ("native", "windows-11-arm", "aarch64-pc-windows-msvc")
LINUX_ARM = ("unix", "ubuntu-24.04-arm", "aarch64-unknown-linux-gnu")
MACOS = ("unix", "macos-15", "aarch64-apple-darwin")
FULL_SUMMARY = "Verified 2 native, 4 cross (0 skipped), and 3 Unix receipts. 0 external."
DOC = ("nacre-codec", "doc", "nacre_codec")
DISCOVERY = "discovered_cases_cover_enabled_operations_and_aliases"
PYTHON_ROWS = "test_one (fixture.Case.test_one) ... ok\ntest_two (fixture.Case.test_two) ... ok\n"


def revision_blob(source):
    return verify["git"]("cat-file", "blob", f"{REVISION}:{source}")


def declared_operations():
    # Read the declarations from the revision used to build the receipts.
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "interface_inventory.py"
        path.write_bytes(revision_blob("reference/py/tests/interface_inventory.py"))
        return [row.name for row in runpy.run_path(str(path))["OPERATIONS"]]


def recorded_routes():
    # Both platforms register the owners of the production route record (spec 13 §2).
    routes = revision_blob("crates/nacre/tests/ops_matrix/production_routes.tsv").decode("utf-8")
    return {line.split("\t")[0] for line in routes.splitlines()}


def sidecar_output(counts):
    return "".join((marker + "\n") * count for marker, count in counts.items())


def addon_image(machine, symbol):
    # The tables live in the header area, so their RVAs are also file offsets.
    pe, optional = 0x40, 0x58
    exports, imports, delay = 0x180, 0x1C0, 0x200
    image = bytearray(0x380)

    def put(form, offset, *values):
        struct.pack_into("<" + form, image, offset, *values)

    put("2s", 0, b"MZ")
    put("I", 0x3C, pe)
    put("4sH", pe, b"PE\0\0", machine)
    put("H", pe + 20, 112 + 14 * 8)
    put("H", optional, 0x20B)
    put("I", optional + 60, len(image))
    put("I", optional + 108, 14)
    put("II", optional + 112, exports, 0x40)
    put("II", optional + 120, imports, 40)
    put("II", optional + 112 + 13 * 8, delay, 64)

    put("6I", exports + 16, 1, 1, 1, 0x240, 0x244, 0x248)
    put("IIH", 0x240, 0x360, 0x250, 0)
    put(f"{len(symbol) + 1}s", 0x250, symbol.encode("ascii"))

    put("5I", imports, 0x280, 0, 0, 0x2A0, 0x310)
    put("Q", 0x280, 0x2B0)
    put("13s", 0x2A0, b"kernel32.dll")
    put("H13s", 0x2B0, 0, b"GetLastError")
    put("8I", delay, 1, 0x2A0, 0, 0x318, 0x2D0, 0, 0, 0)
    put("Q", 0x2D0, (1 << 63) | 7)
    return bytes(image)


def rust_logs(folder, rows, native, target):
    groups = defaultdict(list)
    for (package, kind, harness, case), ignored in sorted(rows.items()):
        groups[package, kind, harness].append((case, "ignored" if ignored else "ok"))
    for mode in verify["RUST_CAPTURES"]:
        output = [BUILD_FINISHED]
        for (package, kind, harness), cases in groups.items():
            remote = native and (package, kind, harness) == verify["REMOTE_PIPE"][:3] and mode == "tests"
            if remote:
                cases = [(case, status) for case, status in cases if case != verify["REMOTE_PIPE"][-1]]
            stdout = ""
            if native and mode == "tests" and (package, kind, harness) == verify["STORE_ALIAS_TEST"][:3]:
                stdout = f'\nsuccesses:\n\n---- {verify["STORE_ALIAS_TEST"][-1]} stdout ----\n'
                stdout += "".join(outcome + "(fixture)\n" for outcome in verify["STORE_ALIAS_OUTCOMES"])
            if not native and mode == "tests" and harness == "interface":
                stdout = f"\nsuccesses:\n\n---- {DISCOVERY} stdout ----\n"
                for operation, names in verify["JOB_CASES"].items():
                    outcomes = ", ".join(f"{name} [passed]" for name in names)
                    stdout += f"operation {operation}: {outcomes}\n"
                stdout += f"\nsuccesses:\n    {DISCOVERY}\n\n"
            output.append(cargo_harness(package, harness, mode, cases, kind=kind, filtered=int(remote),
                                        stdout=stdout, target=target if native else None))
        if native:
            for harness in ("interface", "fixture_driver"):
                output.append(cargo_harness("nacre", harness, mode, [], target=target))
        output.append(cargo_doctests(DOC[0], DOC[2], mode))
        (folder / f"{mode}.log").write_text(cargo_complete(mode, "".join(output)), encoding="utf-8")
    verify["write_json"](folder / "rust-doctests.json", [DOC])
    verify["rust_evidence"](folder, need_store_aliases=native, target=target)


def native_logs(folder, target):
    for phase, (package, kind, harness, case) in verify["FOCUSED_NATIVE"].items():
        outcome = ""
        if phase == "remote-pipe":
            outcome = ("same-SID remote control/API/sidecar opens: expected success/access denied/access denied, "
                       "observed [0, 5, 5]\n")
        output = cargo_harness(package, harness, "tests", [(case, "ok")], kind=kind, stdout=outcome, target=target)
        command = subprocess.list2cmdline(verify["cargo_command"](phase, target)) + "\n"
        (folder / f"{phase}.log").write_text(
            cargo_complete(phase, command + BUILD_FINISHED + output), encoding="utf-8")

    values = {name: "C:/fixtures/" + name for name in sorted(verify["WINDOWS_FIXTURES"])}
    values.update(NACRE_TEST_FILE_OTHER_ROOT="D:/other", NACRE_TEST_QUOTA_ROOT="D:/quota",
                  NACRE_TEST_FILE_UNSUPPORTED_ROOT="E:/")
    verify["write_json"](folder / "fixtures.json", dict(
        revision=REVISION, target=target, variables=values,
        owner_sid="S-1-5-21-2-3-4-1001", observer_sid="S-1-5-21-2-3-4-1002",
    ))
    setup = "".join(f"{key}={value}\n" for key, value in values.items())
    logs = {
        "fixture-setup": setup + "Windows fixture checks passed\n",
        "fixture-cleanup": "Windows fixtures removed and cleanup verified\n",
        "ledger-cold-power-evidence": "LEDGER ACK fixture 2\nLEDGER CUT fixture Acknowledged 1\nLEDGER VERIFIED fixture 2\n",
        "archive-cold-power-evidence": ("ARCHIVE TRIAL install ack\nARCHIVE ACK source height=1\nARCHIVE ACK target height=2\n"
                                   "ARCHIVE CUT acknowledged target\nARCHIVE VERIFIED acknowledgement=target\n"),
        "sidecar-fixtures-output": ("win_bare_file_identity lstat dev=bigint ino=bigint fstat dev=bigint ino=bigint\n"
                       "win_bare_file_identity path matches handle expected=true observed=true\n"
                       "Bare sidecar fixture tests passed\n"),
    }
    for gate in ("ledger", "archive"):
        name = f"{gate}-cold-power-evidence"
        logs[name] = f"revision={REVISION} target={target}\n" + logs[name]
    bare = "".join(f"runtime boundary {index}\n" for index in range(18)) + verify["BARE_RESULT"] + "\n"
    ordinary = sorted(verify["WINDOWS_INTEGRATION_TESTS"])
    ignored = sorted(verify["INTEGRATION_TESTS"])
    serial = "--test-threads=1 --show-output"

    def p2p_header(args):
        return selected_header("-p nacre-p2p --test integration", args, "tests/integration.rs", target)

    for phase, args, names in (
        ("p2p-list", "--list", ordinary + ignored),
        ("p2p-ignored-list", "--ignored --list", ignored),
    ):
        logs[phase] = (p2p_header(args) + "".join(f"{name}: test\n" for name in names)
                       + f"\n{len(names)} tests, 0 benchmarks\n")
    logs["p2p-ordinary"] = p2p_header(serial) + named_run(ordinary, ignored)
    integration = p2p_header("--ignored " + serial) + named_run(ignored, filtered=len(ordinary))
    for phase, (package, harness, case) in verify["NATIVE_NAMED_TESTS"].items():
        features = " --features fixture-verifier" if phase == "fixture-verifier" else ""
        selection = f"--test {harness}" if harness else "--lib"
        name = case if harness else f"supervisor::windows::tests::{case}"
        heading = f"tests/{harness}.rs" if harness else "unittests src/lib.rs"
        logs[phase] = selected_header(f"-p {package}{features} {selection}", f"{name} --exact {serial}",
                                      heading, target) + named_run([name], filtered=3)
    for names, output in (
        (("bare-runtime", "bare-runtime-output"), bare),
        (("sidecar-tests", "sidecar-output"), sidecar_output(verify["SIDECAR_MARKERS"])),
        (("p2p-integration", "integration-output"), integration),
        (("python-tests", "python-output"), PYTHON_ROWS + "\nRan 2 tests in 0.01s\n\nOK\n"),
    ):
        logs.update(dict.fromkeys(names, output))
    arch = "x64" if target.startswith("x86_64") else "arm64"
    machine = verify["MACHINES"][target]
    logs["build"] = f"nacre.exe: COFF machine 0x{machine:04X}\n"
    logs["randomx-dll"] = f"nacre_randomx.dll: COFF machine 0x{machine:04X}\n"
    logs["sidecar-machines"] = "".join(
        f"{Path(path).name}: COFF machine 0x{machine:04X}\n  {path}\n"
        for path in sorted(verify["installed_addon_paths"](arch))
    )
    for name, output in logs.items():
        (folder / f"{name}.log").write_text(output, encoding="utf-8")
    loader_fixture(folder, target)
    helpers = folder / "audit-helpers"
    helpers.mkdir()
    for source in ("ci/verify-windows.py", "ci/tests/audit-sidecar-loader.py", "ci/windows.ps1",
                   "ci/windows-fixtures.ps1", "tools/windows/fixtures/suites.psd1"):
        (helpers / Path(source).name).write_bytes(verify["git"]("cat-file", "blob", f"{REVISION}:{source}"))


def build_matrix(root, platform_rows):
    platform = {group: verify["test_index"](rows) for group, rows in platform_rows.items()}
    common = {("nacre", "test", "receipt_example", "example"): False,
              ("nacre", "test", "receipt_example", "deferred_example"): True,
              ("nacre", "test", "interface_inventory", "rust_registries_match_c07"): False}
    common.update({("nacre-p2p", "test", "integration", name): True for name in verify["INTEGRATION_TESTS"]})
    declarations = declared_operations()
    registered = recorded_routes()
    for kind, runner, target in sorted(verify["CELLS"] | verify["UNIX_CELLS"]):
        folder = root / "-".join((kind, runner, target))
        folder.mkdir()
        steps = dict.fromkeys(verify[kind.upper() + "_STEPS"], 0)
        verify["write_json"](folder / "result.json", dict(kind=kind, runner=runner, target=target,
                                                         revision=REVISION, steps=steps))
        for step in steps:
            (folder / f"{step}.log").write_text("phase complete\n", encoding="utf-8")
        (folder / "inputs.log").write_text(f"revision={REVISION} runner={runner} target={target}\n", encoding="utf-8")
        if kind == "unix":
            version = "Darwin arm64 24.0.0\nmacOS 15.0\n" if (kind, runner, target) == MACOS else ""
            (folder / "host.log").write_text(f"host: {target}\n{version}", encoding="utf-8")
        if kind == "native":
            (folder / "rust-setup.log").write_text(f"host: {target}\n", encoding="utf-8")
            for name in ("tree", "tree-before"):
                (folder / f"{name}.log").write_bytes(b"")
            for name in ("revision-before", "revision-after"):
                (folder / f"{name}.log").write_text(REVISION + "\n", encoding="utf-8")
        verify["junit"](folder)
        if kind in ("cross", "native"):
            compiler = "C:/LLVM/bin/clang-cl.exe"
            selection = "setup" if kind == "cross" else "toolchain"
            (folder / f"{selection}.log").write_text(f"AWS-LC selected compiler: {compiler}\n", encoding="utf-8")
            verify["write_json"](folder / "aws-lc-cmake.log", {
                "aws-lc-sys-123/out/build/CMakeCache.txt": dict(generator="Ninja", c=compiler, cxx=compiler),
            })
        if kind == "cross":
            (folder / "objects.log").write_text("".join(
                f"{owner}/file.obj: 1 COFF header(s), machine 0x{verify['MACHINES'][target]:04X}\n"
                for owner in sorted(verify["OBJECT_OWNERS"])
            ), encoding="utf-8")
        else:
            native = kind == "native"
            rows = common | verify["platform_scope"](runner, platform)
            if native:
                native_logs(folder, target)
            rust_logs(folder, rows, native, target)
            owners = dict(ok=True, data=dict(registries={
                binding: dict(operations=[
                    dict(name=name, handler_registered=name in registered) for name in declarations
                ]) for binding in verify["OWNER_BINDINGS"]
            }))
            verify["write_json"](folder / "owners.json", owners)
        for phase in verify["PHASE_COMPLETIONS"][kind]:
            with (folder / f"{phase}.log").open("a", encoding="utf-8") as log:
                print(verify["PHASE_COMPLETION"] + phase, file=log)


class ReceiptMatrixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.directory = Path(temporary.name)
        cls.root = cls.directory / "matrix"
        cls.root.mkdir()
        cls.native = cls.root / "-".join(WINDOWS)
        cls.linux = cls.root / "unix-ubuntu-24.04-x86_64-unknown-linux-gnu"
        # Use a small checked platform contract in a disposable checkout. The
        # production platform inventory is supplied by the listing owner.
        checkout = cls.directory / "checkout"
        cls.verifier = checkout / "ci/verify-windows.py"
        for path in ("ci/verify-windows.py", "tools/windows/fixtures/suites.psd1"):
            (checkout / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / path, checkout / path)
        git_directory = verify["git"]("rev-parse", "--absolute-git-dir").decode().strip()
        (checkout / ".git").write_text(f"gitdir: {git_directory}\n", encoding="utf-8")
        inventory = checkout / "ci/tests/host-platform-tests.json"
        inventory.parent.mkdir()
        platform = {
            "windows": [
                dict(id=case, ignored=False) for case in (
                    verify["REMOTE_PIPE"], verify["STORE_ALIAS_TEST"],
                    *(("nacre-p2p", "test", "integration", name)
                      for name in sorted(verify["WINDOWS_INTEGRATION_TESTS"])),
                )
            ] + [dict(id=verify[key], ignored=True) for key in ("HOST_CRASH_CHILD", "STORE_CRASH_CHILD")],
            "unix": [dict(id=("nacre", "test", harness, case), ignored=False) for harness, case in (
                ("interface", DISCOVERY),
                ("interface", "private_terminal_driver_keeps_input_and_transcript_separate"),
                ("fixture_driver", "shipping_binary_contains_no_fixture_controls"),
            )],
            "linux": [dict(id=("fixture", "lib", "fixture", "linux_case"), ignored=False)],
            "macos": [dict(id=("fixture", "lib", "fixture", "macos_case"), ignored=True)],
        }
        verify["write_json"](inventory, platform)
        cls.aggregate = staticmethod(runpy.run_path(str(cls.verifier))["verify_results"])
        with redirect_stdout(io.StringIO()):
            build_matrix(cls.root, platform)
            cls.aggregate(cls.root, None, REVISION)

    def accepted(self, unix=None):
        with redirect_stdout(io.StringIO()) as output:
            self.aggregate(self.root, unix, REVISION)
        self.assertIn(FULL_SUMMARY, output.getvalue())

    def rejected(self, message, unix=None):
        with redirect_stdout(io.StringIO()), self.assertRaises(ValueError) as error:
            self.aggregate(self.root, unix, REVISION)
        self.assertIn(message, str(error.exception))
        self.assertEqual(len(str(error.exception).splitlines()), 1, str(error.exception))

    @contextmanager
    def changed(self, path, value):
        original = path.read_bytes()
        try:
            if value is None:
                path.unlink()
            else:
                path.write_text(value, encoding="utf-8")
            yield
        finally:
            path.write_bytes(original)

    def cli(self, *options):
        return subprocess.run([sys.executable, "-B", str(self.verifier), "--results", str(self.root),
                               "--revision", REVISION, *options], capture_output=True, text=True)

    def cli_rejected(self, message, *options):
        result = self.cli(*options)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("Windows receipt contract: ", result.stderr)
        self.assertIn(message, result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    @contextmanager
    def local_macos(self):
        folder = self.root / "-".join(MACOS)
        path = folder / "result.json"
        result = verify["load"](path) | {"origin": "local", "os_version": "27.3"}
        records = {
            "tree-before.log": "",
            "tree.log": "",
            "revision-before.log": REVISION + "\n",
            "revision-after.log": REVISION + "\n",
        }
        with ExitStack() as edits:
            edits.enter_context(self.changed(path, json.dumps(result)))
            host = f"host: {MACOS[2]}\nDarwin arm64 27.3.0\nmacOS 27.3\nLocal macOS run\n"
            edits.enter_context(self.changed(folder / "host.log", host))
            for name, value in records.items():
                record = folder / name
                record.write_text(value, encoding="utf-8")
                edits.callback(record.unlink)
            yield folder

    def test_local_macos_receipt_refuses_dirty_trees(self):
        with self.local_macos() as folder:
            for name in ("tree-before.log", "tree.log"):
                with self.subTest(name=name), self.changed(folder / name, " M crates/nacre/src/main.rs\n"):
                    self.cli_rejected(f"dirty_tree: {name}")

    def test_local_macos_receipt_requires_both_tree_and_revision_records(self):
        with self.local_macos() as folder:
            for name in ("tree-before.log", "tree.log", "revision-before.log", "revision-after.log"):
                with self.subTest(name=name), self.changed(folder / name, None):
                    self.cli_rejected(f"missing_local_record: {name}")
            for name in ("revision-before.log", "revision-after.log"):
                with self.subTest(name=name), self.changed(folder / name, "b" * 40 + "\n"):
                    self.cli_rejected(f"revision_changed: {name}")

    def test_verified_local_macos_reports_origin_and_actual_os_version(self):
        with self.local_macos():
            result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(FULL_SUMMARY, result.stdout)
        records = [json.loads(line) for line in result.stdout.splitlines() if line.startswith("{")]
        self.assertEqual(records, [dict(kind=MACOS[0], runner=MACOS[1], target=MACOS[2], revision=REVISION,
                                        status="verified", origin="local", os_version="27.3")])

    def test_local_macos_receipt_requires_provenance_matching_host_log(self):
        with self.local_macos() as folder:
            path = folder / "result.json"
            result = verify["load"](path)
            for fields in ({"os_version": "15.0"}, {"origin": "hosted"}, {"origin": None, "os_version": None}):
                with self.subTest(fields=fields), self.changed(path, json.dumps(result | fields)):
                    self.cli_rejected("invalid_macos_origin")
            del result["origin"], result["os_version"]
            with self.changed(path, json.dumps(result)):
                self.cli_rejected("invalid_macos_origin")
            with self.changed(folder / "host.log", None):
                self.cli_rejected("missing_host_record")
        # A hosted receipt must still come from the hosted macOS release.
        with self.changed(folder / "host.log", f"host: {MACOS[2]}\nDarwin arm64 27.3.0\nmacOS 27.3\n"):
            self.cli_rejected("invalid_macos_host")

    def test_cli_accepts_all_cells_and_names_missing_or_duplicate_cells(self):
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(FULL_SUMMARY, result.stdout)
        backup = self.directory / "outside-matrix"
        self.native.rename(backup)
        try:
            self.cli_rejected(f"matrix: missing [{WINDOWS!r}]")
        finally:
            backup.rename(self.native)
        self.addCleanup(shutil.rmtree, self.root / "duplicate")
        shutil.copytree(self.native, self.root / "duplicate")
        self.cli_rejected(f"duplicate [{WINDOWS!r}]")

    def test_each_of_nine_cells_is_required_and_only_the_expected_cells_are_allowed(self):
        for cell in sorted(verify["CELLS"] | verify["UNIX_CELLS"]):
            folder = self.root / "-".join(cell)
            path = folder / "result.json"
            with self.subTest(cell=cell), self.changed(path, None):
                self.rejected(f"matrix: missing [{cell!r}]")
        path = self.native / "result.json"
        result = verify["load"](path)
        unexpected = (WINDOWS[0], WINDOWS[1], "aarch64-pc-windows-msvc")
        with self.changed(path, json.dumps(result | {"target": unexpected[2]})):
            self.rejected(f"matrix: missing [{WINDOWS!r}]; unexpected [{unexpected!r}]")

    def test_missing_macos_cells_require_an_explicit_flag_for_each(self):
        cells = sorted(verify["MACOS_CELLS"])
        options = [option for cell in cells for option in ("--external-cell", ":".join(cell))]
        with ExitStack() as edits:
            for cell in cells:
                edits.enter_context(self.changed(self.root / "-".join(cell) / "result.json", None))
            self.cli_rejected(f"matrix: missing {[MACOS]!r}")
            self.cli_rejected(f"matrix: missing {[cells[0]]!r}", *options[2:])
            result = self.cli(*options)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Verified 2 native, 2 cross (0 skipped), and 2 Unix receipts. 3 external.", result.stdout)
        external = [json.loads(line) for line in result.stdout.splitlines() if line.startswith("{")]
        self.assertEqual(external, [
            dict(kind=kind, runner=runner, target=target, revision=REVISION, status="external")
            for kind, runner, target in cells
        ])

    def test_external_cells_are_reported_when_required_receipts_are_missing(self):
        cells = sorted(verify["MACOS_CELLS"])
        command = [sys.executable, "-B", str(self.verifier), "--results", str(self.directory / "absent"),
                   "--revision", REVISION]
        result = subprocess.run(command + [arg for cell in cells for arg in ("--external-cell", ":".join(cell))],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("matrix: missing", result.stderr)
        self.assertNotIn("Verified", result.stdout)
        self.assertEqual([json.loads(line) for line in result.stdout.splitlines()], [
            dict(kind=kind, runner=runner, target=target, revision=REVISION, status="external")
            for kind, runner, target in cells
        ])

    def test_workspace_receipts_reject_another_architecture(self):
        folder = self.root / "-".join(WINDOWS_ARM)
        with ExitStack() as edits:
            for mode in verify["RUST_CAPTURES"]:
                path = folder / f"{mode}.log"
                output = path.read_text().replace(WINDOWS_ARM[2], WINDOWS[2])
                edits.enter_context(self.changed(path, output))
            self.rejected(f"expected native Windows harnesses for {WINDOWS_ARM[2]}")
        with self.changed(folder / "rust-setup.log", (folder / "rust-setup.log").read_text().replace(
                f"host: {WINDOWS_ARM[2]}", f"host: {WINDOWS[2]}")):
            self.rejected(f"expected host: {WINDOWS_ARM[2]}")
        folder = self.root / "-".join(LINUX_ARM)
        with self.changed(folder / "host.log", "host: x86_64-unknown-linux-gnu\n"):
            self.rejected(f"expected host: {LINUX_ARM[2]}")
        with self.changed(folder / "host.log", None):
            self.rejected("missing_host_record: host.log")

    def test_running_paths_match_the_corresponding_cargo_artifact(self):
        path = self.native / "test-list.log"
        original = path.read_text()
        absolute_prefix = "(C:/build (fixture)/"
        with self.changed(path, original.replace(absolute_prefix, "(D:/different checkout/")):
            self.rejected("wrong_cargo_artifact: test-list.log")
        long_path_prefix = r"(\\?\C:\build (fixture)" + "\\"
        for prefix in ("(", long_path_prefix):
            with self.subTest(prefix=prefix), self.changed(path, original.replace(absolute_prefix, prefix)):
                self.accepted()

    def test_phase_logs_and_archives_must_agree_with_the_success_receipt(self):
        folder = self.root / "-".join(WINDOWS_ARM)
        daemon = ("Open native daemon gate: the daemon and its named foreground CLI and authorized MCP startup "
                  "tests are unavailable. The five Unix cases and two macOS additions run in unix-release.\n")
        cases = (
            (folder / "daemon.log", daemon, "daemon.log:"),
            (self.root / f"cross-ubuntu-24.04-{WINDOWS_ARM[2]}" / "cargo-check.log",
             "error: could not compile workspace\n", "cargo-check.log:"),
            (folder / "audit-helpers/windows.ps1", "# earlier version\n", "audit-helpers/windows.ps1:"),
        )
        for path, output, error in cases:
            with self.subTest(path=path), self.changed(path, output):
                self.rejected(error)

    def test_phase_logs_require_one_positive_terminal_record_and_no_failure(self):
        path = self.native / "daemon.log"
        for output, error in (
            ("\n", "missing_phase_completion"),
            (path.read_text() * 2, "missing_phase_completion"),
            ("Open gate: native daemon unavailable\n" + path.read_text(), "failed_phase_log"),
        ):
            with self.subTest(error=error, output=output), self.changed(path, output):
                self.rejected(f"{error}: {path.name}")

    def test_native_receipt_rejects_dirty_tree(self):
        for name in ("tree-before.log", "tree.log"):
            for output in (" M Cargo.toml\n", "?? crates/nacre/tests/untracked.rs\n"):
                with self.subTest(name=name, output=output), self.changed(self.native / name, output):
                    self.rejected(f"dirty_tree: {name}")

    def test_native_receipt_requires_both_revisions_to_match(self):
        for name in ("revision-before.log", "revision-after.log"):
            with self.subTest(name=name), self.changed(self.native / name, "b" * 40 + "\n"):
                self.rejected(f"revision_changed: {name}")
            with self.subTest(name=name), self.changed(self.native / name, None):
                self.rejected(f"missing_local_record: {name}")

    def test_external_cell_conflicts_with_a_receipt_in_either_root(self):
        for cell in sorted(verify["MACOS_CELLS"]):
            with self.subTest(cell=cell):
                self.cli_rejected(f"external cell conflicts with supplied receipts {[cell]!r}",
                                  "--external-cell", ":".join(cell))

        unix = self.directory / "split-unix-external"
        unix.mkdir()
        for folder in sorted(self.root.glob("unix-*")):
            moved = folder.rename(unix / folder.name)
            self.addCleanup(moved.rename, folder)
        self.cli_rejected(f"external cell conflicts with supplied receipts {[MACOS]!r}",
                          "--unix-results", str(unix), "--external-cell", ":".join(MACOS))

    def test_macos_receipt_is_checked_when_only_cross_cells_are_external(self):
        options = []
        with self.local_macos() as folder, ExitStack() as edits:
            for cell in sorted(verify["MACOS_CELLS"] - {MACOS}):
                edits.enter_context(self.changed(self.root / "-".join(cell) / "result.json", None))
                options.extend(("--external-cell", ":".join(cell)))
            result = self.cli(*options)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Verified 2 native, 2 cross (0 skipped), and 3 Unix receipts. 2 external.", result.stdout)
            receipt = folder / "result.json"
            changed = verify["load"](receipt) | {"revision": "another-revision"}
            with self.changed(receipt, json.dumps(changed)):
                self.cli_rejected(f"SHA expected {REVISION}, observed another-revision", *options)

    def test_each_phase_requires_integer_zero(self):
        for kind in ("cross", "native", "unix"):
            folder = sorted(self.root.glob(f"{kind}-*"))[0]
            path = folder / "result.json"
            result = verify["load"](path)
            phases = verify[kind.upper() + "_STEPS"]
            for phase in phases:
                for status in (-1, 1, False, 0.0, "0", "blocked by inputs"):
                    with self.subTest(kind=kind, phase=phase, status=status):
                        steps = result["steps"] | {phase: status}
                        message = f"{phase} = {status} (see {phase}.log)"
                        changed = result | {"steps": steps}
                        if phase == phases[0]:
                            with self.changed(path, json.dumps(changed)):
                                self.rejected(message)
                        else:
                            with self.assertRaises(ValueError) as error:
                                verify["check_receipt"](folder, changed, REVISION, phases)
                            self.assertEqual(str(error.exception), message)

    def test_receipt_identity_and_exact_phases(self):
        result_path = self.native / "result.json"
        result = verify["load"](result_path)
        steps = result["steps"].copy()
        del steps["tests"]
        for mutation, error in (
            ({"revision": "0" * 40}, f"SHA expected {REVISION}, observed " + "0" * 40),
            ({"steps": steps}, "phases: missing ['tests']; unexpected []"),
            ({"steps": result["steps"] | {"extra": 1}}, "phases: missing []; unexpected ['extra']"),
        ):
            with self.subTest(error=error), self.changed(result_path, json.dumps(result | mutation)):
                self.rejected(error)
        for name, token, replacement, error in (
            ("junit.xml", REVISION, "0" * 40, "junit.xml: expected properties"),
            ("junit.xml", 'failures="0"', 'failures="1"', "junit.xml: phase outcomes differ from result.json"),
            ("inputs.log", REVISION, "0" * 40, "inputs.log: expected"),
            ("inputs.log", WINDOWS[2], "aarch64-pc-windows-msvc", "inputs.log: expected"),
        ):
            with self.subTest(name=name, token=token):
                path = self.native / name
                with self.changed(path, path.read_text().replace(token, replacement, 1)):
                    self.rejected(error)

    def test_required_receipt_files(self):
        for name, error in (
            ("tests.log", "missing tests.log"),
            *((name, name) for name in ("tests.json", "owners.json", "junit.xml")),
            ("audit-helpers/windows-fixtures.ps1", "missing archived loader helper windows-fixtures.ps1"),
        ):
            with self.subTest(name=name), self.changed(self.native / name, None):
                self.rejected(error)
        with self.changed(self.native / "tests.log", ""):
            self.rejected("tests.log: expected one terminal Cargo completion record for tests")
        with self.changed(self.native / "fixture-cleanup.log", "phase complete\n"):
            self.rejected("fixture-cleanup.log: missing verified cleanup")

    def test_partial_failure_receipt_preserves_blocked_phases_and_cleanup_failure(self):
        path = self.native / "result.json"
        result = verify["load"](path)
        steps = result["steps"] | {"fixture-setup": 1, "tests": "blocked by fixture-setup", "fixture-cleanup": 1}
        del steps["tree"]
        with self.changed(path, json.dumps(result | {"steps": steps})):
            self.cli_rejected("phases: missing ['tree']; unexpected []; fixture-setup = 1 (see fixture-setup.log); "
                              "tests = blocked by fixture-setup (see tests.log); "
                              "fixture-cleanup = 1 (see fixture-cleanup.log)")

    def test_fixture_receipt_and_archived_manifest_match_the_native_cell(self):
        path = self.native / "fixtures.json"
        receipt = verify["load"](path)
        for change in ({"revision": "b" * 40}, {"target": "aarch64-pc-windows-msvc"}):
            with self.subTest(change=change), self.changed(path, json.dumps(receipt | change)):
                self.rejected("fixtures.json: expected fixture setup for this revision and target")
        manifest = self.native / "audit-helpers/suites.psd1"
        with self.changed(manifest, manifest.read_text().replace("local_publish_deliver_home_router_on",
                                                                "local_publish_deliver")):
            self.rejected(f"audit-helpers/suites.psd1: differs from revision {REVISION}")
        for name, image in (("build.log", "nacre.exe"), ("randomx-dll.log", "nacre_randomx.dll")):
            with self.subTest(name=name), self.changed(self.native / name, f"{image}: COFF machine 0xAA64\n"):
                self.rejected(f"{name}: {image}: expected COFF machine 0x8664")
        focused = self.native / "host-crash-child.log"
        with self.changed(focused, focused.read_text().replace(WINDOWS[2], "aarch64-pc-windows-msvc")):
            self.rejected("host-crash-child.log: expected Cargo command")

    def test_empty_workspace_and_nested_success_with_empty_outer_harness_fail(self):
        with ExitStack() as edits:
            for mode in verify["RUST_CAPTURES"]:
                empty = BUILD_FINISHED + cargo_harness("nacre", "interface", mode, [])
                edits.enter_context(self.changed(self.linux / f"{mode}.log", cargo_complete(mode, empty)))
            self.cli_rejected("Cargo listed zero tests")

        log = self.native / "shipping-cli.log"
        case = "shipping_cli_refuses_the_fixture_verifier"
        prefix = log.read_text().split("running 1 test", 1)[0]
        # A passing child report cannot substitute for the selected outer test.
        child = f"running 1 test\ntest {case} ... ok\n{result_summary(1)}"
        captured = (f"running 1 test\ntest {case} ... ok\n\nsuccesses:\n\n"
                    f"---- {case} stdout ----\n{child}\nsuccesses:\n    {case}\n\n")
        with self.changed(log, prefix + captured + result_summary(1, filtered=3)):
            self.accepted()
        with self.changed(log, prefix + captured + result_summary(0, filtered=4)):
            self.cli_rejected("shipping-cli.log: expected one final success summary for 1 passes")
        with self.changed(log, prefix + named_run([], filtered=4)):
            self.cli_rejected(f"shipping-cli.log: named test outcomes: missing [('{case}', 'ok')]")

    def test_jobs_case_outcomes_are_required_from_unix_discovery(self):
        path = self.linux / "tests.log"
        original = path.read_text()
        for replacement, message in (
            ("c31/validated_import_refusal [bind skipped]", "runtime skip: operation jobs/import"),
            ("c31/other_import_case [passed]", "jobs/import: expected c31/import_owner [passed]"),
        ):
            with self.subTest(replacement=replacement), self.changed(
                path, original.replace("c31/validated_import_refusal [passed]", replacement)
            ):
                self.rejected(message)

    def test_workspace_requires_the_named_c07_inventory_test(self):
        case = "rust_registries_match_c07"
        with ExitStack() as edits:
            for mode in ("test-list", "tests"):
                path = self.linux / f"{mode}.log"
                before = cargo_harness("nacre", "interface_inventory", mode, [(case, "ok")])
                empty = cargo_harness("nacre", "interface_inventory", mode, [])
                self.assertIn(before, path.read_text())
                edits.enter_context(self.changed(path, path.read_text().replace(before, empty, 1)))
            inventory = self.linux / "tests.json"
            rows = [row for row in verify["load"](inventory) if row["id"][-1] != case]
            edits.enter_context(self.changed(inventory, json.dumps(rows)))
            self.cli_rejected(f"tests.log: expected a passing {case} in interface_inventory")

    def test_inventory_and_owner_rows_match_the_evidence(self):
        path = self.native / "tests.json"
        rows = verify["load"](path)
        index = next(i for i, row in enumerate(rows) if row["id"][-1] == "example")
        with self.changed(path, json.dumps(rows[:index] + rows[index + 1:])):
            self.rejected("tests.json differs from Cargo evidence: "
                          "missing [('nacre', 'test', 'receipt_example', 'example')]")
        for status in ("missing", "FAILED", None):
            with self.subTest(status=status):
                row = rows[index] | {"status": status}
                if status is None:
                    del row["status"]
                with self.changed(path, json.dumps(rows[:index] + [row] + rows[index + 1:])):
                    self.rejected(f"expected ok, observed {status or 'absent'!r}")
        owners_path = self.linux / "owners.json"
        owners = verify["load"](owners_path)
        for row in owners["data"]["registries"]["cli"]["operations"]:
            if row["name"] == "jobs/import":
                row["handler_registered"] = False
        with self.changed(owners_path, json.dumps(owners)):
            self.cli_rejected("cli owners differ: missing ['jobs/import']")

    def owner_files(self):
        return [self.root / "-".join(cell) for cell in sorted(verify["CELLS"] | verify["UNIX_CELLS"])
                if cell[0] != "cross"]

    def test_owner_operations_are_the_declared_operations(self):
        # The verifier reads the declared operations at the receipt's revision rather than a
        # pinned count, and a receipt that lacks or adds an operation fails.
        declared = declared_operations()
        self.assertGreater(len(declared), 154)
        for folder in self.owner_files():
            registries = verify["load"](folder / "owners.json")["data"]["registries"]
            for binding in verify["OWNER_BINDINGS"]:
                self.assertEqual([row["name"] for row in registries[binding]["operations"]], declared)
        self.accepted()
        prefix = f"owners.json: mcp: expected the {len(declared)} declared operations, observed"
        for folder in (self.linux, self.native):
            path = folder / "owners.json"
            owners = verify["load"](path)
            rows = owners["data"]["registries"]["mcp"]["operations"]
            removed = next(row for row in reversed(rows) if not row["handler_registered"])
            for case, edited, message in (
                ("missing", [row for row in rows if row is not removed],
                 f"{len(declared) - 1}: missing [{removed['name']!r}]; extra []"),
                ("extra", rows + [dict(name="node/undeclared", handler_registered=False)],
                 f"{len(declared) + 1}: missing []; extra ['node/undeclared']"),
            ):
                with self.subTest(folder=folder.name, case=case):
                    owners["data"]["registries"]["mcp"]["operations"] = edited
                    with self.changed(path, json.dumps(owners)):
                        self.rejected(f"{prefix} {message}")

    def test_an_operation_missing_from_every_receipt_fails(self):
        # Inventory parity cannot see an operation that every binary lacks; the declarations can.
        declared = declared_operations()
        removed = next(name for name in reversed(declared) if name not in recorded_routes())
        with ExitStack() as edits:
            for folder in self.owner_files():
                path = folder / "owners.json"
                owners = verify["load"](path)
                for registry in owners["data"]["registries"].values():
                    registry["operations"] = [row for row in registry["operations"] if row["name"] != removed]
                edits.enter_context(self.changed(path, json.dumps(owners)))
            with redirect_stdout(io.StringIO()), self.assertRaises(ValueError) as error:
                self.aggregate(self.root, None, REVISION)
        lines = str(error.exception).splitlines()
        self.assertEqual(len(lines), len(self.owner_files()), lines)
        for line in lines:
            self.assertIn(f"owners.json: cli: expected the {len(declared)} declared operations, observed "
                          f"{len(declared) - 1}: missing [{removed!r}]; extra []", line)

    def test_native_receipts_register_the_recorded_routes(self):
        # Windows registers the same owners as Unix, so a native receipt is checked
        # against the production route record rather than an empty owner set.
        path = self.native / "owners.json"
        owners = verify["load"](path)
        registered = sorted(recorded_routes())
        self.assertEqual(sorted(row["name"] for row in owners["data"]["registries"]["http"]["operations"]
                                if row["handler_registered"]), registered)
        for row in owners["data"]["registries"]["http"]["operations"]:
            row["handler_registered"] = False
        with self.changed(path, json.dumps(owners)):
            self.rejected(f"owners.json: http owners differ: missing {registered}; unexpected []")

    def test_cross_skip_requires_opt_in_and_matching_receipts(self):
        folder = self.root / f"cross-ubuntu-24.04-{WINDOWS[2]}"
        result = verify["load"](folder / "result.json")
        status = verify["CROSS_SKIP"]
        result["steps"] = dict.fromkeys(verify["CROSS_STEPS"], status)
        with ExitStack() as stack:
            stack.enter_context(self.changed(folder / "result.json", json.dumps(result)))
            for step in verify["CROSS_STEPS"]:
                stack.enter_context(self.changed(folder / f"{step}.log", status + "\n"))
            stack.enter_context(self.changed(folder / "junit.xml", ""))
            verify["junit"](folder)
            self.rejected(status)
            with redirect_stdout(io.StringIO()) as output:
                self.aggregate(self.root, None, REVISION, allow_cross_skips=("ubuntu-24.04",))
            self.assertIn("4 cross (1 skipped)", output.getvalue())
            with redirect_stdout(io.StringIO()), self.assertRaisesRegex(ValueError, status):
                self.aggregate(self.root, None, REVISION, allow_cross_skips=("macos-15",))
            with self.changed(folder / "objects.log", "ordinary failure\n"):
                with redirect_stdout(io.StringIO()), self.assertRaisesRegex(ValueError, "objects.log: expected"):
                    self.aggregate(self.root, None, REVISION, allow_cross_skips=("ubuntu-24.04",))
            with self.changed(folder / "junit.xml", (folder / "junit.xml").read_text().replace("<skipped ", "<failure ")):
                with redirect_stdout(io.StringIO()), self.assertRaisesRegex(ValueError, "junit.xml: phase outcomes"):
                    self.aggregate(self.root, None, REVISION, allow_cross_skips=("ubuntu-24.04",))

    def test_cross_object_owner_count_and_machine(self):
        for _, runner, target in sorted(cell for cell in verify["CELLS"] if cell[0] == "cross"):
            path = self.root / f"cross-{runner}-{target}" / "objects.log"
            original = path.read_text()
            machine = verify["MACHINES"][target]
            other = next(word for word in verify["MACHINES"].values() if word != machine)
            for content, error in (
                (original.split("\n", 1)[1], "missing native objects from ['aws-lc-sys']"),
                (original.replace("1 COFF", "0 COFF", 1), f"objects.log: expected COFF 0x{machine:04X} evidence"),
                (original.replace(f"0x{machine:04X}", f"0x{other:04X}", 1),
                 f"objects.log: expected COFF 0x{machine:04X} evidence"),
                (original.replace("1 COFF", "2 COFF", 1), None),
                (original + f"other/file.obj: 1 COFF header(s), machine 0x{machine:04X}\n", None),
            ):
                with self.subTest(runner=runner, target=target, content=content), self.changed(path, content):
                    if error is None:
                        self.accepted()
                    else:
                        self.rejected(error)

    def test_sidecar_marker_count_in_each_capture(self):
        for name in ("sidecar-output", "sidecar-tests"):
            for marker, count in verify["SIDECAR_MARKERS"].items():
                for actual in (count - 1, count + 1):
                    counts = verify["SIDECAR_MARKERS"] | {marker: actual}
                    with self.subTest(name=name, marker=marker, actual=actual), self.changed(
                        self.native / f"{name}.log", sidecar_output(counts)
                    ):
                        self.rejected(f"{name}.log: sidecar marker {marker!r}: expected {count}, observed {actual}")

    def test_split_roots_accept_the_same_cells_and_reject_a_duplicate(self):
        unix = self.directory / "unix"
        unix.mkdir()
        folders = sorted(self.root.glob("unix-*"))
        for folder in folders:
            moved = folder.rename(unix / folder.name)
            self.addCleanup(moved.rename, folder)
        self.accepted(unix)
        shutil.copytree(unix / folders[0].name, unix / "duplicate")
        cell = next(cell for cell in verify["UNIX_CELLS"] if "-".join(cell) == folders[0].name)
        self.rejected(f"duplicate [{cell!r}]", unix)

    def test_paired_python_captures_must_match(self):
        path = self.native / "python-output.log"
        with self.changed(path, path.read_text().replace("0.01s", "0.02s")):
            self.rejected("Python phase and output captures differ")

    def test_dedicated_integration_rejects_sandbox_bind_skip(self):
        path = self.native / "integration-output.log"
        output = path.read_text()
        for details in ("skipped: no writable cgroup v1", "Socket bind unavailable in this sandbox: fixture"):
            with self.subTest(details=details), self.changed(
                path, output.replace("test result:", details + "\ntest result:")
            ):
                self.rejected("runtime skip: " + details)

    def test_bare_rejects_a_truncated_prefix_with_the_success_marker(self):
        path = self.native / "bare-runtime-output.log"
        shortened = path.read_text().split("\n", 1)[1]
        with self.changed(path, shortened):
            self.rejected("bare-runtime-output.log: expected 19 runtime lines, observed 18")

    def test_bare_receipt_rejects_an_incorrect_marker_count(self):
        path = self.native / "bare-runtime.log"
        with self.changed(path, path.read_text().replace("passed 17", "passed 16")):
            self.rejected("bare-runtime.log: expected one terminal runtime floor success marker")

    def test_store_alias_paths_are_required_fixtures(self):
        suite = (ROOT / "ci/windows.ps1").read_text(encoding="utf-8")
        store = (ROOT / "crates/nacre-store/src/disk/tests.rs").read_text(encoding="utf-8")
        for variable in ("NACRE_TEST_STORE_SHORT_ROOT", "NACRE_TEST_STORE_CASE_ROOT"):
            with self.subTest(variable=variable):
                self.assertIn(f"'{variable}'", suite)
                self.assertIn(f'required_root("{variable}",', store)

    def test_binary_addon_set_requires_each_named_prebuild(self):
        for target, arch in (("x86_64-pc-windows-msvc", "x64"), ("aarch64-pc-windows-msvc", "arm64")):
            modules = self.directory / arch
            machine = verify["MACHINES"][target]
            audit = runpy.run_path(str(ROOT / "ci/tests/audit-sidecar-loader.py"))
            images = {}
            for name in verify["installed_addon_paths"](arch):
                path = modules / name
                path.parent.mkdir(parents=True, exist_ok=True)
                symbol = "bare_register_module_v0" if path.suffix == ".bare" else "napi_register_module_v1"
                images[path] = addon_image(machine, symbol)
                path.write_bytes(images[path])
                image = audit["PE"](path)
                self.assertEqual(image.machine, machine)
                self.assertIn(symbol, image.exports)
                self.assertEqual(image.imports(), [("kernel32.dll", [("GetLastError", 0x310)])])
                self.assertEqual(image.imports(delay=True), [("kernel32.dll", [("#7", 0x318)])])
            with redirect_stdout(io.StringIO()):
                verify["sidecar_machines"](modules, target)
                for name in ("bare-buffer", "bare-subprocess", "sodium-native"):
                    relative = f"{name}/prebuilds/win32-{arch}/{name}.bare"
                    path = modules / relative
                    path.unlink()
                    with self.subTest(target=target, addon=name), self.assertRaises(ValueError) as error:
                        verify["sidecar_machines"](modules, target)
                    self.assertIn(f"missing win32-{arch} addon files: ['{relative}']", str(error.exception))
                    path.write_bytes(images[path])
                extra = modules / f"extra/prebuilds/win32-{arch}/extra.bare"
                extra.parent.mkdir(parents=True)
                extra.write_bytes(addon_image(machine, "bare_register_module_v0"))
                verify["sidecar_machines"](modules, target)
