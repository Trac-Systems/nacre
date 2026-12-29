"""Small tests for the joined inventory command, without invoking Cargo."""

import contextlib
import io
import json
from pathlib import Path
import runpy
import shutil
import tempfile
import unittest
from unittest.mock import patch

from platform_test_sources import project_rows, source_tests
from test_verify_windows import result_summary

join = runpy.run_path(str(Path(__file__).with_name("check-host-platform-tests.py")))
generate = join["LISTINGS"]
verify = join["VERIFY"]
UNIX_CASE = ("nacre", "test", "unix_cases", "guarded::fixture")
WINDOWS_CASE = ("nacre", "test", "windows_cases", "fixture")
IGNORED_CASE = ("nacre", "bin", "nacre", "ignored_fixture")


def invoke(script, *args):
    stderr = io.StringIO()
    newline = "\r\n" if script is generate else "\n"
    with io.TextIOWrapper(io.BytesIO(), encoding="utf-8", newline=newline) as stdout:
        with patch("sys.argv", ["platform-tests", *map(str, args)]), \
             contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = script["main"]()
        stdout.flush()
        return status, stdout.buffer.getvalue().decode("utf-8"), stderr.getvalue()


class PlatformListTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def write_pair(self, runner, rows, *, empty_harnesses=(), revision=None):
        native = runner in verify["NATIVE"]
        target = (verify["UNIX"] | verify["NATIVE"])[runner]
        directory = self.directory / target
        directory.mkdir(exist_ok=True)
        harnesses = {key[:3] for key in rows} | set(empty_harnesses)
        for mode in generate["MODES"]:
            with (directory / f"{mode}.log").open("w", encoding="utf-8-sig" if native else "utf-8") as log:
                headings = []
                for index, (package, kind, harness) in enumerate(sorted(harnesses)):
                    executable = f"target/{target}/debug/{harness}-{index}"
                    if native:
                        executable = executable.replace("/", "\\") + ".exe"
                    artifact = dict(reason="compiler-artifact", package_id=f"registry+site#{package}@0.1.0",
                                    target=dict(kind=[kind], name=harness), profile=dict(test=True),
                                    executable=executable)
                    print(json.dumps(artifact), file=log)
                    headings.append((f"     Running {harness} ({executable})", (package, kind, harness)))
                print('{"reason":"build-finished","success":true}', file=log)
                for heading, owner in headings:
                    selected = [key[-1] for key, ignored in rows.items()
                                if key[:3] == owner and (mode == "test-list" or ignored)]
                    print(heading, file=log)
                    for name in sorted(selected):
                        print(f"{name}: test", file=log)
                    print(f"{len(selected)} tests, 0 benchmarks", file=log)
                if revision:
                    print(verify["RUST_COMPLETION"] + mode, file=log)
        if revision:
            steps = dict.fromkeys(generate["MODES"], 0)
            host = f"host: {target}\n"
            if native:
                steps["tree"] = 0
                (directory / "rust-setup.log").write_text(host, encoding="utf-8")
                for name in ("tree", "tree-before"):
                    (directory / f"{name}.log").write_bytes(b"")
                for name in ("revision-before", "revision-after"):
                    (directory / f"{name}.log").write_text(revision + "\n", encoding="utf-8")
            else:
                if runner == "macos-15":
                    host += "macOS 15.0\n"
                (directory / "host.log").write_text(host, encoding="utf-8")
            (directory / "result.json").write_text(json.dumps(dict(
                kind="native" if native else "unix", runner=runner, target=target, revision=revision, steps=steps,
            )), encoding="utf-8")
        return directory

    def matrix(self, *, unix_case=UNIX_CASE, windows_has_unix_case=False, unix_ignored=True, revision=None):
        for runner in verify["UNIX"] | verify["NATIVE"]:
            rows = {(package, "lib", package.replace("-", "_"), "common"): False
                    for package in generate["WORKSPACE_PACKAGES"]}
            rows[IGNORED_CASE] = True
            if unix_case and (runner in verify["UNIX"] or windows_has_unix_case):
                rows[unix_case] = unix_ignored
            if runner in verify["NATIVE"]:
                rows[WINDOWS_CASE] = False
            self.write_pair(runner, rows, empty_harnesses={UNIX_CASE[:3], WINDOWS_CASE[:3]}, revision=revision)

    def test_native_cli_generation_is_deterministic_and_checkable(self):
        self.matrix(revision="1" * 40)
        status, result, stderr = invoke(generate, self.directory, "--revision", "1" * 40)
        self.assertEqual((status, stderr), (0, ""))
        self.assertNotIn("\r", result)
        self.assertEqual(invoke(generate, self.directory), (0, result, ""))
        self.assertEqual(json.loads(result), {
            "unix": [{"id": list(UNIX_CASE), "ignored": True}],
            "windows": [{"id": list(WINDOWS_CASE), "ignored": False}],
        })
        manifest = self.directory / "snapshot.json"
        manifest.write_bytes(result.encode("utf-8"))
        self.assertEqual(invoke(join, self.directory, "--manifest", manifest),
                         (0, "Native listings: snapshot.json matches\n", ""))
        manifest.write_bytes(result.replace("\n", "\r\n").encode("utf-8"))
        status, _, diagnostic = invoke(join, self.directory, "--manifest", manifest)
        self.assertEqual(status, 1)
        self.assertIn("Snapshot bytes differ", diagnostic)

    def test_native_cli_rejects_empty_listings_and_missing_windows_input(self):
        self.matrix()
        triple = verify["NATIVE"]["windows-11-arm"]
        log = self.directory / triple / "test-list.log"
        log.write_text("", encoding="utf-8")
        self.assert_failure(generate, f"{triple}: test-list.log: empty Cargo listing", self.directory)
        log.unlink()
        self.assert_failure(generate, f"{triple}: ", self.directory)
        self.assert_failure(generate, "test-list.log", self.directory)

        # A complete libtest harness reporting zero rows is also insufficient
        # for a workspace inventory. The empty ignored harness itself is valid.
        self.write_pair("macos-15", {}, empty_harnesses={UNIX_CASE[:3]})
        self.assert_failure(generate, "Cargo listed zero tests", self.directory)
        self.write_pair("macos-15", {UNIX_CASE: False})
        self.assert_failure(generate, "Cargo ignored listing contains zero tests", self.directory)

    def test_failed_release_check_reports_the_declared_windows_gap(self):
        target = verify["NATIVE"]["windows-2025"]
        status, _, diagnostic = invoke(join, self.directory, "--accepted-gap", target)
        self.assertEqual(status, 1)
        self.assertIn(f"Declared gap: {target}", diagnostic)
        self.assertNotIn("inventory supplied", diagnostic)

    def test_release_check_uses_arm64_listings_with_the_documented_gap(self):
        revision = "a" * 40
        self.matrix(revision=revision)
        status, expected, _ = invoke(generate, self.directory, "--revision", revision)
        self.assertEqual(status, 0)
        target = verify["NATIVE"]["windows-2025"]
        source = verify["NATIVE"]["windows-11-arm"]
        shutil.rmtree(self.directory / target)
        path = self.directory / source / "result.json"
        result = json.loads(path.read_text())
        result["steps"].update(tests=1, daemon=1)
        path.write_text(json.dumps(result), encoding="utf-8")
        status, actual, diagnostic = invoke(generate, self.directory, "--revision", revision, "--accepted-gap", target)
        self.assertEqual((status, actual), (0, expected))
        self.assertIn(f"Declared gap: {target}", diagnostic)
        self.assertIn(f"{target} inventory supplied by {source}", diagnostic)

    def test_release_check_rejects_an_arm64_windows_gap(self):
        revision = "a" * 40
        self.matrix(revision=revision)
        target = verify["NATIVE"]["windows-11-arm"]
        shutil.rmtree(self.directory / target)
        manifest = self.directory / "snapshot.json"
        manifest.write_text(generate["render_inventory"]({
            runner: {UNIX_CASE: True} if runner in verify["UNIX"] else {WINDOWS_CASE: False}
            for runner in verify["UNIX"] | verify["NATIVE"]
        }, verify), encoding="utf-8")
        for script, extra in ((generate, ()), (join, ("--manifest", manifest))):
            with self.subTest(script=script["__file__"]):
                self.assert_failure(script, "only x86_64-pc-windows-msvc", self.directory,
                                    "--revision", revision, "--accepted-gap", target, *extra)

    def test_release_check_rejects_another_architectures_linux_listings(self):
        revision = "a" * 40
        self.matrix(revision=revision)
        source, target = (verify["UNIX"][runner] for runner in ("ubuntu-24.04", "ubuntu-24.04-arm"))
        for mode in generate["MODES"]:
            name = f"{mode}.log"
            shutil.copyfile(self.directory / source / name, self.directory / target / name)
        self.assert_failure(generate, f"test-list.log: expected harnesses for {target}", self.directory,
                            "--revision", revision)

    def test_release_check_rejects_changed_checkout_records(self):
        revision = "a" * 40
        self.matrix(revision=revision)
        folder = self.directory / verify["UNIX"]["macos-15"]
        path = folder / "result.json"
        result = json.loads(path.read_text())
        path.write_text(json.dumps(result | {"origin": "local", "os_version": "27.3"}), encoding="utf-8")
        for name, value in {
            "host.log": f"host: {verify['UNIX']['macos-15']}\nmacOS 27.3\nLocal macOS run\n",
            "tree-before.log": "",
            "tree.log": " M Cargo.toml\n",
            "revision-before.log": revision + "\n",
            "revision-after.log": "b" * 40 + "\n",
        }.items():
            (folder / name).write_text(value, encoding="utf-8")
        self.assert_failure(generate, "dirty_tree: tree.log", self.directory, "--revision", revision)
        (folder / "tree.log").write_bytes(b"")
        self.assert_failure(generate, "revision_changed: revision-after.log", self.directory, "--revision", revision)

    def test_release_check_rejects_failed_windows_tree_phase(self):
        revision = "a" * 40
        self.matrix(revision=revision)
        path = self.directory / verify["NATIVE"]["windows-11-arm"] / "result.json"
        result = json.loads(path.read_text())
        result["steps"]["tree"] = 1
        path.write_text(json.dumps(result), encoding="utf-8")
        self.assert_failure(generate, "expected tree status 0", self.directory, "--revision", revision)

    def test_native_cli_compares_architectures_and_empty_harness_boundaries(self):
        self.matrix()
        for runner, label in (("ubuntu-24.04-arm", "Linux"), ("windows-11-arm", "Windows")):
            with self.subTest(runner=runner):
                rows = {(package, "lib", package.replace("-", "_"), "common"): False
                        for package in generate["WORKSPACE_PACKAGES"]}
                rows[IGNORED_CASE] = True
                rows[(*UNIX_CASE[:3], "extra")] = False
                self.write_pair(runner, rows, empty_harnesses={UNIX_CASE[:3], WINDOWS_CASE[:3]})
                self.assert_failure(generate, f"{label} inventory ({runner}) differs", self.directory)
                self.matrix()

        rows[UNIX_CASE] = True
        rows[WINDOWS_CASE] = False
        del rows[(*UNIX_CASE[:3], "extra")]
        self.write_pair("windows-11-arm", rows, empty_harnesses={("nacre", "test", "extra_empty")})
        self.assert_failure(generate, "Windows listing harnesses differ", self.directory)

    def test_native_cli_rejects_ignored_rows_outside_the_same_harness(self):
        self.matrix()
        log = self.directory / verify["UNIX"]["macos-15"] / "ignored-list.log"
        content = log.read_text(encoding="utf-8")
        log.write_text(content.replace("guarded::fixture: test", "stray::fixture: test"), encoding="utf-8")
        self.assert_failure(generate, "ignored tests absent from list", self.directory)
        log.write_text(content.replace("1 tests, 0 benchmarks", "0 tests, 0 benchmarks"), encoding="utf-8")
        self.assert_failure(generate, "summary expected (1, 0) from rows, observed (0, 0)", self.directory)

    def test_native_cli_rejects_a_doctest_harness_missing_from_both_listings(self):
        self.matrix()
        directory = self.directory / verify["UNIX"]["macos-15"]
        (directory / "rust-doctests.json").write_text('[["nacre-host", "doc", "nacre_host"]]', encoding="utf-8")
        self.assert_failure(generate, "Cargo listing doctest harnesses: missing "
                            "[('nacre-host', 'doc', 'nacre_host')]", self.directory)

    def test_native_cli_checks_receipt_revision_and_windows_target(self):
        self.matrix(revision="1" * 40)
        triple = verify["NATIVE"]["windows-11-arm"]
        receipt_path = self.directory / triple / "result.json"
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        receipt["revision"] = "2" * 40
        receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
        self.assert_failure(generate, f"{triple}: result.json: expected revision", self.directory)
        self.matrix()
        for target in (verify["UNIX"] | verify["NATIVE"]).values():
            (self.directory / target / "result.json").unlink()
        log = self.directory / triple / "test-list.log"
        log.write_text(log.read_text(encoding="utf-8-sig").replace(triple, verify["NATIVE"]["windows-2025"]),
                       encoding="utf-8-sig")
        self.assert_failure(generate, f"expected native Windows harnesses for {triple}", self.directory)

    def test_check_reports_stale_universal_moved_and_ignore_drift(self):
        self.matrix()
        status, original, _ = invoke(generate, self.directory)
        self.assertEqual(status, 0)
        manifest = self.directory / "snapshot.json"
        manifest.write_text(original, encoding="utf-8")
        for changes, diagnostic in (
            (dict(unix_case=None), "stale platform test"),
            (dict(windows_has_unix_case=True), "test is now universal"),
            (dict(unix_case=("nacre", "test", "new_harness", UNIX_CASE[-1])), "test moved from"),
            (dict(unix_ignored=False), "ignored status changed"),
        ):
            with self.subTest(diagnostic=diagnostic):
                self.matrix(**changes)
                self.assert_failure(join, diagnostic, self.directory, "--manifest", manifest, diff=True)
                self.assertEqual(manifest.read_text(encoding="utf-8"), original)

    def test_obsolete_snapshot_names_report_their_successors(self):
        for retired, successor in generate["SNAPSHOT_SUCCESSORS"].items():
            with self.subTest(retired=retired):
                key = ("nacre", "bin", "nacre", "status::snapshot::tests::" + retired)
                self.matrix(unix_case=key)
                self.assert_failure(generate, f"obsolete snapshot test {key}", self.directory)
                self.assert_failure(generate, successor, self.directory)
                manifest = self.directory / "snapshot.json"
                manifest.write_text(json.dumps({"unix": [{"id": key, "ignored": True}]}), encoding="utf-8")
                self.matrix(unix_case=generate["snapshot_successor"](key), unix_ignored=False)
                self.assert_failure(join, f"obsolete snapshot test {key}", self.directory, "--manifest", manifest,
                                    diff=True)

    def assert_failure(self, script, diagnostic, *args, diff=False):
        status, stdout, stderr = invoke(script, *args)
        self.assertEqual(status, 1, (stdout, stderr))
        self.assertIn(diagnostic, stderr)
        if diff:
            self.assertIn("+++ generated", stdout)
        else:
            self.assertEqual(stdout, "")

    def test_native_listing_is_required_before_any_build(self):
        stderr = io.StringIO()
        with patch("sys.argv", ["check-host-platform-tests.py"]), contextlib.redirect_stderr(stderr), \
             patch("subprocess.check_output") as run:
            self.assertEqual(join["main"](), 1)
        self.assertIn("missing native Windows listing for nacre-p2p", stderr.getvalue())
        run.assert_not_called()

    def test_windows_capture_checks_each_harness_and_preserves_ignored_rows(self):
        package = "nacre-p2p"
        crate = join["ROOT"] / "crates" / package
        targets = [
            dict(kind=["lib"], name="nacre_p2p", src_path=str(crate / "src/lib.rs"), test=True, doctest=True),
            dict(kind=["test"], name="integration", src_path=str(crate / "tests/integration.rs"),
                 test=True, doctest=False),
        ]
        lib = (
            "     Running unittests src\\lib.rs (target\\aarch64-pc-windows-msvc\\debug\\lib.exe)\n"
            "running 2 tests\ntest case_a ... ignored, fixture\ntest case_b ... FAILED\n"
            "test result: FAILED. 0 passed; 1 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s\n"
        )
        integration = (
            "     Running tests\\integration.rs (target\\aarch64-pc-windows-msvc\\debug\\integration.exe)\n"
            "running 1 test\ntest case_c ... ok\n" + result_summary(1)
        )
        doc = "   Doc-tests nacre_p2p\nrunning 0 tests\n" + result_summary(0)
        log = self.directory / "windows.log"
        log.write_text(lib + integration + doc, encoding="utf-8-sig")
        inventory = join["windows_inventory"]
        self.assertEqual(inventory(log, package, targets), {
            (package, "lib", "nacre_p2p", "case_a"): True,
            (package, "lib", "nacre_p2p", "case_b"): False,
            (package, "test", "integration", "case_c"): False,
        })
        for content, diagnostic in (
            (lib + doc, "missing native harnesses"),
            (lib + integration + doc + doc, "duplicate native harness"),
            (lib + integration.replace("test case_c ... ok\n", "") + doc, "incomplete or filtered native harness"),
            (lib + integration.replace("0 filtered out", "1 filtered out") + doc, "incomplete or filtered native harness"),
            (lib + integration.replace("aarch64-pc-windows-msvc", "aarch64-apple-darwin") + doc,
             "expected a Windows MSVC harness"),
            (lib + integration + doc.replace(result_summary(0), ""), "incomplete native harness"),
        ):
            with self.subTest(diagnostic=diagnostic):
                log.write_text(content, encoding="utf-8")
                with self.assertRaisesRegex(ValueError, f"nacre-p2p: .*{diagnostic}"):
                    inventory(log, package, targets)

    def test_projection_uses_crate_module_and_function_cfgs(self):
        source = self.directory / "lib.rs"
        source.write_text(
            '//! Test source with both native and projected rows.\n'
            '#![cfg(any(unix, windows))]\n'
            '#[cfg(all(test, unix))]\n#[path = "guarded.rs"]\nmod unix_cases;\n'
            '#[cfg(windows)]\nmod windows_cases {\n'
            '    #[test]\n    #[ignore = "fixture"]\n    fn needs_fixture() {}\n'
            '    #[test]\n    fn portable_name() {}\n}\n'
            '#[cfg(target_os = "macos")]\n#[tokio::test]\nasync fn mac_only() {}\n'
            '#[test]\nfn shared() {}\n'
            '#[cfg(windows)]\n#[test]\nfn generated() {}\n'
            'const EXAMPLE: &str = r"\n#[test]\nfn inside_a_string() {}\n";\n',
            encoding="utf-8",
        )
        (self.directory / "guarded.rs").write_text("#[test]\nfn in_module() {}\n", encoding="utf-8")
        sources = source_tests(source)
        self.assertNotIn("inside_a_string", sources)
        native = {"unix_cases::in_module": False, "mac_only": False, "shared": False, "generated": True}
        mac = {"unix", 'target_os="macos"', "test"}
        linux = {"unix", 'target_os="linux"', "test"}
        windows = {"windows", 'target_os="windows"', "test"}
        self.assertEqual(project_rows(native, sources, mac, linux), {
            "unix_cases::in_module": False, "shared": False, "generated": True,
        })
        self.assertEqual(project_rows(native, sources, mac, windows), {
            "windows_cases::needs_fixture": True, "windows_cases::portable_name": False,
            "shared": False, "generated": True,
        })

    def test_render_compares_both_architectures_and_ignore_flags(self):
        verify = join["VERIFY"]
        key = ("fixture", "lib", "fixture", "case")
        inventories = {runner: {key: False} for runner in verify["UNIX"] | verify["NATIVE"]}
        self.assertEqual(join["RENDER"](inventories, verify), "{\n\n}\n")
        inventories["windows-11-arm"] = {key: False, (*key[:3], "extra"): False}
        with self.assertRaisesRegex(ValueError, r"Windows inventory \(windows-11-arm\) differs"):
            join["RENDER"](inventories, verify)
        inventories["windows-11-arm"] = {key: True}
        inventories["windows-2025"] = {key: True}
        with self.assertRaisesRegex(ValueError, "ignored status differs across targets"):
            join["RENDER"](inventories, verify)


if __name__ == "__main__":
    unittest.main()
