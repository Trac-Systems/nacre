"""Exercise the local collector's checkout checks without building the workspace."""

import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
CELL = "unix-macos-15-aarch64-apple-darwin"
REVISION = "a" * 40

COMMANDS = r"""#!/usr/bin/env bash
set -euo pipefail
case "${0##*/}" in
    uname)
        case "$1" in
            -s) echo "${STUB_OS:-Darwin}" ;;
            -m) echo arm64 ;;
        esac
        ;;
    git)
        case " $* " in
            *" rev-parse "*) cat .local/revision ;;
            *" status "*) cat .local/status ;;
            *) exit 2 ;;
        esac
        ;;
    node) echo darwin-arm64 ;;
    python)
        case " $* " in
            *" --unix-suite "*)
                while [[ $1 != --unix-suite ]]; do shift; done
                mkdir "$2/unix-macos-15-aarch64-apple-darwin"
                touch .local/suite-ran
                case "$STUB_CHANGE" in
                    dirty) printf ' M crates/nacre/src/main.rs\n' > .local/status ;;
                    revision) printf '%040d\n' 1 > .local/revision ;;
                esac
                ;;
        esac
        ;;
esac
"""


@unittest.skipUnless(os.name == "posix", "unavailable: local macOS shell fixture requires Unix")
class LocalMacOSCollectorTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.local = self.root / ".local"
        self.receipt = self.local / "ci-results" / CELL
        tools = self.root / "tools"
        tools.mkdir()
        (self.root / "ci").mkdir()
        shutil.copyfile(ROOT / "ci/local-macos.sh", self.root / "ci/local-macos.sh")
        stub = tools / "command-stub"
        stub.write_text(COMMANDS, encoding="utf-8")
        stub.chmod(0o755)
        for name in ("uname", "git", "node", "python", "rustup", "npm", "cargo"):
            (tools / name).symlink_to(stub)
        venv = self.local / "macos-ci-venv/bin"
        venv.mkdir(parents=True)
        (venv / "python").symlink_to(stub)
        bare = self.root / "sidecar/node_modules/bare-runtime-darwin-arm64/bin"
        bare.mkdir(parents=True)
        (bare / "bare").symlink_to(stub)
        (self.local / "revision").write_text(REVISION + "\n", encoding="utf-8")
        (self.local / "status").touch()
        self.env = dict(os.environ, PATH=f"{tools}{os.pathsep}{os.environ['PATH']}", PYTHON=str(tools / "python"))

    def collect(self, change="", platform="Darwin"):
        return subprocess.run(["bash", str(self.root / "ci/local-macos.sh")],
                              env=dict(self.env, STUB_CHANGE=change, STUB_OS=platform),
                              capture_output=True, text=True)

    def withheld(self, result, code, *, ran_suite):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(code + ":", result.stderr)
        self.assertEqual((self.local / "suite-ran").exists(), ran_suite)
        self.assertFalse(self.receipt.exists())

    def test_refuses_initial_dirty_tree_before_running_suite(self):
        (self.local / "status").write_text(" M crates/nacre/src/main.rs\n", encoding="utf-8")
        self.withheld(self.collect(), "dirty_tree", ran_suite=False)

    def test_withholds_receipt_when_suite_leaves_dirty_tree(self):
        self.withheld(self.collect("dirty"), "dirty_tree", ran_suite=True)

    def test_withholds_receipt_when_revision_changes_during_suite(self):
        self.withheld(self.collect("revision"), "revision_changed", ran_suite=True)

    def test_publishes_clean_same_revision_with_both_checkout_records(self):
        result = self.collect()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for name in ("tree-before.log", "tree.log"):
            self.assertEqual((self.receipt / name).read_bytes(), b"")
        for name in ("revision-before.log", "revision-after.log"):
            self.assertEqual((self.receipt / name).read_bytes(), (REVISION + "\n").encode())

    def test_windows_host_reports_unavailable(self):
        self.withheld(self.collect(platform="MINGW64_NT"), "unavailable", ran_suite=False)


class UnixSuiteProvenanceTests(unittest.TestCase):
    def test_unix_suite_is_unavailable_on_windows(self):
        verifier = runpy.run_path(str(ROOT / "ci/verify-windows.py"))
        with patch("sys.platform", "win32"), self.assertRaises(verifier["ReceiptError"]) as refused:
            verifier["unix_suite"](Path("unused"), "macos-15", local_macos=True, revision=REVISION)
        self.assertEqual(refused.exception.code, "unavailable")

    def test_local_suite_records_the_pinned_revision_and_actual_os(self):
        verifier = runpy.run_path(str(ROOT / "ci/verify-windows.py"))
        suite = verifier["unix_suite"]
        host_outputs = [b"Darwin arm64 27.3.0\n", b"host: aarch64-apple-darwin\n", b"cargo\n",
                        b"Python\n", b"27.3\n"]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "debug").mkdir()
            (root / "debug/nacre").touch()
            with patch.dict(suite.__globals__, git=lambda *_: (REVISION + "\n").encode(),
                            rust_metadata=lambda _: None), \
                    patch("sys.platform", "darwin"), \
                    patch.object(os, "uname", return_value=SimpleNamespace(machine="arm64"), create=True), \
                    patch.dict(os.environ, CARGO_TARGET_DIR=str(root)), \
                    patch("subprocess.check_output", side_effect=host_outputs), \
                    patch("subprocess.Popen") as command, \
                    patch("subprocess.run", return_value=SimpleNamespace(returncode=0)):
                command.return_value.__enter__.return_value.wait.return_value = 0
                with self.assertRaisesRegex(verifier["ReceiptError"], "revision_changed"):
                    suite(root, "macos-15", local_macos=True, revision="b" * 40)
                self.assertFalse((root / CELL).exists())
                suite(root, "macos-15", local_macos=True, revision=REVISION)
            result = verifier["load"](root / CELL / "result.json")
            self.assertEqual((result["revision"], result["origin"], result["os_version"]),
                             (REVISION, "local", "27.3"))
