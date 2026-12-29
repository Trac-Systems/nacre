"""Source checks for Windows interface fixtures, runnable without the native suite."""

from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]


class WindowsInterfaceFixtures(unittest.TestCase):
    def test_windows_fixture_paths_join_native_components(self):
        nacre = ROOT / "crates/nacre/tests"
        for path, invalid in (("support/daemon.rs", "account/.nacre"),
                              ("support/clients.rs", "account/.nacre"),
                              ("cases/c29.rs", "local-objects/job-records")):
            with self.subTest(path=path):
                self.assertNotIn(f'.join("{invalid}")', (nacre / path).read_text(encoding="utf-8"))

    def test_native_suite_stages_the_sidecar_package_before_running_cases(self):
        native = (ROOT / "ci/windows.ps1").read_text(encoding="utf-8")
        setup = native.split("function Initialize-Sidecar", 1)[1].split("function Invoke-RemotePipeTest", 1)[0]
        runner = (ROOT / "tools/windows/run-windows-all.ps1").read_text(encoding="utf-8")
        card_setup = runner.split("function Install-Sidecar", 1)[1].split("$repo = ", 1)[0]
        package_entries = re.findall(r"'(sidecar/[^']+)'", card_setup[card_setup.index("$bundle ="):])
        self.assertEqual(len(package_entries), 6)
        for entry in package_entries:
            self.assertIn(f"'{entry}'", setup)
        self.assertIn("Copy-Item -LiteralPath $bundle -Destination $package -Recurse", setup)
        self.assertIn("Copy-Item -LiteralPath $env:NACRE_TEST_BARE -Destination (Join-Path $package 'bare.exe')", setup)
        self.assertIn("$env:NACRE_TEST_SIDECAR_PACKAGE = $package", setup)
        self.assertRegex(native, r"Initialize-WindowsFixtures .+\n\s*\} @\([^\n]*'sidecar-setup'\)")
        self.assertRegex(native, r"Invoke-Step tests \{[\s\S]*?\} \(\$rustBuild \+ @\([^\n]*'fixture-setup'\)\)")

    def test_c28_registers_the_stop_child_under_the_same_name_on_windows(self):
        daemon_tests = ROOT / "crates/nacre/src/local/daemon/tests"
        windows = (daemon_tests / "windows.rs").read_text(encoding="utf-8")
        shared = re.search(r'#\[path = "([^"]+)"\]\s*mod stop;', windows)
        self.assertIsNotNone(shared)
        name = shared.group(1)
        self.assertIn(f'include!("{name}");', (daemon_tests / "stop.rs").read_text(encoding="utf-8"))
        helper = (daemon_tests / name).read_text(encoding="utf-8")
        self.assertRegex(helper, r'#\[test\]\s*#\[ignore = "[^"]+"\]\s*fn stop_fixture_child\(')
        for phase in ("prepare", "assign", "settle"):
            self.assertIn(f'"{phase}" =>', helper)
