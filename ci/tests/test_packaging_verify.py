"""Exercise the Windows AgentHub PowerShell lifecycle and payload checks without a Windows node."""

import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest

VERIFY = Path(__file__).resolve().parents[2] / "packaging/windows/verify.ps1"
PWSH = shutil.which("pwsh")
MAGIC = b"NACRE-BUNDLE-V1\n"

LOAD_FUNCTIONS = r"""
param([string] $Verify, [string] $Argument)
$ErrorActionPreference = 'Stop'
$tree = [System.Management.Automation.Language.Parser]::ParseFile($Verify, [ref]$null, [ref]$null)
foreach ($function in $tree.FindAll({
    param($item)
    $item -is [System.Management.Automation.Language.FunctionDefinitionAst]
}, $false)) {
    . ([scriptblock]::Create($function.Extent.Text))
}
"""

FAKE_NODE = r"""
$StartSeconds = 1
$results = [ordered]@{}
$script:Calls = @()
$script:Running = '{"ok":true,"data":{"kind":"full"}}'
$script:Unavailable = '{"ok":false,"error":{"code":"unavailable","message":"The local daemon is unavailable."}}'
$script:Node = [pscustomobject]@{
    HasExited = $false
    ExitCode = 0
    StandardOutput = [pscustomobject]@{}
    StandardError = [pscustomobject]@{}
}
$Node | Add-Member ScriptMethod WaitForExit { param($Milliseconds) return $this.HasExited }
$Node | Add-Member ScriptMethod Kill { param($Tree) $this.HasExited = $true }
$Node.StandardOutput | Add-Member ScriptMethod ReadLineAsync {
    $completion = [System.Threading.Tasks.TaskCompletionSource[string]]::new()
    $completion.SetResult($(if ($Argument -eq 'busy') { '{"ok":false,"error":{"code":"busy"}}' } else { $Running }))
    return $completion.Task
}
foreach ($reader in $Node.StandardOutput, $Node.StandardError) {
    $reader | Add-Member ScriptMethod ReadToEndAsync { return [System.Threading.Tasks.Task]::CompletedTask }
}
function Start-Node([string] $DataPath) { return $Node }
function Run([string[]] $Arguments, [string] $InputText = $null) {
    $script:Calls += $Arguments[0..1] -join ' '
    if ($Arguments[0] -eq 'dashboard') {
        if ($Argument -eq 'exited') { $Node.HasExited = $true }
        return @{ Code = 0; Out = '{"url":"http://127.0.0.1:1234/","expiresIn":30}' }
    }
    if ($Arguments[1] -eq 'stop') {
        $Node.HasExited = $true
        if ($Argument -eq 'shutdown-error') { $Node.ExitCode = 3 }
        return @{ Code = 0 }
    }
    if (-not $Node.HasExited) { return @{ Code = 0; Out = $Running } }
    if ($Argument -eq 'status-crash') { return @{ Code = 101; Out = '' } }
    if ($Argument -eq 'status-malformed') { return @{ Code = 2; Out = '{}' } }
    return @{ Code = 2; Out = $Unavailable }
}
$null = Verify-Lifecycle 'fixture'
@{ checks = $results; calls = $Calls } | ConvertTo-Json -Compress
"""


@unittest.skipUnless(PWSH, "PowerShell 7 is needed to exercise verify.ps1")
class PackagingVerifyTest(unittest.TestCase):
    def run_script(self, source, argument):
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "fixture.ps1"
            path.write_text(LOAD_FUNCTIONS + source, encoding="utf-8")
            run = subprocess.run([PWSH, "-NoProfile", "-File", str(path), str(VERIFY), str(argument)],
                                 capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(run.returncode, 0, run.stderr)
            return json.loads(run.stdout)

    def test_start_requires_this_child_to_be_ready_and_alive_before_stop(self):
        busy = self.run_script(FAKE_NODE, "busy")
        self.assertEqual(busy["checks"]["start-status"], "fail")
        self.assertEqual(busy["calls"], [])
        exited = self.run_script(FAKE_NODE, "exited")
        self.assertEqual(exited["checks"]["start-status"], "pass")
        self.assertEqual(exited["checks"]["stop"], "fail")
        self.assertNotIn("node stop", exited["calls"])

    def test_stop_requires_a_clean_child_exit_and_valid_unavailable_status(self):
        for case in ("clean", "shutdown-error", "status-crash", "status-malformed"):
            with self.subTest(case=case):
                result = self.run_script(FAKE_NODE, case)
                self.assertIn("node stop", result["calls"])
                self.assertEqual(result["checks"]["stop"], "pass" if case == "clean" else "fail")

    def test_payload_check_counts_verified_payloads_and_ignores_stray_markers(self):
        body = b"example body"
        header = json.dumps({"format": 1, "platform": "win32-arm64", "version": "1.2.3",
                             "files": [{"path": "example", "kind": "file", "size": len(body),
                                        "sha256": hashlib.sha256(body).hexdigest()}]}).encode()
        payload = MAGIC + struct.pack("<I", len(header)) + header + body
        check = """
$bytes = [System.IO.File]::ReadAllBytes($Argument)
Get-PayloadCount $bytes ([System.Text.Encoding]::ASCII.GetString($bytes))
"""
        with tempfile.TemporaryDirectory() as scratch:
            artifact = Path(scratch) / "test.exe"
            for content, count in ((MAGIC + b"\xff\xff" + payload, 1), (payload * 2, 2),
                                   (payload[:-1] + b"X", 0)):
                artifact.write_bytes(content)
                self.assertEqual(self.run_script(check, artifact), count)
