#Requires -Version 7.0
<#
.SYNOPSIS
Build the single-executable AgentHub release of nacre for one Windows target.

.DESCRIPTION
Installs the sidecar's locked dependencies (unless -SkipNpm), then runs
packaging/bundle.py build: it packs the runtime payload for the target (Bare,
the sidecar, only this target's native addons, licenses including RandomX, the
build receipt and SKILL.md, never model weights), builds nacre.exe with the
payload and the long-path application manifest linked in, and refuses an
executable of 200 MiB or more. The artifact is target\agenthub\nacre-win32-<arch>.exe
with a JSON record beside it. Nothing is signed or published.

.EXAMPLE
pwsh -File packaging/windows/build.ps1 -Target aarch64-pc-windows-msvc
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('aarch64-pc-windows-msvc', 'x86_64-pc-windows-msvc')]
    [string] $Target,

    # Output folder. Defaults to target\agenthub in the checkout.
    [string] $OutDir,

    # Reuse sidecar\node_modules from an earlier npm ci of the same checkout.
    [switch] $SkipNpm,

    # Cargo parallel jobs.
    [string] $Jobs,

    # Python 3 to run the packer. Defaults to NACRE_TEST_PYTHON, then python, then python3.
    [string] $Python
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$packer = Join-Path $root 'packaging\bundle.py'
$manifest = Join-Path $PSScriptRoot 'nacre.exe.manifest'
if (-not $Python) { $Python = $env:NACRE_TEST_PYTHON }
if (-not $Python) {
    foreach ($name in 'python', 'python3') {
        $found = Get-Command -Name $name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($found) { $Python = $found.Source; break }
    }
}
if (-not $Python) { throw 'Python 3 is required: pass -Python or set NACRE_TEST_PYTHON.' }

Push-Location $root
try {
    if (-not $SkipNpm) {
        & npm.cmd --prefix sidecar ci --include=optional
    }
    $arguments = @('-B', '-I', $packer, 'build', '--target', $Target,
        '--link-arg', '/MANIFEST:EMBED', '--link-arg', "/MANIFESTINPUT:$manifest")
    if ($OutDir) {
        $arguments += @('--out-dir', $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutDir))
    }
    if ($Jobs) { $arguments += @('--jobs', $Jobs) }
    & $Python @arguments
} finally {
    Pop-Location
}
