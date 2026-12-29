#Requires -Version 7.0
<#
.SYNOPSIS
Check one revision's Windows release evidence.

.DESCRIPTION
Runs tools/windows/qualify.py, which reads every report.json under -Evidence and
refuses absent, duplicate, stale, skipped, failed and malformed evidence. Native
Intel/AMD Windows cells are listed as accepted gaps, never as verified. Exit 0
means QUALIFIED, 1 means OPEN and 2 means a bad invocation. Nothing is released
or published.

.EXAMPLE
pwsh -File tools/windows/qualify.ps1 -Revision (git rev-parse HEAD) -Evidence .local/ci-results
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $Revision,

    [Parameter(Mandatory)]
    [string] $Evidence,

    # Also write the qualification record to this new file.
    [string] $Record,

    # Python 3 to run the checker. Defaults to NACRE_TEST_PYTHON, then python, then python3.
    [string] $Python
)

$ErrorActionPreference = 'Stop'
# The checker's exit code is the result, so read it rather than throw on it.
$PSNativeCommandUseErrorActionPreference = $false

$checker = Join-Path $PSScriptRoot 'qualify.py'
if (-not $Python) { $Python = $env:NACRE_TEST_PYTHON }
if (-not $Python) {
    foreach ($name in 'python', 'python3') {
        $found = Get-Command -Name $name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($found) { $Python = $found.Source; break }
    }
}
if (-not $Python) { throw 'Python 3 is required: pass -Python or set NACRE_TEST_PYTHON.' }

$paths = $ExecutionContext.SessionState.Path
$arguments = @(
    '-B', '-I', $checker,
    '--revision', $Revision.Trim(),
    '--evidence', $paths.GetUnresolvedProviderPathFromPSPath($Evidence)
)
if ($Record) { $arguments += @('--record', $paths.GetUnresolvedProviderPathFromPSPath($Record)) }

& $Python @arguments
exit $LASTEXITCODE
