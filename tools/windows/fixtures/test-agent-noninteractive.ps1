#Requires -Version 7.0
param(
    [Parameter(Mandatory)] [string] $StateDirectory,
    [Parameter(Mandatory)] [string] $SummaryPath,
    [string] $BuildDirectory,
    [string] $Target
)

$ErrorActionPreference = 'Stop'
$caseName = 'pilot_agent_native_isolation'
$launcher = $env:NACRE_TEST_AGENT_LAUNCHER
try {
    # Exercise the standard-account broker on its inherited desktop without a debugger.
    Remove-Item Env:NACRE_TEST_AGENT_LAUNCHER -ErrorAction SilentlyContinue
    & (Join-Path $PSScriptRoot 'fixtures.ps1') @PSBoundParameters -Phase Run -Test $caseName
} finally {
    $env:NACRE_TEST_AGENT_LAUNCHER = $launcher
}

$receipt = Get-Content -Raw -LiteralPath $SummaryPath | ConvertFrom-Json -AsHashtable
$rows = @($receipt.tests | Where-Object test -CEQ $caseName)
if ($rows.Count -ne 1 -or $rows[0].status -cne 'passed' -or
    $rows[0]['harness_pass'] -isnot [bool] -or !$rows[0]['harness_pass'] -or
    $rows[0]['qualification'] -or $rows[0]['cleanup_error'] -or
    $rows[0].output -cnotmatch "(?m)^Non-interactive window station '(?<station>[^'\\\r\n]+)'; inherited worker desktop '\k<station>\\[^'\r\n]+'\.\r?$" -or
    $rows[0].output -cnotmatch '(?m)^Suspended worker token LpacRegistryRead, capabilities S-1-15-3-1024-(?:[0-9]+-){7}[0-9]+\.\r?$' -or
    $rows[0].output -cnotmatch '(?m)^Suspended worker job has kill on close, active process limit 1 and no breakaway\.\r?$' -or
    $rows[0].output -cnotmatch '(?m)^Broker verified the exact worker receipt bytes\.\r?$' -or
    $rows[0].output -cnotmatch '(?m)^After grant\. Controller AccessCheck receipt mask 0x00120089: access status True, granted 0x00120089\.\r?$' -or
    !$rows[0].output.Contains('exited 0 after suspended access checks.')) {
    throw "Expected an LPAC worker exit and verified receipt with registryRead and a one-process job on the inherited desktop. See '$SummaryPath'."
}
Write-Host 'The LPAC worker exited cleanly from a non-interactive window station and the broker verified its receipt.'
