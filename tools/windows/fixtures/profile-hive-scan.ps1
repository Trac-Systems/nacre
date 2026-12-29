#Requires -Version 7.0
param(
    [Parameter(Mandatory)] [ValidatePattern('^S-1-5-21-(?:[0-9]+-){3}[0-9]+$')] [string] $Sid,
    [Parameter(Mandatory)] [ValidateRange(1, [int]::MaxValue)] [int] $BudgetMs,
    [Parameter(Mandatory)] [ValidateRange(1, [int]::MaxValue)] [int] $PerHandleMs
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
if (!$IsWindows -or ![Environment]::Is64BitProcess) { throw 'Use 64-bit PowerShell on Windows.' }
Add-Type -Path (Join-Path $PSScriptRoot 'ProfileHandles.cs')
$inventory = [AgentFixtureProfileHandles]::Scan($Sid, $BudgetMs, $PerHandleMs)
$output = [IO.StreamWriter]::new([Console]::OpenStandardOutput(), [Text.UTF8Encoding]::new($false))
try { $output.WriteLine((ConvertTo-Json -InputObject $inventory -Depth 6 -Compress)) }
finally { $output.Dispose() }
