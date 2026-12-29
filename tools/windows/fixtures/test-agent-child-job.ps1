#Requires -Version 7.4
param(
    [ValidateSet('aarch64-pc-windows-msvc', 'x86_64-pc-windows-msvc')]
    [string] $Target
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
Set-StrictMode -Version 3
if (!$IsWindows -or ![Environment]::Is64BitProcess) { throw 'Use 64-bit PowerShell 7 on Windows 11.' }
if (!$Target) {
    $Target = switch ([Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture) {
        Arm64 { 'aarch64-pc-windows-msvc' }
        X64 { 'x86_64-pc-windows-msvc' }
        default { throw 'Use ARM64 or x64 PowerShell.' }
    }
}

. (Join-Path $PSScriptRoot 'run.ps1')
if (!('AgentFixturePaths' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot 'Native.cs') }
if (!('AgentFixturePaths' -as [type]).GetField('FixtureVersion') -or [AgentFixturePaths]::FixtureVersion -ne 18) {
    throw 'Stale loaded fixture helpers. Run in a fresh PowerShell process.'
}
$rustc = (Get-Command rustc.exe -CommandType Application).Source
$scratch = [IO.Directory]::CreateTempSubdirectory('nacre-agent-child-')
try {
    $probe = Join-Path $scratch.FullName 'child-probe.exe'
    $arguments = Get-AgentFixtureAgentChildProbeArguments $probe $Target
    & $rustc @arguments
    if ($LASTEXITCODE) { throw "Compiling the agent child probe exited $LASTEXITCODE." }
    [AgentFixtureNative]::RunAgentJobChildProbe($probe)
} finally {
    Remove-Item -LiteralPath $scratch.FullName -Recurse -Force
}
