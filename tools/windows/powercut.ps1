[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Exercise', 'Verify', 'ObserveAccess', 'Plan')]
    [string] $Phase,
    [string] $Root,
    [string] $Exchange,
    [string] $CaseName = $env:LEDGER_CRASH_CASE,
    [string] $CutAt = $env:LEDGER_CRASH_BARRIER,
    [string] $Occurrence = $env:LEDGER_CRASH_OCCURRENCE,
    [string] $SeedGenerations = $env:LEDGER_CRASH_SEED,
    [string] $AcknowledgedGeneration = $env:LEDGER_CRASH_ACK
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

if ($Phase -eq 'Plan') {
    foreach ($side in 'Before', 'After') {
        foreach ($op in 'BootstrapDirectory', 'AcquireLease', 'BootstrapSlot', 'BootstrapFlush') {
            "$side($op) seed=0 occurrence=1"
            if ($op -in 'BootstrapSlot', 'BootstrapFlush') { "$side($op) seed=0 occurrence=2" }
        }
        foreach ($op in 'CreateStage', 'ResetSlot', 'WriteHeader', 'WritePayload', 'WriteStage',
            'SealStage', 'FlushStage', 'WriteIntent', 'FlushIntent', 'Rename', 'WriteCompletion', 'FlushCompletion') {
            foreach ($seed in 0, 1, 2) {
                "$side($op) seed=$seed occurrence=1"
                if ($op -eq 'FlushStage' -or ($seed -gt 0 -and $op -in 'WritePayload', 'WriteStage', 'FlushCompletion')) {
                    "$side($op) seed=$seed occurrence=2"
                }
            }
        }
        "$side(CleanStage) seed=1 occurrence=1"
        "$side(Link) seed=1 occurrence=1"
    }
    foreach ($seed in 0, 1, 2) { "Acknowledged seed=$seed occurrence=1" }
    return
}

if ([string]::IsNullOrWhiteSpace($Root)) { throw 'Supply a dedicated local NTFS fixture root' }
$rootItem = Get-Item -LiteralPath $Root
if (!$rootItem.PSIsContainer -or ($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'The fixture root must be an ordinary local directory'
}
$Root = $rootItem.FullName

function Wait-ForMarker([string] $Path) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while (!(Test-Path -LiteralPath $Path -PathType Leaf)) {
        if ($clock.Elapsed.TotalSeconds -ge 90) { throw "Timed out waiting for $Path" }
        Start-Sleep -Milliseconds 40
    }
}

function Write-Marker([string] $Path, [string] $Value) {
    [IO.File]::WriteAllText("$Path.tmp", $Value)
    [IO.File]::Move("$Path.tmp", $Path)
}

function Assert-AccessDenied([string] $Description, [scriptblock] $Operation) {
    try {
        & $Operation
    } catch {
        $errorObject = $_.Exception
        while ($null -ne $errorObject) {
            if ($errorObject.HResult -eq -2147024891) {
                Write-Output "Expected access denied, observed access denied for $Description"
                return
            }
            $errorObject = $errorObject.InnerException
        }
        throw
    }
    throw "Unexpected access for $Description"
}

function Assert-PrivateFile([string] $Path) {
    $shareAll = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
    foreach ($access in [IO.FileAccess]::Read, [IO.FileAccess]::Write) {
        Assert-AccessDenied "$access $Path" {
            [IO.File]::Open($Path, [IO.FileMode]::Open, $access, $shareAll).Dispose()
        }
    }
    Assert-AccessDenied "rename $Path" { [IO.File]::Move($Path, "$Path.observer-rename") }
    Assert-AccessDenied "delete $Path" { [IO.File]::Delete($Path) }
}

if ($Phase -eq 'ObserveAccess') {
    $who = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($who)
    if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Use the second standard test account'
    }
    if ([string]::IsNullOrWhiteSpace($Exchange)) { throw 'Supply the second SID exchange directory' }
    $Exchange = (Get-Item -LiteralPath $Exchange).FullName
    if ($Exchange -eq $Root) { throw 'The exchange directory must be separate from the test parent' }
    $control = Join-Path $Exchange 'observer-control'
    [IO.File]::WriteAllText($control, 'control')
    if ([IO.File]::ReadAllText($control) -ne 'control') { throw 'Control read failed' }
    [IO.File]::Move($control, "$control.renamed")
    [IO.File]::Delete("$control.renamed")
    [IO.Directory]::CreateDirectory((Join-Path $Root 'foreign-owner')) | Out-Null
    Write-Marker (Join-Path $Exchange 'ready') $who.User.Value
    Wait-ForMarker (Join-Path $Exchange 'request')
    $direct = Join-Path $Root 'private-first-byte.bin'
    $nested = Join-Path $Root 'private-dir\owned.bin'
    Assert-PrivateFile $direct
    Assert-PrivateFile $nested
    Write-Marker (Join-Path $Exchange 'empty-ok') 'passed'
    Wait-ForMarker (Join-Path $Exchange 'written')
    Assert-PrivateFile $direct
    Assert-PrivateFile $nested
    Write-Marker (Join-Path $Exchange 'written-ok') 'passed'
    return
}

if ($CaseName -cnotmatch '\A[a-z0-9][a-z0-9-]*\z') {
    throw 'Supply a unique lowercase name with -CaseName'
}
if ($CutAt -cnotmatch '\A(?:Acknowledged|(?:Before|After)\([A-Za-z]+\))\z') {
    throw 'Set -CutAt to one of the barriers listed by -Phase Plan'
}
if ([string]::IsNullOrEmpty($Occurrence)) { $Occurrence = '1' }
if ([string]::IsNullOrEmpty($SeedGenerations)) { $SeedGenerations = '0' }
if ($Occurrence -notmatch '\A[1-9][0-9]*\z' -or $SeedGenerations -notmatch '\A[012]\z') {
    throw 'Supply a positive occurrence and seed generation count 0, 1, or 2'
}

if ($Phase -eq 'Exercise') {
    if (Get-ChildItem -LiteralPath $Root -Force | Select-Object -First 1) {
        throw 'Use a fresh, empty directory on the disposable VM test volume for every trial'
    }
} elseif ($AcknowledgedGeneration -notmatch '\A[0-3]\z' -or
          [int] $AcknowledgedGeneration -gt ([int] $SeedGenerations + 1)) {
    throw 'Set -AcknowledgedGeneration to the highest acknowledgement in the host log, or 0 if absent'
}

$env:NACRE_TEST_CRASH_ROOT = $Root
$env:LEDGER_CRASH_PHASE = $Phase
$env:LEDGER_CRASH_CASE = $CaseName
$env:LEDGER_CRASH_BARRIER = $CutAt
$env:LEDGER_CRASH_OCCURRENCE = $Occurrence
$env:LEDGER_CRASH_SEED = $SeedGenerations
$env:LEDGER_CRASH_ACK = $AcknowledgedGeneration

# Resolve the test executable from Cargo rather than depending on a target
# directory layout or accidentally executing a different MSVC architecture.
$messages = cargo test --locked -p nacre-host --test windows_commit --no-run --message-format=json
if ($LASTEXITCODE -ne 0) { throw "Cargo failed with exit $LASTEXITCODE" }
$testBinaries = @($messages | ForEach-Object {
    $message = ConvertFrom-Json -InputObject $_
    if ($message.reason -eq 'compiler-artifact' -and $message.target.name -eq 'windows_commit' -and $message.executable) {
        $message.executable
    }
})
if ($testBinaries.Count -ne 1) { throw 'Expected exactly one windows_commit test executable' }
if ($Phase -eq 'Exercise') {
    & $testBinaries[0] --exact powercut_guest_driver --ignored --nocapture --test-threads=1
    throw 'The exercise returned without a host power cut'
}

$verification = & $testBinaries[0] --exact powercut_guest_driver --ignored --nocapture --test-threads=1
$verifyExit = $LASTEXITCODE
$verification | Write-Output
if ($verifyExit -ne 0) { throw "Verify failed with exit $verifyExit" }
$record = '^LEDGER VERIFIED ' + [regex]::Escape($CaseName) + ' [0-3]$'
if (@($verification | Where-Object { $_ -cmatch $record }).Count -ne 1) {
    throw 'Expected one ledger power-cut verification record'
}
