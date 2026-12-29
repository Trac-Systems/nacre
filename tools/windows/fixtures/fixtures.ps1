#Requires -Version 7.0
[CmdletBinding()]
param(
    [ValidateSet('All', 'Prepare', 'Run', 'Remove', 'LegacyCleanup')]
    [string] $Phase = 'All',
    [string] $StateDirectory,
    [string] $BuildDirectory,
    [ValidateRange(1, [long]::MaxValue)]
    [long] $BuildReserveBytes = 12GB,
    [ValidateSet('aarch64-pc-windows-msvc', 'x86_64-pc-windows-msvc')]
    [string] $Target,
    [string] $Bare,
    [string] $Python,
    [string] $TokenizerDirectory,
    [string] $AgentLauncher,
    [string] $SummaryPath,
    [string[]] $Test,
    [switch] $JobFreeOnly,
    [switch] $InteractiveConsole,
    [switch] $AgentLoaderSnaps,
    [ValidateSet('AppContainer', 'Lpac', 'LpacRegistryRead', 'LpacRegistryReadCom', IgnoreCase = $false)]
    [string] $AgentContainer = 'LpacRegistryRead',
    [ValidateSet('Baseline', 'ObserverToken', 'NoJob', 'DefaultHandles', 'NoPolicies', 'Controller', 'NoJobController',
        'NoAttributes', 'ChildPolicyOnly', 'ChildPolicyHandles', 'ChildPolicyContainer', 'WindowlessChildPolicy',
        'JobChildControl', 'JobChildDenial', IgnoreCase = $false)]
    [string] $AgentStartupTrial,
    [switch] $RemoveLegacy,
    [ValidateRange(1, [int]::MaxValue)]
    [int] $ProfileUnloadTimeoutSeconds = 30
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
Set-StrictMode -Version 3
if (!$IsWindows -or ![Environment]::Is64BitProcess) { throw 'Use 64-bit PowerShell 7 on Windows 11.' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $owner = $identity.User
    $defaultFileOwner = $identity.Owner
    if (![Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'The fixture controller requires elevation.'
    }
} finally { $identity.Dispose() }
if ($JobFreeOnly -and $Test) { throw 'Choose either -JobFreeOnly or exact names with -Test.' }
if ($PSBoundParameters.ContainsKey('AgentContainer') -and
    (!$AgentLoaderSnaps -or $Phase -ne 'Run' -or !$Test -or $Test.Count -ne 1 -or $Test[0] -cne 'pilot_agent_native_isolation')) {
    throw '-AgentContainer requires -Phase Run -Test pilot_agent_native_isolation -AgentLoaderSnaps.'
}
if ($AgentStartupTrial -and (!$AgentLoaderSnaps -or $Phase -ne 'Run' -or
    !$Test -or $Test.Count -ne 1 -or $Test[0] -cne 'pilot_agent_native_isolation' -or
    $PSBoundParameters.ContainsKey('AgentContainer'))) {
    throw '-AgentStartupTrial requires -Phase Run -Test pilot_agent_native_isolation -AgentLoaderSnaps with the default container selection.'
}
if ($AgentLoaderSnaps -and ($AgentLauncher -or $env:NACRE_TEST_AGENT_LAUNCHER)) {
    throw '-AgentLoaderSnaps requires the built-in agent launcher.'
}
if ($RemoveLegacy -and $Phase -ne 'LegacyCleanup') { throw '-RemoveLegacy requires -Phase LegacyCleanup.' }

$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../..'))
$ciHelpers = Join-Path $repo 'ci/windows-fixtures.ps1'
. $ciHelpers
. (Join-Path $PSScriptRoot 'provision.ps1')
. (Join-Path $PSScriptRoot 'run.ps1')
. (Join-Path $PSScriptRoot 'legacy-cleanup.ps1')
if (!('AgentFixturePaths' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot 'Native.cs') }
if (!('AgentFixturePaths' -as [type]).GetField('FixtureVersion') -or [AgentFixturePaths]::FixtureVersion -ne 18) {
    throw 'Stale loaded fixture helpers. Run in a fresh PowerShell process.'
}
$script:observerProcesses = @{}

if (!$Target) {
    $Target = switch ([Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture) {
        Arm64 { 'aarch64-pc-windows-msvc' }
        X64 { 'x86_64-pc-windows-msvc' }
        default { throw 'Use ARM64 or x64 PowerShell.' }
    }
}
if (!$StateDirectory) { $StateDirectory = Join-Path $env:ProgramData 'Nacre-W23F' }
$StateDirectory = [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($StateDirectory))
$stateFile = Join-Path $StateDirectory 'state.json'
$pendingProfiles = Join-Path $env:ProgramData "Nacre-W23F-pending-$($owner.Value)"
if ($BuildDirectory) {
    $BuildDirectory = [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($BuildDirectory))
    $statePrefix = $StateDirectory.TrimEnd('\') + '\'
    if ($BuildDirectory -ieq $StateDirectory -or $BuildDirectory.StartsWith($statePrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Pass a shared -BuildDirectory outside the disposable state directory.'
    }
}
if (!$SummaryPath) { $SummaryPath = Join-Path $repo ".local/windows-fixtures-$Target.json" }
$SummaryPath = [IO.Path]::GetFullPath($SummaryPath)
if ($SummaryPath.StartsWith($StateDirectory.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Keep the results file outside the disposable state directory.'
}
if (!$TokenizerDirectory) {
    $TokenizerDirectory = $env:NACRE_TEXT_TOKENIZER_DIR
    if (!$TokenizerDirectory) { $TokenizerDirectory = Join-Path $repo '.local/inputs/tokenizer' }
}

$cleanupErrors = [Collections.Generic.List[string]]::new()
$profileCleanup = [Collections.Generic.List[object]]::new()
$hostDeferrals = [Collections.Generic.List[object]]::new()
$profileUnloadTimeout = [timespan]::FromSeconds($ProfileUnloadTimeoutSeconds)
$runSummary = $null
$removeSummaryRequested = $Phase -eq 'Remove' -and $PSBoundParameters.ContainsKey('SummaryPath')
$writeRemoveSummary = $false
if ($Phase -eq 'Remove') {
    try {
        foreach ($issue in @(Clear-AgentFixtureReruns)) { $cleanupErrors.Add($issue) }
    } catch { $cleanupErrors.Add($_.Exception.Message) }
}
$state = $null
$observerPassword = $null
$mayRemove = $false
$locationPushed = $false
$lock = $null
$pin = $null
$locked = $false
$deleteDirectory = $false
$primary = $null
try {
    if ($Phase -in @('Prepare', 'All')) {
        $earlierIssues = @(Clear-AgentFixturePendingProfiles -UnloadTimeout $profileUnloadTimeout `
            -Diagnostics $profileCleanup -WarnOnTimeout)
        if ($earlierIssues.Count) { throw ($earlierIssues -join [Environment]::NewLine) }
    }
    if (!(Test-AgentFixturePathPresent $StateDirectory)) {
        if ($Phase -eq 'Run') { throw 'Run Prepare before Run.' }
        $writeRemoveSummary = $removeSummaryRequested
        if ($Phase -in @('All', 'Prepare')) {
            $directoryId = [AgentFixtureNative]::CreateOwnedDirectory($StateDirectory, $owner.Value)
        }
    } elseif ($Phase -in @('All', 'Prepare')) {
        throw "Fixture state directory '$StateDirectory' already exists. Use Run or Remove."
    } else {
        $directoryId = [AgentFixtureNative]::PathIdentity($StateDirectory, $true)
    }

    if (Test-AgentFixturePathPresent $StateDirectory) {
        Assert-AgentFixturePrivateDirectory $StateDirectory
        $lock = [Threading.Mutex]::new($false, "Global\Nacre-W23F-$directoryId")
        try { $locked = $lock.WaitOne(0) }
        catch [Threading.AbandonedMutexException] { $locked = $true }
        if (!$locked) { throw "Fixture state '$StateDirectory' is in use." }
        $pin = [AgentFixtureNative]::PinFixturePath($StateDirectory, $directoryId, $true)
        if ($Phase -in @('Prepare', 'All')) {
            $id = [Guid]::NewGuid().ToString('N')
            $state = @{
                version = 2; id = $id; owner = $owner.Value; account = 'nw23f-' + $id.Substring(0, 14)
                sid = ''; images = @(); image_ids = @{}; attached_image_ids = @{}; attached_devices = @{}; volumes = @{}
                tasks = @{}; profile_controls = @{}; processes = @{}; process_roots = @{}
                variables = @{}; issues = @{}; prepared = $false; owns_directory = $true; directory_id = $directoryId
            }
            Save-State
            $mayRemove = $true
            $observerPassword = New-AgentFixturePassword
            Initialize-AgentFixture $observerPassword
            if ($Phase -eq 'Prepare' -and $state.issues.Count) {
                $details = $state.issues.GetEnumerator() | ForEach-Object { "$($_.Key) $($_.Value)" }
                throw "Fixture preparation failed. $($details -join [Environment]::NewLine)"
            }
            $state.prepared = $true
            Save-State
            $mayRemove = $Phase -eq 'All'
        } elseif ($Phase -eq 'LegacyCleanup') {
            # Inventory must not publish or discard a staged journal.
            if (Test-AgentFixturePathPresent $stateFile) {
                $state = Read-AgentFixtureJournal $stateFile
                Assert-AgentFixtureStateRecord $state $directoryId
            }
            Invoke-AgentFixtureLegacyCleanup $state -RemoveLegacy:$RemoveLegacy
        } else {
            $state = Read-AgentFixtureState $directoryId
            if (!$state) { throw "'$StateDirectory' has no verified fixture journal." }
            $mayRemove = $Phase -eq 'Remove'
        }

        if ($Phase -in @('All', 'Run')) {
            if ($state.version -ne 2 -or !$state.prepared) {
                throw 'Fixture state is stale or preparation was interrupted. Run Remove, then Prepare.'
            }
            Assert-AgentFixtureExternalPath $SummaryPath
            if ($BuildDirectory) { Assert-AgentFixtureExternalPath $BuildDirectory }
            Push-Location -LiteralPath $repo
            $locationPushed = $true
            Invoke-AgentFixture -ObserverPassword $observerPassword -RunSummary ([ref] $runSummary)
        }
        if ($Phase -eq 'Prepare') {
            foreach ($issue in $state.issues.GetEnumerator()) { Write-Host "$($issue.Key) $($issue.Value)" }
            Write-Host "Prepared fixtures recorded in $stateFile"
        }
    }
} catch { $primary = $_ }
finally {
    if ($locationPushed) { Pop-Location }
    try {
        if ($mayRemove) {
            if ($removeSummaryRequested) {
                try {
                    Assert-AgentFixtureExternalPath $SummaryPath
                    $writeRemoveSummary = $true
                } catch { $cleanupErrors.Add($_.Exception.Message) }
            }
            Remove-AgentFixture $profileCleanup $profileUnloadTimeout
            $deleteDirectory = $state['owns_directory']
        }
    } catch { $cleanupErrors.Add($_.Exception.Message) }
    finally {
        if ($observerPassword) { $observerPassword.Dispose() }
        if ($pin) { $pin.Dispose() }
        try {
            if ($deleteDirectory) {
                [AgentFixtureNative]::DeleteFixturePath($StateDirectory, $directoryId, $true)
                if (Test-AgentFixturePathPresent $StateDirectory) { throw "Fixture directory '$StateDirectory' is pending deletion." }
            }
        } catch { $cleanupErrors.Add($_.Exception.Message) }
        finally {
            if ($locked) { $lock.ReleaseMutex() }
            if ($lock) { $lock.Dispose() }
        }
    }
    if (($Phase -eq 'All' -and $state -and $state['sid']) -or $Phase -eq 'Remove') {
        try {
            $requiredSid = if ($state -and $state['sid']) { $state.sid }
            $fixturePids = @($PID)
            if ($state -and $state['processes']) {
                $fixturePids += @($state.processes.Values | ForEach-Object { $_['pid'] } | Where-Object { $_ })
            }
            foreach ($issue in @(Clear-AgentFixturePendingProfiles -RequiredSid $requiredSid `
                -UnloadTimeout $profileUnloadTimeout -Diagnostics $profileCleanup -HostDeferrals $hostDeferrals `
                -FixtureProcessIds $fixturePids)) {
                $cleanupErrors.Add($issue)
            }
        } catch { $cleanupErrors.Add($_.Exception.Message) }
    }
}
if (($Phase -eq 'All' -and $runSummary) -or $writeRemoveSummary) {
    $summary = if ($runSummary) { $runSummary } else {
        [ordered]@{ target = $Target; owner_sid = $owner.Value; observer_sid = if ($state) { $state.sid }
            fixture_version = [AgentFixturePaths]::FixtureVersion }
    }
    if ($summary.observer_sid) {
        $sid = $summary.observer_sid
        try {
            $pending = @(Invoke-AgentFixturePendingProfileJournal {
                foreach ($name in @("$sid.json", "$sid.json.tmp")) {
                    if (Test-AgentFixturePathPresent (Join-Path $pendingProfiles $name)) { $name }
                }
            })
            $retired = @($profileCleanup | Where-Object { $_.sid -ceq $sid -and $_.status -ceq 'retired' })
            $summary.observer_profile_retirement = [ordered]@{
                pending_journals = $pending
                retired_same_run = !$primary -and !$cleanupErrors.Count -and !$pending.Count -and $retired.Count -gt 0
            }
        } catch { $cleanupErrors.Add("Verify observer profile retirement. $($_.Exception.Message)") }
    }
    $summary.phase = $Phase
    $summary.cleanup_issues = @($cleanupErrors.ToArray())
    if ($Phase -eq 'Remove' -and $primary) { $summary.cleanup_issues = @($primary.Exception.Message) + $summary.cleanup_issues }
    $summary.observer_profile_cleanup = $profileCleanup.ToArray()
    $summary.host_deferrals = $hostDeferrals.ToArray()
    try { Write-AgentFixtureSummary $summary }
    catch { $cleanupErrors.Add("Write cleanup summary. $($_.Exception.Message)") }
}
if ($Phase -eq 'Remove') {
    if ($primary) { $cleanupErrors.Insert(0, $primary.Exception.Message) }
    if ($cleanupErrors.Count) {
        $directoryStatus = try {
            if (Test-AgentFixturePathPresent $StateDirectory) { 'State directory remains.' }
            else { 'State directory is absent and Prepare can reuse the path.' }
        } catch { "State directory status could not be verified. $($_.Exception.Message)" }
        throw "Remove incomplete for '$StateDirectory'. $directoryStatus $($cleanupErrors -join ' ')"
    }
    if ($hostDeferrals.Count) {
        Write-Host "Remove finished with $($hostDeferrals.Count) observer profile retirement deferral(s). The pending journals will be retried."
    } elseif ($state -and !$state['owns_directory']) {
        Write-Host "Remove complete. All recorded resources are gone. The unowned directory '$StateDirectory' remains."
    } else {
        Write-Host "Remove complete. All recorded resources are gone. '$StateDirectory' is absent."
    }
    return
}
if ($cleanupErrors.Count) {
    $message = "Cleanup incomplete. $($cleanupErrors -join [Environment]::NewLine)"
    if ($primary) { $message = "Fixture failure. $($primary.Exception.Message)$([Environment]::NewLine)$message" }
    throw $message
}
if ($Phase -eq 'LegacyCleanup') { Get-AgentFixtureLegacyPendingProfileInventory }
if ($primary) { throw $primary }
