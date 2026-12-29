#Requires -Version 7.0
param(
    [Parameter(Mandatory)] [string] $Request,
    [switch] $ExecuteRun
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
if (!$IsWindows -or ![Environment]::Is64BitProcess) { throw 'Use 64-bit PowerShell 7 on Windows 11.' }
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $owner = $identity.User
    if (![Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'The job-free fixture controller requires elevation.'
    }
} finally { $identity.Dispose() }

. (Join-Path $PSScriptRoot '../../../ci/windows-fixtures.ps1')
. (Join-Path $PSScriptRoot 'run.ps1')
. (Join-Path $PSScriptRoot 'provision.ps1')
if (!('AgentFixturePaths' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot 'Native.cs') }
if (!('AgentFixturePaths' -as [type]).GetField('FixtureVersion') -or [AgentFixturePaths]::FixtureVersion -ne 18) {
    throw 'Stale loaded fixture helpers. Run in a fresh PowerShell process.'
}

$plan = ConvertFrom-Json -AsHashtable ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Request)))
if ($plan.id -cnotmatch '^[a-f0-9]{32}$' -or $plan.owner -cne $owner.Value -or $plan.options.Phase -cnotin @('All', 'Run')) {
    throw 'Invalid job-free fixture request.'
}
$name = "Nacre-W23F-job-free-$($plan.id)"
$directory = Get-AgentFixtureRerunDirectory
if (!(Test-AgentFixturePathPresent $directory)) {
    try { $null = [AgentFixtureNative]::CreateOwnedDirectory($directory, $owner.Value) }
    catch {
        if ($_.Exception.GetBaseException() -isnot [ComponentModel.Win32Exception] -or
            $_.Exception.GetBaseException().NativeErrorCode -ne 183) { throw }
    }
}
Assert-AgentFixturePrivateDirectory $directory
$journal = Join-Path $directory "$name.json"

if ($ExecuteRun) {
    $record = Read-AgentFixtureJournal $journal
    if ($record.name -cne $name -or $record.description -cne "Nacre fixture run $($plan.id)" -or
        $record.sid -cne $owner.Value -or $record.state_directory -cne $plan.options.StateDirectory -or
        !$record.arguments.EndsWith(" -ExecuteRun -Request $Request", [StringComparison]::Ordinal)) {
        throw "Job-free task '$name' has a different run record."
    }
    $task = Get-AgentFixtureOwnedTask $record
    if (!$task -or $task.State -ne 'Running') { throw "Owned scheduled task '$name' is not running." }
    $options = $plan.options
    $primary = $null
    try { & (Join-Path $PSScriptRoot 'fixtures.ps1') @options -JobFreeOnly }
    catch { $primary = $_ }
    try {
        # Task Scheduler lets this final action unregister its own definition.
        $owned = Get-AgentFixtureOwnedTask $record
        if ($owned) { Unregister-ScheduledTask -InputObject $owned -Confirm:$false }
        if (Get-AgentFixtureOwnedTask $record) { throw "Job-free task '$name' remains registered." }
        $id = [AgentFixtureNative]::PathIdentity($journal, $false)
        [AgentFixtureNative]::DeleteFixturePath($journal, $id, $false)
        if (Test-AgentFixturePathPresent $journal) { throw "Rerun journal '$journal' remains." }
    } catch {
        if ($primary) { throw "Fixture failure. $($primary.Exception.Message) Task cleanup incomplete. $_" }
        throw "Task cleanup incomplete. $_"
    }
    if ($primary) { throw $primary }
    return
}

$action = New-AgentFixtureRerunAction $PSCommandPath $Request $plan.repo
$principal = New-ScheduledTaskPrincipal -UserId $owner.Value -LogonType S4U -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
$record = New-AgentFixtureTaskRecord $name $plan.id $owner.Value $action 'S4U' 'Highest'
$record.state_directory = $plan.options.StateDirectory
$definition = New-ScheduledTask -Action $action -Principal $principal -Settings $settings -Description $record.description
$lease = [Threading.Mutex]::new($false, "Global\$name")
$acquired = $false
try {
    try { $acquired = $lease.WaitOne(0) }
    catch [Threading.AbandonedMutexException] { $acquired = $true }
    if (!$acquired -or (Test-AgentFixturePathPresent $journal)) { throw "Job-free run '$name' already has a journal." }
    Write-AgentFixtureJournal $record "$journal.tmp" $journal
    try {
        Assert-AgentFixtureTaskNameAvailable $name '\'
        $null = Register-ScheduledTask -TaskPath '\' -TaskName $name -InputObject $definition
        $owned = Get-AgentFixtureOwnedTask $record
        if (!$owned) { throw "Registered job-free task '$name' is absent." }
        Start-ScheduledTask -InputObject $owned
        $name
    } catch {
        $primary = $_
        try {
            Remove-FixtureTask $record
            $id = [AgentFixtureNative]::PathIdentity($journal, $false)
            [AgentFixtureNative]::DeleteFixturePath($journal, $id, $false)
        } catch { throw "Job-free launch failed. $($primary.Exception.Message) Task cleanup incomplete. $_" }
        throw $primary
    }
} finally {
    if ($acquired) { $lease.ReleaseMutex() }
    $lease.Dispose()
}
