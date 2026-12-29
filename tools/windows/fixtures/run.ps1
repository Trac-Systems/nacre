function New-AgentFixtureTaskRecord {
    param([string] $Name, [string] $RunId, [string] $Sid, $Action, [string] $LogonType, [string] $RunLevel)
    @{
        name = $Name; path = '\'; description = "Nacre fixture run $RunId"
        sid = $Sid; logon = $LogonType; level = $RunLevel
        execute = $Action.Execute; arguments = $Action.Arguments; directory = $Action.WorkingDirectory
    }
}

function Assert-AgentFixtureTaskNameAvailable {
    param([string] $Name, [string] $Path)
    if (Get-ScheduledTask | Where-Object { $_.TaskPath -ieq $Path -and $_.TaskName -ieq $Name }) {
        throw "Task name '$Path$Name' is already registered."
    }
}

function Get-AgentFixtureOwnedTask {
    param($Record)
    $found = @(Get-ScheduledTask | Where-Object { $_.TaskPath -ieq $Record.path -and $_.TaskName -ieq $Record.name })
    if (!$found.Count) { return }
    $task = $found[0]
    $actions = @($task.Actions)
    $user = [string]$task.Principal.UserId
    if ($user -notmatch '^S-1-') {
        $user = ([Security.Principal.NTAccount]::new($user)).Translate([Security.Principal.SecurityIdentifier]).Value
    }
    if ($found.Count -ne 1 -or $task.Description -cne $Record.description -or
        $user -cne $Record.sid -or [string]$task.Principal.LogonType -ne $Record.logon -or
        [string]$task.Principal.RunLevel -ne $Record.level -or $actions.Count -ne 1 -or
        $actions[0].Execute -cne $Record.execute -or $actions[0].Arguments -cne $Record.arguments -or
        $actions[0].WorkingDirectory -cne $Record.directory) {
        throw "Task '$($Record.path)$($Record.name)' does not match the recorded run, principal or action."
    }
    $task
}

function Stop-AgentFixtureOwnedTask {
    param($Record, [int] $ExitGraceSeconds)
    $task = Get-AgentFixtureOwnedTask $Record
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while ($task -and $task.State -in @('Running', 'Queued') -and $clock.Elapsed.TotalSeconds -lt $ExitGraceSeconds) {
        Start-Sleep -Milliseconds 100
        $task = Get-AgentFixtureOwnedTask $Record
    }
    if (!$task -or $task.State -notin @('Running', 'Queued')) { return }
    Stop-ScheduledTask -InputObject $task
    $clock.Restart()
    do {
        $task = Get-AgentFixtureOwnedTask $Record
        if (!$task -or $task.State -notin @('Running', 'Queued')) { return }
        if ($clock.Elapsed.TotalSeconds -ge 15) { throw "Task '$($Record.name)' did not stop." }
        Start-Sleep -Milliseconds 100
    } while ($true)
}

function Remove-FixtureTask {
    param($Record, [int] $ExitGraceSeconds = 0)
    Stop-AgentFixtureOwnedTask $Record $ExitGraceSeconds
    $task = Get-AgentFixtureOwnedTask $Record
    if ($task) {
        if ($task.State -in @('Running', 'Queued')) { throw "Task '$($Record.name)' is active again." }
        Unregister-ScheduledTask -InputObject $task -Confirm:$false
    }
    if (Get-AgentFixtureOwnedTask $Record) { throw "Task '$($Record.name)' remains registered." }
}

function Start-AgentFixtureObserverProcess {
    param($Record, [Security.SecureString] $Password)
    if ($script:observerProcesses.ContainsKey($Record.name)) {
        throw "Observer '$($Record.name)' already has an open profile lease."
    }
    $lease = [AgentFixtureNative]::LoadObserverProfile($state.account, $Record.sid, $Password)
    $script:observerProcesses[$Record.name] = $lease
    $lease.Start($Record.execute, $Record.configuration, $Record.failure, $Record.directory, $Record['startup_trial'])
    if ($null -ne $lease.ObserverInJobBeforeAssignment) {
        Write-Host "Suspended observer in a job before fixture assignment: $($lease.ObserverInJobBeforeAssignment)."
    }
}

function Stop-AgentFixtureObserverLaunch {
    param($Record, [int] $ExitGraceSeconds)
    if (!$Record['direct_observer']) {
        Stop-AgentFixtureOwnedTask $Record $ExitGraceSeconds
        return
    }
    $lease = $script:observerProcesses[$Record.name]
    if ($lease) {
        $lease.Close($ExitGraceSeconds * 1000)
        $script:observerProcesses.Remove($Record.name)
    } else {
        # A previous controller's job closes on process exit. Verify its observer has drained.
        $live = Get-AgentFixtureObserverProcesses $Record.sid
        if ($live.matches.Count) {
            throw "Observer '$($Record.sid)' still has processes. Retry Remove after they exit."
        }
    }
}

function Get-AgentFixtureProfileStatus {
    param($Record, [string] $Status)
    $path = Join-Path $Record.status_path $Status
    if (!(Test-AgentFixturePathPresent $path)) { return $false }
    $attributes = [IO.File]::GetAttributes($path)
    if ($attributes -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Directory) -or
        [IO.File]::ReadAllText($path).Trim() -cne $Record.package) {
        throw "Unexpected AppContainer status at '$path' for '$($Record.profile)'."
    }
    $true
}

function Close-AgentFixtureObserverTask {
    param([string] $Name)
    try { Close-AgentFixtureObserverTaskCore $Name }
    catch {
        $primary = $_
        $lease = $script:observerProcesses[$Name]
        if ($lease) {
            try {
                $lease.Dispose()
                $script:observerProcesses.Remove($Name)
            } catch {
                throw "Observer '$Name' cleanup failed. $($primary.Exception.Message) Profile release failed. $($_.Exception.Message)"
            }
        }
        throw $primary
    }
}

function Close-AgentFixtureObserverTaskCore {
    param([string] $Name)
    $record = $state.tasks[$Name]
    if (!$record) { return }
    if ($record.role -eq 'Agent') {
        $pin = [AgentFixtureNative]::PinFixturePath($record.profile_control, $record.control_id, $true)
        $statusPin = $null
        $diagnosticPin = $null
        try {
            $statusPin = [AgentFixtureNative]::PinFixturePath($record.status_path, $record.status_id, $true)
            $running = if ($record['direct_observer']) {
                $lease = $script:observerProcesses[$Name]
                $lease -and $lease.IsRunning
            } else {
                $task = Get-AgentFixtureOwnedTask $record
                $task -and $task.State -in @('Running', 'Queued')
            }
            if ($running -and !(Get-AgentFixtureProfileStatus $record 'retired')) {
                $cancel = Join-Path $record.profile_control 'cancel'
                if (!(Test-AgentFixturePathPresent $cancel)) {
                    Write-FixtureMarker $cancel 'The controller closed the agent fixture.'
                }
            }
            Stop-AgentFixtureObserverLaunch $record 10
            if ((Get-AgentFixtureProfileStatus $record 'creating') -and !(Get-AgentFixtureProfileStatus $record 'retired') -and
                !(Get-AgentFixtureProfileStatus $record 'collision')) {
                if (!(Get-AgentFixtureProfileStatus $record 'created')) {
                    throw "Creation of AppContainer '$($record.profile)' was interrupted before ownership could be confirmed."
                }
                Assert-AgentFixtureObserverHelpers -ForCleanup
                if ((Get-FileHash -LiteralPath $record.configuration).Hash -cne $record.configuration_hash) {
                    throw "Observer task configuration '$($record.configuration)' changed."
                }
                $retry = Join-Path $record.profile_control 'retire'
                $attempt = [Guid]::NewGuid().ToString('N')
                [IO.File]::WriteAllText($retry, $attempt)
                $retryError = if ($record['failure']) { $record.failure }
                    else { Join-Path $record.status_path "retirement-error-$attempt" }
                if ($record['failure']) {
                    $diagnostics = Join-Path $StateDirectory 'observer-errors'
                    if ((Split-Path -Parent $retryError) -ine $diagnostics -or
                        (Split-Path -Leaf $retryError) -cnotmatch '^[a-f0-9]{32}\.error$') {
                        throw "Unexpected observer diagnostic path '$retryError'."
                    }
                    $diagnosticPin = [AgentFixtureNative]::PinFixturePath($diagnostics, $state.observer_errors_id, $true)
                    if (Test-AgentFixturePathPresent $retryError) {
                        $failureId = [AgentFixtureNative]::PathIdentity($retryError, $false)
                        [AgentFixtureNative]::DeleteFixturePath($retryError, $failureId, $false)
                    }
                }
                try {
                    if ($record['direct_observer']) {
                        $account = Assert-AgentFixtureObserverAccount
                        $replacement = $null
                        try {
                            $password = $ObserverPassword
                            if (!$password) {
                                $replacement = New-AgentFixturePassword
                                Set-LocalUser -SID $account.SID -Password $replacement
                                $password = $replacement
                            }
                            Set-FixtureBatchLogon $account.SID $true
                            Start-AgentFixtureObserverProcess $record $password
                        } finally { if ($replacement) { $replacement.Dispose() } }
                    } else {
                        $task = Get-AgentFixtureOwnedTask $record
                        if (!$task) { $task = Restore-AgentFixtureObserverTask $record }
                        Start-ScheduledTask -InputObject $task
                    }
                    $null = Wait-FixtureMarker (Join-Path $record.status_path 'retired') 30 $retryError
                } finally { Stop-AgentFixtureObserverLaunch $record 5 }
                if (!(Get-AgentFixtureProfileStatus $record 'retired')) { throw "Missing retirement receipt for '$($record.profile)'." }
            }
            if (!$record['direct_observer']) { Remove-FixtureTask $record }
        } finally {
            if ($diagnosticPin) { $diagnosticPin.Dispose() }
            if ($statusPin) { $statusPin.Dispose() }
            $pin.Dispose()
        }
    } elseif ($record['direct_observer']) { Stop-AgentFixtureObserverLaunch $record 10 }
    else { Remove-FixtureTask $record -ExitGraceSeconds 10 }

    # Save task retirement before removing the separate receipt directory.
    $state.tasks.Remove($Name)
    Save-State
    if ($record.role -eq 'Agent') {
        Remove-AgentFixtureOwnedTree $record.profile_control $record.control_id
        $state.profile_controls.Remove($record.profile_control)
        Save-State
    }
}

function Restore-AgentFixtureObserverTask {
    param($Record)
    if (@($state.tasks.Keys | Where-Object { $_ -cne $Record.name }).Count -gt 0) {
        throw "Retiring AppContainer '$($Record.profile)' requires the other observer tasks to exit first."
    }
    $account = Assert-AgentFixtureObserverAccount
    $password = New-AgentFixturePassword
    try {
        Set-LocalUser -SID $account.SID -Password $password
        Set-FixtureBatchLogon $account.SID $true
        $parameters = @{
            Execute = $Record.execute; Argument = $Record.arguments; WorkingDirectory = $Record.directory
        }
        $action = New-ScheduledTaskAction @parameters
        $user = "$env:COMPUTERNAME\$($account.Name)"
        $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Password -RunLevel Limited
        $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::FromMinutes(2))
        $definition = New-ScheduledTask -Action $action -Principal $principal -Settings $settings -Description $Record.description
        $credential = [Net.NetworkCredential]::new('', $password)
        Assert-AgentFixtureTaskNameAvailable $Record.name $Record.path
        $null = Register-ScheduledTask -TaskPath $Record.path -TaskName $Record.name -InputObject $definition -User $user -Password $credential.Password
        $task = Get-AgentFixtureOwnedTask $Record
        if (!$task) { throw "Re-registered task '$($Record.name)' is absent." }
        $task
    } finally { $password.Dispose() }
}

function Start-AgentFixtureTask {
    param([string] $Role, [hashtable] $Configuration, [string] $Result)
    if (!$ObserverPassword) { throw 'The observer account password is unavailable.' }
    $secondary = [Security.Principal.SecurityIdentifier]::new($state.sid)
    Assert-AgentFixtureObserverHelpers
    $observer = $state.variables['observer']
    $tag = [Guid]::NewGuid().ToString('N')
    $name = "$($state.account)-$tag"
    if (!$Result) {
        $Result = New-FixtureDirectory (Join-Path $observer "out-$tag") $owner @((New-FixtureRule $secondary 'Modify'))
    }
    $Configuration.version = [AgentFixturePaths]::FixtureVersion
    $Configuration.role = $Role
    $Configuration.result = $Result
    $Configuration.sid = $state.sid
    $Configuration.owner = $owner.Value
    $path = Join-Path $observer "$tag.json"
    [IO.File]::WriteAllText($path, (ConvertTo-Json -InputObject $Configuration -Depth 8))
    $diagnostics = Join-Path $StateDirectory 'observer-errors'
    if (!$state['observer_errors_id'] -or
        [AgentFixtureNative]::PathIdentity($diagnostics, $true) -cne $state.observer_errors_id) {
        throw "Cannot verify observer diagnostics directory '$diagnostics'. Run Remove, then Prepare."
    }
    $failurePath = Join-Path $diagnostics "$tag.error"
    $record = @{ name = $name; sid = $state.sid; direct_observer = $true
        execute = (Join-Path $PSHOME 'pwsh.exe'); directory = $PSHOME }
    $record.role = $Role
    $record.result = $Result
    $record.failure = $failurePath
    $record.configuration = $path
    $record.configuration_hash = (Get-FileHash -LiteralPath $path).Hash
    if ($Role -eq 'Agent') {
        $record.startup_trial = $Configuration['startup_trial']
        $record.profile = $Configuration.profile
        $record.package = $Configuration.package
        $record.profile_control = $Configuration.profile_control
        $record.control_id = $Configuration.control_id
        $record.status_path = $Configuration.status_path
        $record.status_id = $Configuration.status_id
        $record.volume = $Configuration.volume
    }
    $state.tasks[$name] = $record
    Save-State
    try {
        Start-AgentFixtureObserverProcess $record $ObserverPassword
        $ready = if ($Role -eq 'Agent') { 'ready' } else { 'started' }
        $evidence = Wait-FixtureMarker (Join-Path $Result $ready) 60 $failurePath
        if ($Role -ne 'Agent' -and $evidence -cne $state.sid) { throw 'Unexpected scheduled task SID.' }
        @{ name = $name; role = $Role; result = $Result; ready = $evidence; failure = $failurePath
            profile_control = $Configuration['profile_control'] }
    } catch {
        $why = Format-AgentFixtureFailure $_
        try {
            $profileEvidence = Join-Path $Result 'agent-profile'
            if ($Role -eq 'Agent' -and [IO.File]::Exists($profileEvidence)) {
                $why += [Environment]::NewLine + [IO.File]::ReadAllText($profileEvidence)
            }
        } catch { $why += " Observer diagnostics failed. $_" }
        $why += " Observer '$name' ($Role, SID $($state.sid)), executable '$($record.execute)', working directory '$($record.directory)', diagnostics '$failurePath'."
        try { Close-AgentFixtureObserverTask $name }
        catch { $why += " Task $name remains in the cleanup journal. $($_.Exception.Message)" }
        throw $why
    }
}

function New-AgentFixtureExchange {
    param([string] $Parent)
    $secondary = [Security.Principal.SecurityIdentifier]::new($state.sid)
    New-FixtureDirectory (Join-Path $Parent ([Guid]::NewGuid().ToString('N'))) $owner @((New-FixtureRule $secondary 'Modify'))
}

function Read-AgentFixtureTask {
    param($Task, [int] $Seconds)
    $code = Wait-FixtureMarker (Join-Path $Task.result 'done') $Seconds $Task.failure
    @{
        exit = [int] $code
        text = (Read-AgentFixtureTaskStream $Task 'output')
        stderr = (Read-AgentFixtureTaskStream $Task 'stderr')
    }
}

function Read-AgentFixtureTaskStream {
    param($Task, [string] $Stream)
    $path = Join-Path $Task.result $Stream
    if ([IO.File]::Exists($path)) { [IO.File]::ReadAllText($path) } else { '' }
}

function Copy-AgentFixtureObserverImage {
    param([string] $Source, [string] $Destination, [Security.AccessControl.FileSecurity] $Acl)
    # Create a new file, optionally with a protected ACL for the LPAC loader.
    $inputFile = [IO.File]::OpenRead($Source)
    try {
        $image = if ($Acl) {
            [IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new($Destination),
                'CreateNew', 'Write', 'None', 4096, 'None', $Acl)
        } else { [IO.File]::Open($Destination, 'CreateNew', 'Write', 'None') }
        try { $inputFile.CopyTo($image) } finally { $image.Dispose() }
    } finally { $inputFile.Dispose() }
}

function Test-AgentFixtureExactPass {
    param([hashtable] $Run)
    $lines = $Run.text.TrimEnd() -split '\r?\n'
    $Run.exit -eq 0 -and $lines[-1] -cmatch '^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; [0-9]+ filtered out; finished in [0-9.]+s$'
}

function Test-AgentFixtureAgentWorkerProof {
    param([string] $Proof, [string] $ObserverSid, [string] $PackageSid, [string] $Container)
    $packagePattern = [regex]::Escape($PackageSid)
    if (!$Proof.Contains("Observer SID $ObserverSid, package SID $PackageSid,") -or
        !$Proof.Contains('exited 0 after suspended access checks.') -or
        $Proof -cnotmatch '(?m)^Suspended worker job has kill on close, active process limit 1 and no breakaway\.\r?$' -or
        $Proof -cnotmatch '(?m)^Ordinary launch child-process policy attribute: False\.\r?$' -or
        !$Proof.Contains('for ancestor traverse,') -or !$Proof.Contains('for output add file,') -or
        $Proof -cnotmatch "(?m)^CreateFileW .+ for input write, mask 0x00000002, package SID ${packagePattern}: expected denial \(Win32 5\)\.\r?$" -or
        $Proof -cnotmatch "(?m)^CreateFileW .+ for input execute, mask 0x00000020, package SID ${packagePattern}: expected denial \(Win32 5\)\.\r?$" -or
        $Proof -cnotmatch "(?m)^CreateFileW .+ for output delete child, mask 0x00000040, package SID ${packagePattern}: expected denial \(Win32 5\)\.\r?$" -or
        $Proof -cnotmatch "(?m)^Read receipt owner, group and protected DACL for '[^\r\n]+\\output\\receipt' using FILE_GENERIC_READ\. SDDL O:[^\r\n]+G:[^\r\n]+D:P[^\r\n]+\r?$" -or
        $Proof -cnotmatch '(?m)^Receipt mandatory label SDDL (S:[^\r\n]+|<absent>)\r?$' -or
        $Proof -cnotmatch '(?m)^Broker verified the exact worker receipt bytes\.\r?$' -or
        $Proof -cnotmatch "(?m)^Before broker grant, CreateFileW (?:for fixture security descriptor )?'[^\r\n]+\\output\\receipt'.*mask 0x00020000.*Win32 [0-9]+\.\r?$") {
        return $false
    }
    $capability = 'S-1-15-3-1024-(?:[0-9]+-){7}[0-9]+'
    $capabilities = switch -CaseSensitive ($Container) {
        'AppContainer' { 'none' }
        'Lpac' { 'none' }
        'LpacRegistryRead' { $capability }
        'LpacRegistryReadCom' { "$capability, $capability" }
        default { return $false }
    }
    $Proof -cmatch "(?m)^Suspended worker token $Container, capabilities $capabilities\.\r?$" -and
        $Proof -cmatch "(?m)^Non-interactive window station '(?<station>[^'\\\r\n]+)'; inherited worker desktop '\k<station>\\[^'\r\n]+'\.\r?$"
}

function Test-AgentFixtureConptyProof {
    param([string] $Output)
    foreach ($record in @('phrase display', 'complete receipt')) {
        $proofMatches = [regex]::Matches($Output, "(?m)^WALLET ConPTY expected one $record, observed ([0-9]+)\r?$")
        if ($proofMatches.Count -ne 1 -or $proofMatches[0].Groups[1].Value -cne '1') { return $false }
    }
    $true
}

function Assert-AgentFixtureQuotaProof {
    param([string] $Proof, [string] $Sid, [long] $Unit, [long] $Limit, [string] $Directory)
    $lines = $Proof -split '\r?\n'
    $pattern = '^' + [regex]::Escape($Sid) + ' ([0-9]+) ([0-9]+) Win32 (112|1295) \(observer PID [1-9][0-9]*\)$'
    if ($lines.Count -ne 3 -or $lines[0] -cnotmatch $pattern) { throw "Malformed quota proof. $Proof" }
    $baseline = [uint64]$Matches[1]
    $initialPhysical = [uint64]$Matches[2]
    $code = [int]$Matches[3]
    $root = [regex]::Escape($Directory.TrimEnd('\') + '\')
    $file = "($root" + 'quota-probe-[0-9a-f]{32})'
    if ($lines[1] -cnotmatch ("^Write '$file' at offset ([1-9][0-9]*), attempted ([0-9]+) allocation bytes, " +
        'caller before ([0-9]+), HRESULT 0x(80070070|8007050F), caller at refusal ([0-9]+), physical at refusal ([0-9]+)\. ' +
        'Verified charge ([0-9]+), allocation unit ([0-9]+), file allocation ([0-9]+), physical growth ([0-9]+)\.$')) { throw "Malformed quota refusal. $Proof" }
    $path = $Matches[1]
    $atRefusal = [uint64]$Matches[6]
    $hr = [Convert]::ToInt32($Matches[5], 16)
    if ($baseline -gt $Limit -or $initialPhysical -lt ($baseline + $Unit) -or
        ($hr -band 0xffff) -ne $code -or [uint64]$Matches[9] -ne $Unit -or
        ![AgentFixtureQuota]::IsMeasuredCharge([uint64]$Matches[2], $Unit, [uint64]$Matches[10],
            [uint64]$Matches[8], [uint64]$Matches[11], [uint64]$Matches[4]) -or
        ![AgentFixtureQuota]::IsBoundaryRefusal($hr, $baseline, [uint64]$Matches[8], $Unit, [uint64]$Matches[3],
            [uint64]$Matches[4], $atRefusal, [uint64]$Matches[7])) {
        throw "Quota proof does not establish a boundary. $Proof"
    }
    $release = "^Quota release for '$([regex]::Escape($path))' after ([0-9]+) ms " +
        "\(name samples .+, last absent \(Win32 2\); expected $baseline, at refusal $atRefusal caller bytes; " +
        "[1-9][0-9]* quota samples, first [0-9]+, last $baseline, range [0-9]+ to [0-9]+ caller bytes\)\."
    if ($lines[2] -cnotmatch $release -or [uint64]$Matches[1] -gt 10000) {
        throw "Quota proof does not establish complete release. $Proof"
    }
}

function Get-AgentFixtureOutputTail {
    param([string] $Stdout, [string] $Stderr)
    $lines = foreach ($stream in @($Stdout, $Stderr)) {
        if ($stream) { $stream.TrimEnd() -split '\r?\n' | Select-Object -Last 40 }
    }
    $lines -join [Environment]::NewLine
}

function New-AgentFixtureProcessInfo {
    param([string] $Image, [string[]] $Arguments, [System.Collections.IDictionary] $Variables)
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $Image
    $info.WorkingDirectory = $repo
    $info.UseShellExecute = $false
    # Console tests use the attached console devices for prompts and input.
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    foreach ($arg in $Arguments) { $info.ArgumentList.Add($arg) }
    foreach ($name in @($info.Environment.Keys)) {
        if ($name.StartsWith('NACRE_TEST_', [StringComparison]::OrdinalIgnoreCase) -or
            $name.StartsWith('NACRE_W08_', [StringComparison]::OrdinalIgnoreCase) -or
            $name.StartsWith('NACRE_BRIDGE_RESTART_', [StringComparison]::OrdinalIgnoreCase) -or
            $name.StartsWith('NACRE_PILOT_AGENT_PROBE_', [StringComparison]::OrdinalIgnoreCase) -or
            $name -in @('WALLET_CONPTY_FIXTURE_MODE', 'NACRE_JOB_FENCE_HANDLES', 'NACRE_SIDECAR_AUDIT_BOOTSTRAP', 'NACRE_SUPERVISOR_TREE_ROLE')) {
            $null = $info.Environment.Remove($name)
        }
    }
    foreach ($entry in $Variables.GetEnumerator()) { $info.Environment[$entry.Key] = $entry.Value }
    $info
}

function Start-AgentFixtureProcess {
    param([Diagnostics.ProcessStartInfo] $Info)
    $id = [Guid]::NewGuid().ToString('N')
    $record = @{ image = $Info.FileName; pid = 0; started = 0 }
    $state.processes[$id] = $record
    Save-State
    $child = $null
    try {
        $child = [Diagnostics.Process]::Start($Info)
        $record.pid = $child.Id
        $record.started = $child.StartTime.ToUniversalTime().ToFileTimeUtc()
        Save-State
        @{ process = $child; record = $id }
    } catch {
        if ($child) {
            try { if (!$child.HasExited) { $child.Kill($true); $null = $child.WaitForExit(5000) } }
            finally { $child.Dispose() }
        } else {
            $state.processes.Remove($id)
            Save-State
        }
        throw "Start '$($Info.FileName)' in '$($Info.WorkingDirectory)' failed. $($_.Exception.Message)"
    }
}

function Close-AgentFixtureProcess {
    param($Launch, [bool] $Drained)
    $child = $Launch.process
    try {
        if (!$child.HasExited) {
            $child.Kill($true)
            if (!$child.WaitForExit(5000)) { throw "Process $($child.Id) did not exit after termination." }
        }
        if ($Drained) {
            $state.processes.Remove($Launch.record)
            Save-State
        }
    } finally { $child.Dispose() }
}

function Clear-AgentFixtureProcessRecords {
    param([switch] $BeforeRemove)
    if (!$BeforeRemove -and !$state.processes.Count) { return }
    $live = @(Get-CimInstance -ClassName Win32_Process)
    $roots = @($StateDirectory)
    if ($state.processes.Count) { $roots += @($state.process_roots.Keys) }
    foreach ($volume in $state.volumes.Values) { $roots += "$($volume.letter):\" }
    foreach ($process in $live) {
        if ($process.ProcessId -eq $PID) { continue }
        foreach ($root in $roots) {
            $prefix = $root.TrimEnd('\') + '\'
            if (($process.ExecutablePath -and $process.ExecutablePath.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) -or
                ($process.CommandLine -and $process.CommandLine.Contains($prefix, [StringComparison]::OrdinalIgnoreCase))) {
                throw "Process $($process.ProcessId) may still hold fixture storage '$root'. Retry Remove after it exits."
            }
        }
    }
    foreach ($id in @($state.processes.Keys)) {
        $saved = $state.processes[$id]
        if (!$saved.pid -or !$saved.started) {
            throw "Launch outcome for '$($saved.image)' ($id) was interrupted before process identity was recorded."
        }
        $process = Get-Process -Id $saved.pid -ErrorAction SilentlyContinue
        if ($process) {
            try {
                if ($process.StartTime.ToUniversalTime().ToFileTimeUtc() -eq $saved.started) {
                    throw "Owned process $($saved.pid) ('$($saved.image)') is still running. Retry Remove after it exits."
                }
            } finally { $process.Dispose() }
        }
        foreach ($other in $live) {
            if ($other.ParentProcessId -eq $saved.pid -and $other.CreationDate -and
                $other.CreationDate.ToUniversalTime().ToFileTimeUtc() -ge $saved.started) {
                throw "Process $($other.ProcessId) records fixture PID $($saved.pid) as its parent. Retry Remove after it exits."
            }
        }
        $state.processes.Remove($id)
    }
    Save-State
}

function Invoke-CapturedProcess {
    param([string] $Image, [string[]] $Arguments, [System.Collections.IDictionary] $Variables,
        [int] $Seconds = 900)
    $info = New-AgentFixtureProcessInfo $Image $Arguments $Variables
    $launch = Start-AgentFixtureProcess $info
    $child = $launch.process
    $stdout = $stderr = $null
    $primary = $null
    $drained = $false
    try {
        $stdout = $child.StandardOutput.ReadToEndAsync()
        $stderr = $child.StandardError.ReadToEndAsync()
        if (!$child.WaitForExit($Seconds * 1000)) { throw "$Image timed out after $Seconds seconds." }
        if (!$stdout.Wait(5000) -or !$stderr.Wait(5000)) { throw 'A descendant kept a test output handle open.' }
        $drained = $true
        @{ exit = $child.ExitCode; text = $stdout.Result; stderr = $stderr.Result }
    } catch {
        $primary = $_
        $out = if ($stdout -and $stdout.IsCompletedSuccessfully) { $stdout.Result }
        $err = if ($stderr -and $stderr.IsCompletedSuccessfully) { $stderr.Result }
        $_.Exception.Data['FixtureOutput'] = Get-AgentFixtureOutputTail $out $err
        throw
    } finally {
        try { Close-AgentFixtureProcess $launch $drained }
        catch {
            if ($primary) {
                $failure = [InvalidOperationException]::new(
                    "$($primary.Exception.Message) Process cleanup failed. $($_.Exception.Message)", $_.Exception)
                $failure.Data['FixtureOutput'] = $primary.Exception.Data['FixtureOutput']
                throw $failure
            }
            throw
        }
    }
}

. (Join-Path $PSScriptRoot 'agent-results.ps1')

function Add-AgentFixtureResult {
    param($Suite, [string] $Test, [string] $Status, [string] $Reason = '', [string] $Output = '', [string] $Qualification,
        [switch] $DocumentedSkip, [switch] $HarnessPass)
    if ($Status -eq 'failed' -and !$Output) { $Output = Get-AgentFixtureOutputTail $Reason }
    $row = [ordered]@{ package = $Suite.Package; harness = $Suite.Target; test = $Test
        status = $Status; reason = $Reason; output = $Output }
    if ($Qualification) { $row.qualification = $Qualification }
    if ($DocumentedSkip) { $row.documented_skip = $true }
    if ($HarnessPass) { $row.harness_pass = $true }
    if ($Test -cin $jobFreeTests) {
        $row.required_context = 'job-free'
        $row.scheduled_task_command = $jobFreeCommand
    }
    $results.Add($row)
    Write-Host "$Status $($Suite.Package)/$($Suite.Target)/$Test $Reason"
}

function Assert-AgentFixtureRunComplete {
    param($Summary)
    if ($Summary.setup_issues.Count -or $Summary['cleanup_issues']) {
        throw 'Fixture setup or cleanup reported issues. See the result file.'
    }
    if (!$Summary.tests.Count) { throw 'The fixture run produced no test rows. See the result file.' }
    foreach ($row in $Summary.tests) {
        if ($row.test -ceq 'pilot_agent_native_isolation' -and $row.status -ceq 'passed' -and
            ($row['harness_pass'] -isnot [bool] -or !$row['harness_pass'] -or
                $row['qualification'] -cin @('startup-only', 'child-creation'))) {
            throw 'Isolation requires a pass from the ordinary Rust harness. See the result file.'
        }
        if ($row['cleanup_error'] -or ($row.status -cne 'passed' -and
            !($row.status -ceq 'not run' -and $row['documented_skip'] -eq $true -and
                ![string]::IsNullOrWhiteSpace($row.reason)))) {
            throw 'One or more fixture tests failed or remain open. See the result file.'
        }
    }
}

function Get-AgentFixtureRequiredTests {
    param($Suite, $PlatformRows, [string[]] $Selected)
    $platform = $PlatformRows | Where-Object {
        $_.id[0] -ceq $Suite.Package -and ($_.id[2] -ceq $Suite.Target -or
            ($Suite.Target -eq 'lib' -and $_.id[1] -eq 'lib')) -and $_.id[3] -cmatch $Suite.Select
    } | ForEach-Object { $_.id[3] }
    @(@($platform) + @($Suite['Expected']) | Where-Object { $_ -and (!$Selected -or $_ -cin $Selected) } |
        Sort-Object -Unique)
}

function Get-AgentFixtureJobFreeCommand {
    $scriptPath = Join-Path $PSScriptRoot 'job-free.ps1'
    $request = [ordered]@{
        id = [Guid]::NewGuid().ToString('N'); owner = $owner.Value; repo = $repo
        options = [ordered]@{
            Phase = $Phase; Target = $Target; StateDirectory = $StateDirectory
            SummaryPath = [IO.Path]::ChangeExtension($SummaryPath, 'job-free.json')
            BuildReserveBytes = $BuildReserveBytes
            ProfileUnloadTimeoutSeconds = $ProfileUnloadTimeoutSeconds
        }
    }
    if ($BuildDirectory) { $request.options.BuildDirectory = $BuildDirectory }
    $encoding = [Text.Encoding]::UTF8
    $encoded = [Convert]::ToBase64String($encoding.GetBytes((ConvertTo-Json -Compress -Depth 4 $request)))
    "& '$($scriptPath.Replace("'", "''"))' -Request '$encoded'"
}

function New-AgentFixtureRerunAction {
    param([string] $Script, [string] $Encoded, [string] $WorkingDirectory)
    $arguments = '-NoLogo -NoProfile -NonInteractive -File "' + $Script + '" -ExecuteRun -Request ' + $Encoded
    New-ScheduledTaskAction -Execute (Join-Path $PSHOME 'pwsh.exe') -Argument $arguments -WorkingDirectory $WorkingDirectory
}

function Get-AgentFixtureRerunDirectory {
    Join-Path $env:ProgramData "Nacre-W23F-reruns-$($owner.Value)"
}

function Clear-AgentFixtureReruns {
    $directory = Get-AgentFixtureRerunDirectory
    if (!(Test-AgentFixturePathPresent $directory)) { return }
    Assert-AgentFixturePrivateDirectory $directory
    foreach ($entry in (Get-ChildItem -LiteralPath $directory -Force -File |
        Where-Object Name -Match '\.json(?:\.tmp)?$')) {
        try {
            if (!(Test-AgentFixturePathPresent $entry.FullName)) { continue }
            $record = Read-AgentFixtureJournal $entry.FullName
            if ($record.state_directory -ine $StateDirectory) { continue }
            if ($record.sid -cne $owner.Value -or $record.path -cne '\' -or
                $record.name -cnotmatch '^Nacre-W23F-job-free-[a-f0-9]{32}$' -or
                $entry.Name -cnotin @("$($record.name).json", "$($record.name).json.tmp")) {
                throw "Invalid rerun task record '$entry'."
            }
            $mutex = [Threading.Mutex]::new($false, "Global\$($record.name)")
            $acquired = $false
            try {
                try { $acquired = $mutex.WaitOne(0) }
                catch [Threading.AbandonedMutexException] { $acquired = $true }
                if (!$acquired) { throw "Rerun task '$($record.name)' is being registered." }
                Remove-FixtureTask $record -ExitGraceSeconds 5
                if (Test-AgentFixturePathPresent $entry.FullName) {
                    $id = [AgentFixtureNative]::PathIdentity($entry.FullName, $false)
                    [AgentFixtureNative]::DeleteFixturePath($entry.FullName, $id, $false)
                }
            } finally {
                if ($acquired) { $mutex.ReleaseMutex() }
                $mutex.Dispose()
            }
        } catch { "Rerun task '$entry'. $($_.Exception.Message)" }
    }
}

function Get-AgentFixtureArtifact {
    param($Suite)
    $build = Get-Command cargo.exe -CommandType Application
    $selection = if ($Suite.Target -eq 'lib') { @('--lib') } else { @('--test', $Suite.Target) }
    $cargoArguments = @('test', '--locked', '--offline', '--no-run', '--message-format=json', '--target', $Target,
        '-p', $Suite.Package) + $selection
    $run = Invoke-CapturedProcess $build.Source $cargoArguments $environment -Seconds 1800
    if ($run.exit -ne 0) {
        $diagnostics = foreach ($line in $run.text -split '\r?\n') {
            if ($line.StartsWith('{')) {
                $message = ConvertFrom-Json -AsHashtable -InputObject $line
                if ($message['reason'] -eq 'compiler-message') { $message['message']['rendered'] }
            }
        }
        throw "Cargo build failed ($($run.exit)). $($run.stderr) $($diagnostics -join [Environment]::NewLine)"
    }
    $image = $null
    $blake3 = $null
    foreach ($line in $run.text -split '\r?\n') {
        if (!$line.StartsWith('{')) { continue }
        $item = ConvertFrom-Json -AsHashtable -InputObject $line
        if ($item['reason'] -ne 'compiler-artifact') { continue }
        if ($item['executable'] -and $item['profile']['test']) {
            if ($image) { throw "More than one test artifact for $($Suite.Package)/$($Suite.Target)." }
            $image = $item['executable']
        }
        if ($item['target']['name'] -eq 'blake3') {
            foreach ($file in $item['filenames']) {
                if ($file.EndsWith('.rlib') -and $file.StartsWith($environment.CARGO_TARGET_DIR,
                    [StringComparison]::OrdinalIgnoreCase)) { $blake3 = $file }
            }
        }
    }
    if (!$image) { throw 'Cargo produced no test executable.' }
    @{ Image = $image; Blake3 = $blake3 }
}

function Get-AgentFixtureNames {
    param([string] $Image, [switch] $Ignored)
    $flags = @('--list', '--color', 'never')
    if ($Ignored) { $flags += '--ignored' }
    $listing = Invoke-CapturedProcess $Image $flags $environment -Seconds 60
    if ($listing.exit -ne 0) { throw "Test inventory failed. $($listing.stderr)" }
    foreach ($line in $listing.text -split '\r?\n') {
        if ($line -cmatch '^(.+): test$') { $Matches[1] }
    }
}

function Get-AgentFixtureAgentLibraries {
    param([string] $Image)
    # Cargo puts test executables in the profile's deps directory.
    $deps = Split-Path -Parent $Image
    $directories = @($deps, (Split-Path -Parent $deps))
    $dumpbin = (Get-Command dumpbin.exe -CommandType Application).Source
    $pending = [Collections.Generic.Queue[string]]::new()
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $pending.Enqueue($Image)
    while ($pending.Count) {
        $module = $pending.Dequeue()
        $run = Invoke-CapturedProcess $dumpbin @('/nologo', '/dependents', $module) $environment -Seconds 30
        if ($run.exit -ne 0) { throw "'$dumpbin /DEPENDENTS' for '$module' exited $($run.exit). $($run.text) $($run.stderr)" }
        # /DEPENDENTS prints ordinary and delay-load imports as indented DLL names.
        foreach ($match in [regex]::Matches($run.text, '(?im)^[ \t]+([^\x00-\x1f<>:"/\\|?*]+?\.dll)[ \t]*\r?$')) {
            $name = $match.Groups[1].Value
            if (!$seen.Add($name)) { continue }
            $candidates = @(
                foreach ($directory in $directories) {
                    $candidate = Join-Path $directory $name
                    if (![IO.File]::Exists($candidate)) { continue }
                    if ([IO.File]::GetAttributes($candidate) -band [IO.FileAttributes]::ReparsePoint) {
                        throw "Expected an ordinary build DLL at '$candidate'."
                    }
                    $candidate
                }
            )
            if ($candidates.Count -gt 1) {
                throw "Conflicting DLL candidates for '$name' imported by '$module'. $($candidates -join ', ')"
            }
            if ($candidates.Count -eq 1) {
                $pending.Enqueue($candidates[0])
                $candidates[0]
            }
        }
    }
}

function Get-AgentFixtureAgentChildProbeArguments {
    param([string] $Destination, [string] $Target)
    $source = Join-Path $PSScriptRoot 'agent_child_probe.rs'
    @('--edition=2024', '--target', $Target,
        '-C', 'target-feature=+crt-static', '-C', 'link-arg=/Brepro',
        '-o', $Destination, $source)
}

function New-AgentFixtureAgentDirectory {
    param([string] $Path, [string] $Aces)
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm("O:$($owner.Value)D:P(A;OICI;FA;;;$($owner.Value))$Aces")
    $directory = [IO.DirectoryInfo]::new($Path)
    if (Test-AgentFixturePathPresent $Path) { throw "Agent staging path '$Path' already exists." }
    [IO.FileSystemAclExtensions]::Create($directory, $acl)
    Assert-FixtureAcl $directory $acl
    $Path
}

function Remove-AgentFixtureControllerProfile {
    param([string] $Path)
    if ((Split-Path -Parent $Path) -ine $StateDirectory -or
        (Split-Path -Leaf $Path) -cnotmatch '^controller-profile-([0-9a-f]{32})$') {
        throw "Unexpected controller profile directory '$Path'."
    }
    $name = 'Nacre.W23F.' + $Matches[1]
    $id = $state.profile_controls[$Path]
    if (Test-AgentFixturePathPresent $Path) {
        $pin = [AgentFixtureNative]::PinFixturePath($Path, $id, $true)
        try {
            $config = @{ sid = $owner.Value; profile = $name; package = [AgentFixtureNative]::ProfileSid($name)
                status_path = Join-Path $Path 'status' }
            if ((Get-AgentFixtureProfileStatus $config 'creating') -and !(Get-AgentFixtureProfileStatus $config 'retired') -and
                !(Get-AgentFixtureProfileStatus $config 'collision')) {
                if (!(Get-AgentFixtureProfileStatus $config 'created')) {
                    throw "Creation of AppContainer '$name' was interrupted before ownership could be confirmed."
                }
                Remove-FixtureAgentProfile $config
            }
        } finally { $pin.Dispose() }
        Remove-AgentFixtureOwnedTree $Path $id
    }
    $state.profile_controls.Remove($Path)
    Save-State
}

function Invoke-AgentFixtureAgentSetup {
    param($Artifact)
    $direct = $AgentStartupTrial -cin @('Controller', 'NoJobController')
    if ($AgentStartupTrial -ceq 'NoJobController' -and [AgentFixtureNative]::CurrentProcessInJob()) {
        throw 'The job-free startup control requires a controller outside a job.'
    }
    $childProbe = $AgentStartupTrial -cin @('JobChildControl', 'JobChildDenial')
    if ($environment.ContainsKey('NACRE_TEST_AGENT_LAUNCHER')) {
        if ($AgentLoaderSnaps) { throw 'Agent loader snaps require the built-in agent launcher.' }
        return @{ launcher = $environment['NACRE_TEST_AGENT_LAUNCHER'] }
    }
    if (!$direct -and !$available['observer']) { throw "The second-account task fixture is unavailable. $($runIssues['observer'])" }
    if (!$AgentStartupTrial -and !$Artifact.Blake3) { throw 'Cargo did not report the locked blake3 rlib for the launcher.' }
    foreach ($service in @(Get-Service -Name BFE, MpsSvc)) {
        if ($service.Status -ne 'Running') { throw "$($service.Name) is required for AppContainer network isolation." }
    }
    $launchUser = if ($direct) { $owner } else { [Security.Principal.SecurityIdentifier]::new($state.sid) }
    $sid = $launchUser.Value
    $traverse = if (!$direct) { "(A;;0x100020;;;$sid)" } else { '' }
    $read = if (!$direct) { "$traverse(A;OIIO;0x120089;;;$sid)" } else { '' }
    $write = if (!$direct) { "(A;;0x1200ab;;;$sid)(A;OIIO;0x13019f;;;$sid)" } else { '' }
    if (!$direct) {
        $base = New-AgentFixtureAgentDirectory (Join-Path $state.variables['observer'] ('agent-' + [Guid]::NewGuid().ToString('N'))) $traverse
        # Traverse the control directory and read its request and lease as data.
        $control = if (!$AgentStartupTrial) { New-AgentFixtureAgentDirectory (Join-Path $base 'control') $read }
        # Broker markers use create/write and rename, with no executable child grant.
        $result = New-AgentFixtureAgentDirectory (Join-Path $base 'result') $write
        $launcher = Join-Path $base 'launcher.exe'
    } else { $control = $null }
    $sourceImage = $Artifact.Image
    if ($childProbe) {
        $sourceImage = Join-Path $base 'child-probe.exe'
        $rustc = (Get-Command rustc.exe -CommandType Application).Source
        $compileArgs = Get-AgentFixtureAgentChildProbeArguments $sourceImage $Target
        $compiled = Invoke-CapturedProcess $rustc $compileArgs $environment -Seconds 120
        if ($compiled.exit -ne 0) {
            throw "'$rustc' compiling the agent child probe exited $($compiled.exit). $($compiled.stderr)"
        }
    }
    $libraries = @(Get-AgentFixtureAgentLibraries $sourceImage)
    $packageProfileName = 'Nacre.W23F.' + [Guid]::NewGuid().ToString('N')
    $package = [Security.Principal.SecurityIdentifier]::new([AgentFixtureNative]::ProfileSid($packageProfileName))
    $exemptions = Invoke-FixtureTool CheckNetIsolation.exe @('LoopbackExempt', '-s') | Out-String
    if ($exemptions.Contains($package.Value, [StringComparison]::Ordinal)) { throw "Package $package has a loopback exemption." }

    # Put only the worker's view on this disk. Its package ACE belongs to the
    # attached device. The image file, launcher and broker exchange stay private.
    $files = @($sourceImage) + $libraries
    $stagedBytes = [long]0
    foreach ($file in $files) { $stagedBytes += [IO.FileInfo]::new($file).Length + 4095 }
    # Allow for NTFS format metadata and the few small input/output files.
    $sizeMiB = [long][Math]::Ceiling($stagedBytes / 1MB) + 64
    [AgentFixturePaths]::CheckAgentSpace($StateDirectory, ($sizeMiB * 1MB))
    $volume = 'agent-' + [Guid]::NewGuid().ToString('N')
    # Read, execute and write I/O on the dedicated device. NTFS below
    # confines file creation to output and grants only traverse at the root.
    $device = "O:$($owner.Value)D:P(A;;GA;;;SY)(A;;GA;;;$($owner.Value))(A;;0x1201bf;;;$($package.Value))"
    if (!$direct) { $device += "(A;;0x1201bf;;;$sid)" }
    $task = $null
    $receiptInspection = $null
    try {
        $root = New-AgentFixtureVolume $volume NTFS $sizeMiB -DeviceSddl $device
        [AgentFixturePaths]::CheckAgentSpace($root, ($stagedBytes + 1MB))
        $rootAces = "(A;;0x20;;;$($package.Value))"
        if (!$direct) { $rootAces += "(A;;0x20;;;$sid)" }
        Set-AgentFixtureVolumeRoot $root $rootAces
        $view = Join-Path $root 'view'
        $imageName = if ($childProbe) { 'nacre-agent-child-probe.exe' }
            elseif ($AgentLoaderSnaps) { 'nacre-agent-loader-probe.exe' } else { 'probe.exe' }
        $image = Join-Path $view $imageName
        $loadRules = @(New-FixtureRule $package 'ReadAndExecute' 'None')
        $viewSids = @($package.Value)
        if (!$direct) {
            $loadRules += New-FixtureRule $launchUser 'ReadAndExecute' 'None'
            $viewSids += $sid
        }
        $null = New-FixtureDirectory $view $owner $loadRules
        $inputAces = foreach ($reader in $viewSids) {
            "(A;;0x100020;;;$reader)(A;OIIO;0x120089;;;$reader)"
        }
        $outputAces = foreach ($writer in $viewSids) {
            "(A;;0x100022;;;$writer)(A;OIIO;0x120116;;;$writer)"
        }
        $null = New-AgentFixtureAgentDirectory (Join-Path $view 'input') ($inputAces -join '')
        $output = New-AgentFixtureAgentDirectory (Join-Path $view 'output') (($outputAces -join '') + '(A;OIIO;0x120116;;;OW)')
        Invoke-FixtureTool icacls.exe @($output, '/setintegritylevel', '(OI)L') | Write-Host

        $loadAcl = [Security.AccessControl.FileSecurity]::new()
        $loadAcl.SetOwner($owner)
        $loadAcl.SetAccessRuleProtection($true, $false)
        $loadAcl.AddAccessRule((New-FixtureRule $owner 'FullControl' 'None'))
        foreach ($rule in $loadRules) { $loadAcl.AddAccessRule($rule) }
        Copy-AgentFixtureObserverImage $sourceImage $image $loadAcl
        foreach ($library in $libraries) {
            $stagedLibrary = Join-Path $view (Split-Path -Leaf $library)
            Copy-AgentFixtureObserverImage $library $stagedLibrary $loadAcl
            Write-Host "Staged agent DLL '$library' at '$stagedLibrary'."
        }

        if ($AgentStartupTrial) {
            $inputAcl = [Security.AccessControl.FileSecurity]::new()
            $inputAcl.SetSecurityDescriptorSddlForm("O:$($owner.Value)D:P(A;;FA;;;$($owner.Value))" +
                (($viewSids | ForEach-Object { "(A;;0x120089;;;$_)" }) -join ''))
            $inputFile = [IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new((Join-Path $view 'input/token')),
                'CreateNew', 'Write', 'None', 4096, 'None', $inputAcl)
            $inputFile.Dispose()
        } else {
            $rustc = (Get-Command rustc.exe -CommandType Application).Source
            $source = Join-Path $PSScriptRoot 'agent_launcher.rs'
            $lib = $Artifact.Blake3
            $launcherEnvironment = $environment.Clone()
            $launcherEnvironment.NACRE_AGENT_FIXTURE_VIEW = $view
            $launcherEnvironment.NACRE_AGENT_FIXTURE_IMAGE = $imageName
            $compiled = Invoke-CapturedProcess $rustc @('--edition=2024', '--target', $Target, '-L',
                "dependency=$(Split-Path -Parent $lib)", '-L', "dependency=$(Join-Path $environment.CARGO_TARGET_DIR 'debug/deps')",
                '--extern', "blake3=$lib", '-o', $launcher, $source) $launcherEnvironment -Seconds 120
            if ($compiled.exit -ne 0) {
                throw "'$rustc' compiling '$source' to '$launcher' exited $($compiled.exit). $($compiled.stderr)"
            }
        }

        $profileId = $packageProfileName.Substring('Nacre.W23F.'.Length)
        $profileControl = if ($direct) { Join-Path $StateDirectory "controller-profile-$profileId" }
            else { Join-Path $StateDirectory "profile-$profileId" }
        # Journal intent before creating the durable receipt directory.
        $state.profile_controls[$profileControl] = ''
        Save-State
        $null = New-AgentFixtureAgentDirectory $profileControl $read
        $controlId = [AgentFixtureNative]::PathIdentity($profileControl, $true)
        $state.profile_controls[$profileControl] = $controlId
        Save-State
        $profileStatus = New-AgentFixtureAgentDirectory (Join-Path $profileControl 'status') $write
        $statusId = [AgentFixtureNative]::PathIdentity($profileStatus, $true)
        $controller = [Security.Principal.WindowsIdentity]::GetCurrent()
        try { $creator = $controller.Owner.Value } finally { $controller.Dispose() }
        $config = @{ view = $view; image = $image; control = $control; profile = $packageProfileName
            package = $package.Value; profile_control = $profileControl; control_id = $controlId
            status_path = $profileStatus; status_id = $statusId; volume = $volume; creator = $creator
            libraries = @($libraries | ForEach-Object { Split-Path -Leaf $_ })
            loader_snaps = [bool]$AgentLoaderSnaps; agent_container = $AgentContainer; startup_trial = $AgentStartupTrial
            observer_probe_hive = $observerTaskHive }
        if ($direct) {
            $config.sid = $sid
            $config.owner = $owner.Value
            $config.result = New-AgentFixtureAgentDirectory (Join-Path $profileControl 'result') ''
            return @{ Direct = $config; Volume = $volume; Image = $image }
        }
        if (!$AgentStartupTrial) {
            $config.receipt_pipe = "Nacre-AgentReceipt-$profileId"
            $receiptInspection = [AgentFixtureNative+AgentReceiptInspection]::new(
                $config.receipt_pipe, $view, $owner.Value, $sid, $package.Value)
        }
        $task = Start-AgentFixtureTask Agent $config $result
        if ($task.ready -cne $package.Value) {
            throw "Ready SID '$($task.ready)' does not match $package for disposable AppContainer profile '$packageProfileName'."
        }
        @{ launcher = $launcher; Task = $task; Volume = $volume; Image = $image; ReceiptInspection = $receiptInspection }
    } catch {
        $primary = $_
        if ($receiptInspection) { $receiptInspection.Dispose() }
        try {
            if ($task) { Close-AgentFixtureObserverTask $task.name }
            if ($state.images -ccontains "$volume.vhdx" -and
                !($state.tasks.Values | Where-Object { $_['volume'] -ceq $volume })) { Remove-AgentFixtureImage $volume }
        } catch {
            $runIssues["agent disk $volume cleanup"] = $_.Exception.Message
            throw "Agent staging failed. $($primary.Exception.Message)$([Environment]::NewLine)Agent cleanup failed. $($_.Exception.Message)"
        }
        throw $primary
    }
}

function Stop-WalletAtBarrier {
    param([string] $Image, [string[]] $Arguments, [hashtable] $Variables, [string] $Cut)
    $info = New-AgentFixtureProcessInfo $Image $Arguments $Variables
    $launch = Start-AgentFixtureProcess $info
    $child = $launch.process
    $drained = $false
    try {
        $stderr = $child.StandardError.ReadToEndAsync()
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $marker = 'WALLET CUT ' + [regex]::Escape($Cut) + " pid $($child.Id)" + '$'
        $seen = [Collections.Generic.List[string]]::new()
        while ($clock.ElapsedMilliseconds -lt 90000) {
            $line = $child.StandardOutput.ReadLineAsync()
            if (!$line.Wait([Math]::Max(0, 90000 - [int] $clock.ElapsedMilliseconds))) { break }
            if ($null -eq $line.Result) { break }
            $seen.Add($line.Result)
            if ($line.Result -cmatch $marker) {
                # Kill only the process this invocation created.
                $child.Kill()
                if (!$child.WaitForExit(10000)) { throw 'Wallet process did not exit after the recorded cut.' }
                $drained = $stderr.Wait(5000)
                if (!$drained) { throw 'A descendant kept the wallet diagnostic stream open after the cut.' }
                return ($seen -join [Environment]::NewLine)
            }
        }
        $errorOutput = if ($stderr.IsCompletedSuccessfully) { $stderr.Result }
        throw "Wallet did not reach $Cut. $($seen -join [Environment]::NewLine) $errorOutput"
    } finally {
        if (!$child.HasExited) { $child.Kill(); $null = $child.WaitForExit(5000) }
        $child.Dispose()
    }
}

function Invoke-AgentFixtureWalletRestart {
    param($Suite, [string] $Image, [string] $Name, [string[]] $Arguments, [hashtable] $Variables)
    foreach ($cut in @('before-stage-flush', 'after-intent-flush', 'after-rename', 'after-completion-flush', 'ack')) {
        foreach ($mode in @('create', 'replace')) {
            $trial = "$Name ($mode, $cut, process interruption)"
            try {
                $parent = New-PrivateWalletParent (Join-Path $Variables.NACRE_TEST_FILE_ROOT ('cold-' + [Guid]::NewGuid().ToString('N')))
                $trialVars = $Variables.Clone()
                $trialVars.NACRE_TEST_WALLET_COLD_TARGET = Join-Path $parent 'wallet.nbe'
                $generation = if ($mode -eq 'replace') { 1 } else { 0 }
                if ($generation) {
                    $trialVars.NACRE_TEST_WALLET_COLD_PHASE = 'seed'
                    $seed = Invoke-CapturedProcess $Image $Arguments $trialVars -Seconds 90
                    if (!(Test-AgentFixtureExactPass $seed) -or $seed.text -cnotmatch 'WALLET ACK generation 1') {
                        throw "Wallet seed failed. $($seed.text) $($seed.stderr)"
                    }
                }
                $trialVars.NACRE_TEST_WALLET_COLD_PHASE = $mode
                $trialVars.NACRE_TEST_WALLET_COLD_CUT = $cut
                $record = Stop-WalletAtBarrier $Image $Arguments $trialVars $cut
                if ($cut -ne 'before-stage-flush') { $generation++ }
                if ($cut -eq 'ack' -and $record -cnotmatch "WALLET ACK generation $generation") {
                    throw "Missing acknowledgement before the acknowledged cut. $record"
                }
                $trialVars.NACRE_TEST_WALLET_COLD_PHASE = 'reopen'
                $trialVars.NACRE_TEST_WALLET_COLD_EXPECT = [string] $generation
                $run = Invoke-CapturedProcess $Image $Arguments $trialVars -Seconds 90
                if (!(Test-AgentFixtureExactPass $run) -or
                    $run.text -cnotmatch "WALLET VERIFIED replay 1, expected generation $generation, observed $generation" -or
                    $run.text -cnotmatch "WALLET VERIFIED replay 2, expected generation $generation, observed $generation") {
                    throw "Wallet replay failed. $record $($run.text) $($run.stderr)"
                }
                Add-AgentFixtureResult $Suite $trial 'passed' '' ($record + [Environment]::NewLine + $run.text)
            } catch {
                Add-AgentFixtureResult $Suite $trial 'failed' $_.Exception.Message $_.Exception.Data['FixtureOutput']
            }
        }
    }
    Add-AgentFixtureResult $Suite "$Name (VM power loss)" 'not run' 'Requires a host-controlled VM power cut and external receipt.' -DocumentedSkip
}

function Invoke-AgentFixtureCase {
    param($Suite, $Artifact, [string] $Name, [bool] $Ignored, $Rule)
    if ($Rule['Open']) {
        Add-AgentFixtureResult $Suite $Name 'not run' $Rule['Open'] -DocumentedSkip
        return
    }
    $role = $Rule['Role']
    $harnessName = $Name
    if ($role -eq 'Agent' -and $AgentStartupTrial) {
        $Name = Get-AgentFixtureAgentDiagnosticName $AgentStartupTrial
    }
    if ($Ignored -and !$role -and !($Suite.Package -eq 'nacre-p2p' -and $Suite.Target -eq 'integration')) {
        Add-AgentFixtureResult $Suite $Name 'not run' 'Ignored by the harness and no independent fixture contract is registered.'
        return
    }
    $needs = @($Suite.Needs) + @($Rule['Needs'] | Where-Object { $_ })
    $missing = @($needs | Where-Object { !$available[$_] })
    if ($missing.Count) {
        $reasons = foreach ($need in $missing) {
            $why = $runIssues[$need]
            if (!$why) {
                $why = switch ($need) {
                    'job-free' { 'Controller is in a Windows job. Use the row''s scheduled_task_command to rerun it.' }
                    'NACRE_TEST_INTERACTIVE_CONSOLE' { 'Requires an attached console and -InteractiveConsole.' }
                    default { 'required input is unavailable' }
                }
            }
            "$need ($why)"
        }
        $setupMissing = $missing | Where-Object { $_ -notin @('job-free', 'NACRE_TEST_INTERACTIVE_CONSOLE') }
        Add-AgentFixtureResult $Suite $Name 'not run' ($reasons -join ', ') -DocumentedSkip:(!$setupMissing)
        return
    }

    $vars = $environment.Clone()
    $task = $null
    $agentVolume = $null
    $agentDirect = $null
    $receiptInspection = $null
    $quotaProof = $null
    $output = ''
    $image = $Artifact.Image
    $arguments = @('--exact', $harnessName, '--include-ignored', '--test-threads=1', '--nocapture', '--color', 'never')
    if ($role -eq 'WalletRestart') {
        Invoke-AgentFixtureWalletRestart $Suite $image $Name $arguments $vars
        return
    }
    try {
        try {
            switch ($role) {
                Acl {
                    $secondary = [Security.Principal.SecurityIdentifier]::new($state.sid)
                    $parent = New-FixtureDirectory (Join-Path $vars.NACRE_TEST_FILE_ROOT ('acl-' + [Guid]::NewGuid().ToString('N'))) `
                        $owner @((New-FixtureRule $secondary 'ReadAndExecute,CreateDirectories' 'None'))
                    $vars.NACRE_TEST_FILE_ROOT = $parent
                    $exchange = New-AgentFixtureExchange $vars.NACRE_TEST_ACL_EXCHANGE
                    $vars.NACRE_TEST_ACL_EXCHANGE = $exchange
                    $task = Start-AgentFixtureTask Acl @{ exchange = $exchange; root = $parent }
                    $sid = Wait-FixtureMarker (Join-Path $exchange 'ready') 45 $task.failure
                    if ($sid -cne $state.sid) { throw 'ACL observer reported a different user.' }
                }
                Pipe {
                    $exchange = New-AgentFixtureExchange $vars.NACRE_TEST_PIPE_EXCHANGE
                    $vars.NACRE_TEST_PIPE_EXCHANGE = $exchange
                    $task = Start-AgentFixtureTask Pipe @{ exchange = $exchange }
                    $ready = Wait-FixtureMarker (Join-Path $exchange 'second-sid.ready') 45 $task.failure
                    if (($ready -split ' ')[0] -cne $state.sid) { throw 'Pipe observer reported a different user.' }
                }
                { $_ -in @('Quota', 'Fence') } {
                    if ($role -eq 'Quota') { Assert-AgentFixtureQuota $vars.NACRE_TEST_QUOTA_ROOT 64MB 48MB }
                    $stagedImage = Join-Path $state.variables['observer'] ("$role-" + [Guid]::NewGuid().ToString('N') + '.exe')
                    Copy-AgentFixtureObserverImage $image $stagedImage
                    $childVars = @{}
                    if ($role -eq 'Quota') { $childVars.NACRE_TEST_QUOTA_ROOT = $vars.NACRE_TEST_QUOTA_ROOT }
                    else {
                        $exchange = New-AgentFixtureExchange $vars.NACRE_TEST_FENCE_EXCHANGE
                        $vars.NACRE_TEST_FENCE_EXCHANGE = $exchange
                        $childVars.NACRE_TEST_FENCE_EXCHANGE = $exchange
                        $childVars.NACRE_TEST_FENCE_OBSERVER = '1'
                    }
                    $task = Start-AgentFixtureTask $role @{ image = $stagedImage; test = $Name; variables = $childVars
                        unit = $(if ($role -eq 'Quota') { $state.volumes.other.unit } else { 0 }); quota_limit = 64MB }
                    if ($role -eq 'Quota') {
                        $quotaProof = Wait-FixtureMarker (Join-Path $task.result 'quota-ready') 60 $task.failure
                        Assert-AgentFixtureQuotaProof $quotaProof $state.sid $state.volumes.other.unit 64MB $vars.NACRE_TEST_QUOTA_ROOT
                    }
                }
                Foreign {
                    $task = Start-AgentFixtureTask Foreign @{}
                    $null = Read-AgentFixtureTask $task 30
                    $parent = New-PrivateWalletParent (Join-Path $vars.NACRE_TEST_FILE_ROOT ('foreign-' + [Guid]::NewGuid().ToString('N')))
                    $foreign = Join-Path $parent 'foreign.nbe'
                    [IO.File]::Move((Join-Path $task.result 'wallet/foreign.nbe'), $foreign)
                    if ((Get-Acl -LiteralPath $foreign).GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $state.sid) {
                        throw 'Moving the foreign wallet did not preserve the observer owner.'
                    }
                    $vars.NACRE_TEST_WALLET_FOREIGN_FILE = $foreign
                }
                PrivateParent {
                    $vars.NACRE_TEST_WALLET_DEVICE_ROOT = Join-Path $vars.NACRE_TEST_FILE_ROOT ('new-' + [Guid]::NewGuid().ToString('N'))
                }
                Unit512 { $vars.NACRE_TEST_FILE_ROOT = $state.variables['file-root-512'] }
                Agent {
                    $prepared = Invoke-AgentFixtureAgentSetup $Artifact
                    $task = $prepared['Task']
                    $agentVolume = $prepared['Volume']
                    $agentDirect = $prepared['Direct']
                    $receiptInspection = $prepared['ReceiptInspection']
                    if ($AgentStartupTrial) {
                        $hash = (Get-FileHash -LiteralPath $prepared.Image -Algorithm SHA256).Hash
                        $output = "Agent image SHA256 $hash.`n"
                    } else { $vars.NACRE_TEST_AGENT_LAUNCHER = $prepared.launcher }
                }
            }
        } catch {
            Add-AgentFixtureResult $Suite $Name 'not run' (Format-AgentFixtureFailure $_) $output
            return
        }

        if ($role -eq 'Agent' -and $AgentStartupTrial) {
            if ($agentDirect) {
                Invoke-FixtureAgentBroker $agentDirect
                $agentResult = $agentDirect.result
            } else {
                Write-FixtureMarker (Join-Path $task.profile_control 'launch') 'Start the diagnostic worker.'
                $reply = Read-AgentFixtureTask $task 25
                if ($reply.exit -ne 0) { throw 'The startup broker did not complete successfully.' }
                $agentResult = $task.result
            }
            $proof = [IO.File]::ReadAllText((Join-Path $agentResult 'agent-access'))
            $proofPattern = switch -CaseSensitive ($AgentStartupTrial) {
                'JobChildControl' { '\AWorker CreateProcessW succeeded and the suspended child was terminated\.\r?\n' }
                'JobChildDenial' { '\AWorker CreateProcessW denied \(Win32 (5|1816)\)\.\r?\n' }
                default { '\AStartup probe exited 0 after suspended access checks\.\r?\n' }
            }
            if ($proof -cnotmatch $proofPattern) { throw 'Expected proof from the diagnostic worker.' }
            $qualification = if ($AgentStartupTrial -cin @('JobChildControl', 'JobChildDenial')) { 'child-creation' }
                else { 'startup-only' }
            Add-AgentFixtureResult $Suite $Name 'passed' -Output "$output$proof" -Qualification $qualification
            return
        }

        $run = if ($role -eq 'Quota') { Read-AgentFixtureTask $task 120 }
        else { Invoke-CapturedProcess $image $arguments $vars }
        $output = Get-AgentFixtureOutputTail $run.text $run['stderr']
        if ($quotaProof) { $output = "$quotaProof`n$output" }
        if (!(Test-AgentFixtureExactPass $run)) {
            if ($task -and (Test-Path -LiteralPath $task.failure)) {
                $output += [Environment]::NewLine + [IO.File]::ReadAllText($task.failure)
            }
            Add-AgentFixtureResult $Suite $Name 'failed' "Expected one exact passing test. Exit $($run.exit)." $output
            return
        }
        if ($task -and $role -notin @('Quota', 'Foreign')) {
            $reply = Read-AgentFixtureTask $task 20
            if ($reply.exit -ne 0 -or ($role -eq 'Fence' -and !(Test-AgentFixtureExactPass $reply))) {
                Add-AgentFixtureResult $Suite $Name 'failed' 'The second-account fixture did not pass.' `
                    ($output + [Environment]::NewLine + (Get-AgentFixtureOutputTail $reply.text $reply.stderr))
                return
            }
        }
        if ($role -eq 'DetachedConsole' -and !$available['NACRE_TEST_INTERACTIVE_CONSOLE']) {
            Add-AgentFixtureResult $Suite "$Name (detached console)" 'passed'
            Add-AgentFixtureResult $Suite "$Name (default console)" 'not run' 'Requires an attached console and -InteractiveConsole.' -DocumentedSkip
        } elseif ($role -eq 'Quota') {
            Add-AgentFixtureResult $Suite $Name 'passed' -Output $output
        } elseif ($role -eq 'Agent' -and $task) {
            $agentProof = Read-AgentFixtureTaskStream $task 'agent-access'
            if (!(Test-AgentFixtureAgentWorkerProof $agentProof $state.sid $task.ready $AgentContainer)) {
                throw "Agent task '$($task.name)' did not prove a clean worker exit from the non-interactive window station after suspended access checks."
            }
            Add-AgentFixtureResult $Suite $Name 'passed' -Output "$agentProof`n$output" -HarnessPass
        } elseif ($Name -ceq 'windows_wallet_conpty') {
            if (!(Test-AgentFixtureConptyProof $run.text)) { throw 'ConPTY did not report both unique outer transcript counts.' }
            Add-AgentFixtureResult $Suite $Name 'passed' -Output $output
        } elseif ($role -eq 'Agent') {
            Add-AgentFixtureResult $Suite $Name 'passed' -Output $output -Qualification 'external-launcher' -HarnessPass
        } else { Add-AgentFixtureResult $Suite $Name 'passed' }
    } catch {
        $reason = Format-AgentFixtureFailure $_
        $output = Get-AgentFixtureOutputTail $output $_.Exception.Data['FixtureOutput']
        if ($task) {
            $output += [Environment]::NewLine + (Get-AgentFixtureOutputTail `
                (Read-AgentFixtureTaskStream $task 'output') (Read-AgentFixtureTaskStream $task 'stderr'))
        }
        if ($quotaProof -and !$output.Contains($quotaProof)) { $output = "$quotaProof`n$output" }
        Add-AgentFixtureResult $Suite $Name 'failed' $reason $output
    } finally {
        if ($task -or $agentDirect) {
            try {
                $inspectionProof = if ($receiptInspection) {
                    try { $receiptInspection.Finish() }
                    catch { "Read controller receipt inspection. $($_.Exception.Message)" }
                }
                try {
                    if ($task) { Close-AgentFixtureObserverTask $task.name }
                    elseif ($agentDirect) {
                        try {
                            # Read direct diagnostics before removing its private recovery directory.
                            $row = $results[$results.Count - 1]
                            foreach ($stream in @('agent-profile', 'agent-loader')) {
                                $path = Join-Path $agentDirect.result $stream
                                if ([IO.File]::Exists($path)) { $row.output += "`n" + [IO.File]::ReadAllText($path) }
                            }
                        } finally { Remove-AgentFixtureControllerProfile $agentDirect.profile_control }
                    }
                    if ($agentVolume) { Clear-AgentFixtureProcessRecords }
                }
                finally {
                    if ($task -and $agentVolume -and $results.Count) {
                        $row = $results[$results.Count - 1]
                        if ($row.test -ceq $Name) {
                            try {
                                if ($inspectionProof) {
                                    $row.output += "`n$inspectionProof"
                                    if ($row.status -eq 'failed') {
                                        $brokerError = Read-AgentFixtureTaskStream $task 'error'
                                        $row.reason += "`n$brokerError`n$inspectionProof"
                                        Write-Host "$brokerError`n$inspectionProof"
                                        if ($brokerError -and !$row.output.Contains($brokerError)) {
                                            $row.output += "`n$brokerError"
                                        }
                                    }
                                }
                                $accessText = Read-AgentFixtureTaskStream $task 'agent-access'
                                if ($accessText -and !$row.output.Contains($accessText)) {
                                    $row.output += "`n$accessText"
                                }
                                $profileText = Read-AgentFixtureTaskStream $task 'agent-profile'
                                if ($profileText) { $row.output += "`n$profileText" }
                                if ($AgentLoaderSnaps) {
                                    $loader = Read-AgentFixtureTaskStream $task 'agent-loader'
                                    if (!$loader) { $loader = 'No loader trace was published by the observer.' }
                                    $row.output += "`n$loader"
                                }
                                if ([IO.File]::Exists($task.failure)) {
                                    $failure = [IO.File]::ReadAllText($task.failure)
                                    if (!$row.output.Contains($failure)) { $row.output += "`n$failure" }
                                }
                            } catch { $row.output += "`nRead agent diagnostics. $($_.Exception.Message)" }
                        }
                    }
                }
                if ($agentVolume) {
                    Remove-AgentFixtureImage $agentVolume
                    if ($receiptInspection -and $results.Count -and $results[$results.Count - 1].test -ceq $Name) {
                        $results[$results.Count - 1].output += "`nAgent VHDX detached and removed."
                    }
                }
            } catch {
                $cleanup = Format-AgentFixtureFailure $_
                $resource = if ($task) { "task $($task.name)" } else { 'agent profile' }
                $runIssues[$resource] = $cleanup
                if ($results.Count -gt 0) {
                    $row = $results[$results.Count - 1]
                    if ($row.test -ceq $Name) {
                        $row['cleanup_error'] = $cleanup
                        if ($row.status -eq 'passed') {
                            $row.status = 'failed'
                            $row.reason = 'Fixture cleanup failed.'
                        }
                    }
                }
                Write-Host "Fixture cleanup for $resource failed. $_"
            } finally { if ($receiptInspection) { $receiptInspection.Dispose() } }
        }
    }
}

function Get-AgentFixtureMachine {
    param([string] $Image)
    $stream = [IO.File]::OpenRead($Image)
    try {
        $reader = [IO.BinaryReader]::new($stream)
        if ($reader.ReadUInt16() -ne 0x5a4d -or $stream.Length -lt 64) { throw 'Expected a Windows PE image.' }
        $stream.Position = 60
        $stream.Position = $reader.ReadUInt32()
        if ($reader.ReadUInt32() -ne 0x4550) { throw 'Invalid PE signature.' }
        $reader.ReadUInt16()
    } finally { $stream.Dispose() }
}

function Write-AgentFixtureSummary {
    param($Summary)
    $null = [IO.Directory]::CreateDirectory((Split-Path -Parent $SummaryPath))
    [IO.File]::WriteAllText($SummaryPath, (ConvertTo-Json -InputObject $Summary -Depth 12))
    Write-Host "Fixture results written to $SummaryPath"
}

function Invoke-AgentFixture {
    param([Security.SecureString] $ObserverPassword, [ref] $RunSummary)
    $runIssues = $state.issues.Clone()
    # Older fixture journals stored this host limitation as a setup issue.
    $runIssues.Remove('job-free')
    $manifest = Import-PowerShellDataFile -LiteralPath (Join-Path $PSScriptRoot 'suites.psd1')
    $jobFreeTests = @($manifest.Cases.Keys | Where-Object { 'job-free' -in $manifest.Cases[$_]['Needs'] } | Sort-Object)
    $jobFreeCommand = if ($jobFreeTests.Count) { Get-AgentFixtureJobFreeCommand }
    $selectedTests = if ($JobFreeOnly) { $jobFreeTests } else { $Test }
    $remainingTests = @($selectedTests | Where-Object { $_ })
    $results = [Collections.Generic.List[object]]::new()
    $build = if ($BuildDirectory) { $BuildDirectory } else { Join-Path $StateDirectory "build-$($state.id)" }
    if ($BuildDirectory) { $null = [IO.Directory]::CreateDirectory($build) }
    elseif (!$state['build']) {
        $state.build = @{ id = '' }
        Save-State
        $state.build.id = [AgentFixtureNative]::CreateOwnedDirectory($build, $owner.Value)
        Save-State
    } elseif (!$state.build.id -or [AgentFixtureNative]::PathIdentity($build, $true) -cne $state.build.id) {
        throw "Cannot verify disposable Cargo target '$build'."
    }
    $state.process_roots[$build] = $true
    Save-State
    $environment = @{
        CARGO_TARGET_DIR = $build
        NACRE_TEST_ALLOW_BIND_SKIP = '0'
    }
    $available = @{}
    foreach ($entry in $state.variables.GetEnumerator()) {
        $available[$entry.Key] = $entry.Value
        if ($entry.Key -cmatch '^(NACRE_TEST_|NACRE_EXPORT_TEST_|TEMP$)') { $environment[$entry.Key] = $entry.Value }
    }
    if ($environment.ContainsKey('TEMP')) { $environment.TMP = $environment.TEMP }
    if (!$Bare) { $Bare = $env:NACRE_TEST_BARE }
    if (!$Bare) {
        $architecture = if ($Target.StartsWith('aarch64')) { 'arm64' } else { 'x64' }
        $Bare = Join-Path $repo "sidecar/node_modules/bare-runtime-win32-$architecture/bin/bare.exe"
    }
    if (!$Python) { $Python = $env:NACRE_TEST_PYTHON }
    if (!$Python) {
        $command = Get-Command python.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($command) { $Python = $command.Source }
    }
    if (!$AgentLauncher) { $AgentLauncher = $env:NACRE_TEST_AGENT_LAUNCHER }
    foreach ($item in @{
        NACRE_TEST_BARE = $Bare; NACRE_TEST_PYTHON = $Python; NACRE_TEST_AGENT_LAUNCHER = $AgentLauncher
    }.GetEnumerator()) {
        if ($item.Value -and (Test-Path -LiteralPath $item.Value -PathType Leaf)) {
            $environment[$item.Key] = (Resolve-Path -LiteralPath $item.Value).Path
            $available[$item.Key] = $environment[$item.Key]
        }
    }
    if ($AgentLauncher -and !$environment.ContainsKey('NACRE_TEST_AGENT_LAUNCHER')) {
        $runIssues['NACRE_TEST_AGENT_LAUNCHER'] = 'The supplied launcher path does not name a file.'
        $manifest.Cases.pilot_agent_native_isolation.Needs = @('NACRE_TEST_AGENT_LAUNCHER')
    }
    if ($available['NACRE_TEST_BARE']) {
        try {
            $machine = if ($Target.StartsWith('aarch64')) { 0xaa64 } else { 0x8664 }
            if ((Get-AgentFixtureMachine $available['NACRE_TEST_BARE']) -ne $machine) {
                throw "Bare architecture must match $Target."
            }
            $runtime = Invoke-CapturedProcess $available['NACRE_TEST_BARE'] @('--version') $environment -Seconds 20
            if ($runtime.exit -ne 0) { throw "Bare --version exited $($runtime.exit)." }
        } catch {
            $runIssues['NACRE_TEST_BARE'] = $_.Exception.Message
            $available.Remove('NACRE_TEST_BARE')
            $environment.Remove('NACRE_TEST_BARE')
        }
    }
    if ($available['NACRE_TEST_PYTHON']) {
        try {
            $runtime = Invoke-CapturedProcess $available['NACRE_TEST_PYTHON'] @('--version') $environment -Seconds 20
            if ($runtime.exit -ne 0 -or ($runtime.text + $runtime.stderr) -notmatch 'Python 3\.') {
                throw "Python --version failed for '$($available['NACRE_TEST_PYTHON'])'. Exit $($runtime.exit). $($runtime.text) $($runtime.stderr)"
            }
        } catch {
            $runIssues['NACRE_TEST_PYTHON'] = $_.Exception.Message
            $available.Remove('NACRE_TEST_PYTHON')
            $environment.Remove('NACRE_TEST_PYTHON')
        }
    }
    if (Test-Path -LiteralPath $TokenizerDirectory -PathType Container) {
        $environment.NACRE_TEXT_TOKENIZER_DIR = (Resolve-Path -LiteralPath $TokenizerDirectory).Path
        $missingPins = @('tokenizer.json', 'tokenizer_config.json', 'chat_template.jinja') | Where-Object {
            !(Test-Path -LiteralPath (Join-Path $TokenizerDirectory $_) -PathType Leaf)
        }
        if ($missingPins) {
            $runIssues['NACRE_TEXT_TOKENIZER_DIR'] = "Missing $($missingPins -join ', ')."
        } else { $available['NACRE_TEXT_TOKENIZER_DIR'] = $environment['NACRE_TEXT_TOKENIZER_DIR'] }
    }
    if ($env:NACRE_TEST_HANDLE_TYPES) { $environment.NACRE_TEST_HANDLE_TYPES = '1' }
    if ($InteractiveConsole) {
        $available.NACRE_TEST_INTERACTIVE_CONSOLE = $true
        $environment.NACRE_TEST_INTERACTIVE_CONSOLE = '1'
    }
    $available['job-free'] = ![AgentFixtureNative]::CurrentProcessInJob()
    $fallback = Get-Content -Raw -LiteralPath (Join-Path $repo 'ci/tests/host-platform-tests.json') | ConvertFrom-Json
    $resetPassword = $null
    $probeLogonId = $null
    try {
        try {
            # A shared target directory lets Cargo reuse artifacts across fixture states.
            $free = [AgentFixturePaths]::CheckBuildSpace($build, $BuildReserveBytes)
            Write-Host "Cargo build directory $build has $free available bytes. Preflight requires $BuildReserveBytes bytes."
        } catch {
            $runIssues['build preflight'] = $_.Exception.Message
            throw
        }
        Test-AgentFixtureVolumes
        foreach ($pendingTask in @($state.tasks.Keys)) { Close-AgentFixtureObserverTask $pendingTask }
        foreach ($path in @($state.profile_controls.Keys)) {
            if ((Split-Path -Leaf $path) -clike 'controller-profile-*') { Remove-AgentFixtureControllerProfile $path }
        }
        Clear-AgentFixtureProcessRecords
        $observerTaskHive = $null
        if ($available['observer'] -and !$JobFreeOnly) {
            $probe = $null
            try {
                $account = Assert-AgentFixtureObserverAccount
                # A separate Run gets a fresh in-memory password for this
                # disposable account. Prepare never journals credentials.
                if (!$ObserverPassword) {
                    $resetPassword = New-AgentFixturePassword
                    Set-LocalUser -SID $account.SID -Password $resetPassword
                    $ObserverPassword = $resetPassword
                }
                Set-FixtureBatchLogon $account.SID $true
                $probe = Start-AgentFixtureTask Probe @{ working_directory = $PSHOME }
                if (!$state['profile_path']) {
                    $userProfile = Get-AgentFixtureObserverProfile $state.sid
                    $path = Get-AgentFixtureProfilePath $state.sid $userProfile
                    if ($path) { $state.profile_path = $path; Save-State }
                }
                $reply = Read-AgentFixtureTask $probe 15
                if ($reply.exit -ne 0) { throw 'Observer task control failed.' }
                $observerTaskHive = Read-AgentFixtureTaskStream $probe 'user-hive'
                if ($observerTaskHive -cne 'True') { throw 'The observer did not find the fixture-loaded profile.' }
                $probeLogonId = Read-AgentFixtureTaskStream $probe 'logon-id'
                if ($probeLogonId -cnotmatch '^0x[0-9A-F]{16}$') { throw 'Observer task did not report its logon ID.' }
            } catch {
                $runIssues['observer'] = $_.Exception.Message
                $available.Remove('observer')
            } finally {
                if ($probe) {
                    try { Close-AgentFixtureObserverTask $probe.name }
                    catch {
                        $runIssues["task $($probe.name)"] = $_.Exception.Message
                        throw
                    }
                }
            }
        }
        foreach ($suite in $manifest.Suites) {
            $expected = @(Get-AgentFixtureRequiredTests $suite $fallback.windows $selectedTests)
            if ($selectedTests) {
                if (!$expected.Count) { continue }
                $remainingTests = @($remainingTests | Where-Object { $_ -cnotin $expected })
            }
            try {
                $artifact = Get-AgentFixtureArtifact $suite
                $cases = @(Get-AgentFixtureNames $artifact.Image | Where-Object { $_ -cmatch $suite.Select })
                $ignored = @(Get-AgentFixtureNames $artifact.Image -Ignored)
                if (!$cases.Count) { throw 'The compiled harness listed no matching tests.' }
                if ($selectedTests) { $cases = @($cases | Where-Object { $_ -cin $selectedTests }) }
                foreach ($name in $expected) {
                    if ($name -cnotin $cases) {
                        $rowName = if ($AgentStartupTrial -and $name -ceq 'pilot_agent_native_isolation') {
                            Get-AgentFixtureAgentDiagnosticName $AgentStartupTrial
                        } else { $name }
                        Add-AgentFixtureResult $suite $rowName 'not run' 'The harness did not list this named test.'
                    }
                }
            } catch {
                $why = Format-AgentFixtureFailure $_
                if (!$expected.Count) { $expected = @('<test inventory unavailable>') }
                foreach ($name in $expected) {
                    $rowName = if ($AgentStartupTrial -and $name -ceq 'pilot_agent_native_isolation') {
                        Get-AgentFixtureAgentDiagnosticName $AgentStartupTrial
                    } else { $name }
                    Add-AgentFixtureResult $suite $rowName 'not run' $why
                }
                continue
            }
            foreach ($name in $cases) {
                $rule = $manifest.Cases[$name]
                if (!$rule) { $rule = @{} }
                Invoke-AgentFixtureCase $suite $artifact $name ($name -cin $ignored) $rule
            }
        }
        if ($remainingTests.Count) { throw "No fixture row for $($remainingTests -join ', ')." }
    } finally {
        if ($resetPassword) { $resetPassword.Dispose() }
        Assert-AgentFixtureExternalPath $SummaryPath
        $summary = [ordered]@{ target = $Target; owner_sid = $owner.Value; observer_sid = $state.sid
            fixture_version = [AgentFixturePaths]::FixtureVersion
            observer_probe_logon_id = $probeLogonId
            host_architecture = [string] [Runtime.InteropServices.RuntimeInformation]::OSArchitecture
            process_architecture = [string] [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture
            page_size = [Environment]::SystemPageSize; in_job = !$available['job-free']
            job_free_tests = $jobFreeTests
            volumes = $state.volumes.Clone(); setup_issues = $runIssues; tests = $results }
        Write-AgentFixtureSummary $summary
        $RunSummary.Value = $summary
    }
    Assert-AgentFixtureRunComplete $summary
}
