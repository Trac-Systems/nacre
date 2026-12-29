# Loaded by fixtures.ps1 after the CI VHD and ACL helpers.
function Save-State {
    if ($state.version -eq 2) { $state.revision = [long]$state['revision'] + 1 }
    Write-AgentFixtureJournal $state "$stateFile.tmp" $stateFile
}

function Write-AgentFixtureJournal {
    param($Record, [string] $Stage, [string] $Path)
    $json = ConvertTo-Json -InputObject $Record -Depth 16
    $file = [IO.File]::Open($Stage, 'CreateNew', 'Write', 'None')
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($json)
        $file.Write($bytes, 0, $bytes.Length)
        $file.Flush($true)
    } finally { $file.Dispose() }
    [IO.File]::Move($Stage, $Path, $true)
}

# GetAttributes distinguishes a missing name from a sharing or access failure.
function Test-AgentFixturePathPresent {
    param([string] $Path)
    try { $null = [IO.File]::GetAttributes($Path); $true }
    catch {
        if ($_.Exception.GetBaseException() -is [IO.FileNotFoundException] -or
            $_.Exception.GetBaseException() -is [IO.DirectoryNotFoundException]) { return $false }
        throw
    }
}

function Read-AgentFixtureJournal {
    param([string] $Path)
    $attributes = [IO.File]::GetAttributes($Path)
    if ($attributes -band ([IO.FileAttributes]::Directory -bor [IO.FileAttributes]::ReparsePoint)) {
        throw "Expected an ordinary fixture journal at '$Path'."
    }
    ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($Path)) -AsHashtable
}

function Assert-AgentFixtureStateRecord {
    param($Record, [string] $DirectoryId)
    if ($Record.version -notin @(1, 2) -or $Record.owner -cne $owner.Value -or
        $Record.id -cnotmatch '^[0-9a-f]{32}$' -or
        $Record.account -cne ('nw23f-' + $Record.id.Substring(0, 14)) -or
        ($Record.version -eq 2 -and ($Record['directory_id'] -cne $DirectoryId -or [long]$Record['revision'] -lt 1))) {
        throw 'Invalid fixture state journal or directory identity.'
    }
}

function Read-AgentFixtureState {
    param([string] $DirectoryId)
    $record = if (Test-AgentFixturePathPresent $stateFile) {
        $saved = Read-AgentFixtureJournal $stateFile
        Assert-AgentFixtureStateRecord $saved $DirectoryId
        $saved
    }
    if (Test-AgentFixturePathPresent "$stateFile.tmp") {
        try {
            $staged = Read-AgentFixtureJournal "$stateFile.tmp"
            Assert-AgentFixtureStateRecord $staged $DirectoryId
            $previous = if ($record) { [long]$record['revision'] } else { 0 }
            if ($staged.version -ne 2 -or [long]$staged.revision -ne ($previous + 1) -or
                ($record -and ($record.version -ne 2 -or $record.id -cne $staged.id))) {
                throw 'Staged state has no verified continuation.'
            }
            [IO.File]::Move("$stateFile.tmp", $stateFile, [bool]$record)
            $record = $staged
        } catch { throw "Cleanup incomplete. Cannot recover '$stateFile.tmp'. $_" }
    }
    $record
}

function Format-AgentFixtureFailure {
    param([Management.Automation.ErrorRecord] $Failure)
    $message = $Failure.Exception.Message
    $cause = $Failure.Exception.GetBaseException()
    if ($cause -is [ComponentModel.Win32Exception]) {
        if (!$message.Contains("Win32 $($cause.NativeErrorCode)")) { $message += " Win32 $($cause.NativeErrorCode)." }
    } elseif ($cause -is [IO.IOException] -or $cause -is [Runtime.InteropServices.ExternalException] -or
        $cause -is [UnauthorizedAccessException]) {
        $code = '0x{0:X8}' -f $cause.HResult
        if (!$message.Contains($code)) { $message += " HRESULT $code." }
    }
    $message
}

function Set-Fixtures {
    param([string[]] $Names, [scriptblock] $Setup)
    try { & $Setup } catch {
        foreach ($name in $Names) {
            if (!$state.variables.Contains($name)) { $state.issues[$name] = Format-AgentFixtureFailure $_ }
        }
        Write-Host "Fixture setup for $($Names -join ', ') failed. $_"
    } finally { Save-State }
}

function New-AgentFixtureVolume {
    param([string] $Name, [string] $FileSystem, [int] $SizeMiB, [int] $Unit = 4096,
        [Security.Principal.SecurityIdentifier] $SharedWith, [string] $DeviceSddl)
    $image = Join-Path $StateDirectory "$Name.vhdx"
    if (Test-AgentFixturePathPresent $image) { throw "Image already exists at $image" }
    $state.images += "$Name.vhdx"
    Save-State
    if ($SharedWith) {
        # Marker publication and exchange-probe cleanup also need DELETE on
        # the mounted device. The backing VHDX remains private to the owner.
        $DeviceSddl = "O:$($owner.Value)D:P(A;;GA;;;SY)(A;;GA;;;$($owner.Value))(A;;0x1301bf;;;$($SharedWith.Value))"
    }
    $temporary = @{ Images = [Collections.Generic.List[string]]::new()
        Mounts = [Collections.Generic.List[string]]::new() }
    $created = {
        param($Path)
        $state.image_ids[$Name] = [AgentFixtureNative]::PathIdentity($Path, $false)
        Save-State
    }
    $attached = {
        param($Path, $Mounted)
        $actualId = [AgentFixtureNative]::PathIdentity($Path, $false)
        if ($actualId -cne $state.image_ids[$Name]) {
            throw "Attached image '$Path' differs from the created file. Expected $($state.image_ids[$Name]), found $actualId."
        }
        $state.attached_image_ids[$Name] = $actualId
        $state.attached_devices[$Name] = [string]$Mounted.DevicePath
        Save-State
    }
    $volume = New-FixtureVolume $temporary $StateDirectory $Name $FileSystem $SizeMiB $DeviceSddl $created $attached
    if ($FileSystem -eq 'NTFS' -and $volume.AllocationUnitSize -ne $Unit) {
        $imageDisk = Get-DiskImage -ImagePath $image | Get-Disk
        $partition = Get-Partition -DiskNumber $imageDisk.Number | Where-Object DriveLetter -eq $volume.DriveLetter
        if (!$partition) { throw "The formatted partition disappeared from $image." }
        $volume = Format-Volume -Partition $partition -FileSystem NTFS -AllocationUnitSize $Unit `
            -NewFileSystemLabel $volume.FileSystemLabel -Force -Confirm:$false
    }
    if (!$volume.DriveLetter -or $volume.DriveType -ne 'Fixed' -or $volume.FileSystem -ne $FileSystem -or
        ($FileSystem -eq 'NTFS' -and $volume.AllocationUnitSize -ne $Unit)) {
        throw "Unexpected volume geometry for $image"
    }
    $state.volumes[$Name] = @{ letter = [string] $volume.DriveLetter; unit = $volume.AllocationUnitSize
        file_system = $FileSystem; id = $volume.UniqueId
        root = [AgentFixtureNative]::FinalFixturePath("$($volume.DriveLetter):\") }
    Save-State
    "$($volume.DriveLetter):\"
}

function Remove-AgentFixtureImage {
    param([string] $Name)
    if ($Name -cnotmatch '^(agent-[a-f0-9]{32}|main|other|fat|512|full)$') { throw "Invalid fixture image name '$Name'." }
    $path = Join-Path $StateDirectory "$Name.vhdx"
    $identity = if ($state.version -eq 2) { $state.image_ids[$Name] }
        elseif ($state['agent_image_ids']) { $state.agent_image_ids[$Name] }
    if (Test-AgentFixturePathPresent $path) {
        if (!$identity) { throw "No recorded file identity for '$path'." }
        $pin = [AgentFixtureNative]::PinFixturePath($path, $identity, $false)
        try {
            $image = Get-DiskImage -ImagePath $path
            if ($image.Attached) { Dismount-DiskImage -ImagePath $path }
            if ((Get-DiskImage -ImagePath $path).Attached) { throw "Image '$path' is still attached." }
        } finally { $pin.Dispose() }
        [AgentFixtureNative]::DeleteFixturePath($path, $identity, $false)
        if (Test-AgentFixturePathPresent $path) { throw "Image '$path' is pending deletion." }
    } elseif ($state.volumes.Contains($Name)) {
        # An absent backing name is insufficient if the recorded mount lives on.
        $volumeId = $state.volumes[$Name].id
        if (Get-Volume | Where-Object UniqueId -eq $volumeId) {
            throw "Backing file '$path' is absent but recorded volume '$volumeId' is still present."
        }
    } elseif ($state.version -eq 2 -and $state.attached_image_ids[$Name]) {
        $attachedPath = $state.attached_devices[$Name]
        # An interrupted format can leave only an attachment record.
        $disks = @(Get-Disk | Where-Object { $_.Path -ieq $attachedPath -or
            ($attachedPath -match 'PhysicalDrive([0-9]+)$' -and $_.Number -eq [int]$Matches[1]) })
        if (!$attachedPath -or $disks.Count) {
            throw "Backing file '$path' is absent and attachment '$attachedPath' cannot be verified absent."
        }
    }
    if ($state.version -eq 2) {
        $state.attached_devices.Remove($Name)
        $state.image_ids.Remove($Name)
        $state.attached_image_ids.Remove($Name)
    }
    $state.volumes.Remove($Name)
    $state.images = @($state.images | Where-Object { $_ -cne "$Name.vhdx" })
    Save-State
}

function Set-AgentFixtureVolumeRoot {
    param([string] $Path, [string] $ExtraAces)
    $sddl = "O:$($owner.Value)D:P(A;OICI;FA;;;$($owner.Value))$ExtraAces"
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm($sddl)
    $directory = [IO.DirectoryInfo]::new($Path)
    $setFailure = $null
    try { [IO.FileSystemAclExtensions]::SetAccessControl($directory, $acl) }
    catch { $setFailure = Format-AgentFixtureFailure $_ }
    try { $actualSddl = [AgentFixtureNative]::FixtureAccessSddl($Path, $true) }
    catch {
        throw "Read back root '$Path' after setting its protected DACL. $setFailure $(Format-AgentFixtureFailure $_)"
    }
    if ($setFailure) { throw "Set root DACL at '$Path' failed. $setFailure Actual SDDL $actualSddl" }
    $actual = [Security.AccessControl.DirectorySecurity]::new()
    $actual.SetSecurityDescriptorSddlForm($actualSddl)
    # Assert by ACE to allow Windows to normalize ACE order and SDDL spellings.
    Assert-FixtureAcl $directory $acl $actual
    Write-Host "Fixture root '$Path' SDDL $actualSddl"
}

function Test-AgentFixtureVolumes {
    foreach ($entry in $state.volumes.GetEnumerator()) {
        $saved = $entry.Value
        try {
            $path = Join-Path $StateDirectory "$($entry.Key).vhdx"
            if (!$state.attached_image_ids[$entry.Key] -or
                [AgentFixtureNative]::PathIdentity($path, $false) -cne $state.attached_image_ids[$entry.Key]) {
                throw "Backing file identity changed for '$path'."
            }
            $disk = Get-DiskImage -ImagePath (Join-Path $StateDirectory "$($entry.Key).vhdx") | Get-Disk
            $partition = Get-Partition -DiskNumber $disk.Number | Where-Object DriveLetter -eq $saved.letter
            if (!$partition) { throw "Image $($entry.Key) lost drive $($saved.letter)." }
            $volume = $partition | Get-Volume
            if ($volume.UniqueId -ne $saved.id -or $volume.FileSystem -ne $saved.file_system -or
                $volume.AllocationUnitSize -ne $saved.unit) {
                throw "Fixture volume identity changed for $($entry.Key)."
            }
        } catch {
            $why = $_.Exception.Message + ' Remove and prepare again.'
            $root = "$($saved.letter):\"
            foreach ($name in @($available.Keys)) {
                if ($available[$name] -is [string] -and
                    $available[$name].StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) {
                    $state.issues[$name] = $why
                    $available.Remove($name)
                    $environment.Remove($name)
                }
            }
            if (!$available['TEMP']) { $environment.Remove('TMP') }
        }
    }
}

# The wallet's private reader validates exact access masks and inheritance.
# FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE | WRITE_DAC = 0x17019f.
# The directory ACE also adds FILE_TRAVERSE | FILE_DELETE_CHILD.
function New-PrivateWalletParent {
    param([string] $Path, [switch] $VolumeRoot)
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm("O:$($owner.Value)D:P(A;CI;0x1701ff;;;$($owner.Value))(A;OICIIO;0x17019f;;;$($owner.Value))")
    $directory = [IO.DirectoryInfo]::new($Path)
    if ($VolumeRoot) { [IO.FileSystemAclExtensions]::SetAccessControl($directory, $acl) }
    else { [IO.FileSystemAclExtensions]::Create($directory, $acl) }
    Assert-FixtureAcl $directory $acl
    $Path
}

function New-PrivateWalletLease {
    param([string] $Path)
    $acl = [Security.AccessControl.FileSecurity]::new()
    $acl.SetSecurityDescriptorSddlForm("O:$($owner.Value)D:P(A;;0x17019f;;;$($owner.Value))")
    $rights = [Security.AccessControl.FileSystemRights] 0x17019f
    [IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new($Path), 'CreateNew', $rights,
        'None', 4096, 'None', $acl).Dispose()
}

function New-AgentFixturePassword {
    $password = [Security.SecureString]::new()
    foreach ($character in 'aA9!'.ToCharArray()) { $password.AppendChar($character) }
    $alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
    for ($i = 0; $i -lt 32; $i++) {
        $password.AppendChar($alphabet[[Security.Cryptography.RandomNumberGenerator]::GetInt32($alphabet.Length)])
    }
    $password.MakeReadOnly()
    $password
}

function Assert-AgentFixtureObserverAccount {
    $account = Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]::new($state.sid))
    if ($account.Name -cne $state.account -or $account.Description -cne "Nacre W23F $($state.id)") {
        throw 'The local account is different from the one in state.'
    }
    $account
}

function Assert-AgentFixtureQuota {
    param([string] $Root, [long] $Limit, [long] $Threshold)
    [AgentFixtureQuota]::Verify([IO.Path]::GetPathRoot($Root),
        [Security.Principal.SecurityIdentifier]::new($state.sid), $Limit, $Threshold)
}

function Initialize-AgentFixture {
    param([Security.SecureString] $ObserverPassword)
    Set-Fixtures @('account') {
        $account = New-LocalUser -Name $state.account -Password $ObserverPassword -Description "Nacre W23F $($state.id)"
        $state.sid = $account.SID.Value
        Save-State
        $users = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
        if ($account.SID -notin @(Get-LocalGroupMember -SID $users | Select-Object -ExpandProperty SID)) {
            Add-LocalGroupMember -SID $users -Member $account
        }
        Set-FixtureBatchLogon $account.SID $true
    }
    $secondary = if ($state.sid) { [Security.Principal.SecurityIdentifier]::new($state.sid) }
    $read = if ($secondary) { New-FixtureRule $secondary 'ReadAndExecute' 'None' }
    $main = $null
    Set-Fixtures @('NACRE_TEST_FILE_ROOT', 'NACRE_TEST_STORE_ROOT', 'NACRE_TEST_ARCHIVE_ROOT', 'TEMP') {
        $main = New-AgentFixtureVolume 'main' NTFS 8192 -SharedWith $secondary
        $rootRules = if ($read) { @($read) } else { @() }
        $null = New-FixtureDirectory $main $owner $rootRules -VolumeRoot
        $state.variables.NACRE_TEST_FILE_ROOT = New-FixtureDirectory (Join-Path $main 'files') $owner
        $state.variables.NACRE_TEST_STORE_ROOT = New-FixtureDirectory (Join-Path $main 'store') $owner
        $state.variables.NACRE_TEST_ARCHIVE_ROOT = New-FixtureDirectory (Join-Path $main 'archive') $owner
        $state.variables.TEMP = New-FixtureDirectory (Join-Path $main 'temp') $owner
    }
    $main = if ($state.volumes.ContainsKey('main')) { "$($state.volumes.main.letter):\" }
    Set-Fixtures @('8.3') {
        if (!$main) { throw 'Main NTFS volume is unavailable.' }
        try { Invoke-FixtureTool fsutil.exe @('8dot3name', 'set', $main.Substring(0, 2), '0') | Write-Host }
        catch { Write-Host 'Checking for an alias under the existing global 8.3 policy.' }
        $probe = New-FixtureDirectory (Join-Path $main '8.3 name probe') $owner
        try {
            if ([AgentFixturePaths]::Short($probe) -ieq $probe) { throw '8.3 alias generation is disabled on the fixture volume.' }
            $state.variables['8.3'] = $main
        } finally { [IO.Directory]::Delete($probe) }
    }
    Set-Fixtures @('NACRE_TEST_STORE_SHORT_ROOT') {
        if (!$state.variables['8.3']) { throw '8.3 creation is unavailable.' }
        $long = New-FixtureDirectory (Join-Path $main 'Long name fixture') $owner
        $short = [AgentFixturePaths]::Short($long)
        $probe = Join-Path $long 'same-directory'
        [IO.File]::WriteAllText($probe, '8.3')
        if ($short -ieq $long -or [IO.File]::ReadAllText((Join-Path $short 'same-directory')) -cne '8.3') {
            throw 'The short spelling did not resolve to the original directory.'
        }
        [IO.File]::Delete($probe)
        $state.variables.NACRE_TEST_STORE_SHORT_ROOT = $short
    }
    Set-Fixtures @('NACRE_TEST_STORE_CASE_ROOT', 'NACRE_EXPORT_TEST_CASE_DIR') {
        if (!$main) { throw 'Main NTFS volume is unavailable.' }
        $caseRoot = New-FixtureDirectory (Join-Path $main 'case-fixture') $owner
        Invoke-FixtureTool fsutil.exe @('file', 'setCaseSensitiveInfo', $caseRoot, 'enable') | Write-Host
        foreach ($pair in @(@(('a' * 64), ('A' * 64)), @('case', 'CASE'))) {
            [IO.File]::WriteAllText((Join-Path $caseRoot $pair[0]), 'lower')
            [IO.File]::WriteAllText((Join-Path $caseRoot $pair[1]), 'upper')
            if ([IO.File]::ReadAllText((Join-Path $caseRoot $pair[0])) -cne 'lower' -or
                [IO.File]::ReadAllText((Join-Path $caseRoot $pair[1])) -cne 'upper') {
                throw 'Case-distinct spellings did not survive on this volume.'
            }
        }
        $state.variables.NACRE_TEST_STORE_CASE_ROOT = $caseRoot
        $state.variables.NACRE_EXPORT_TEST_CASE_DIR = $caseRoot
    }
    Set-Fixtures @('observer', 'NACRE_TEST_ACL_EXCHANGE', 'NACRE_TEST_PIPE_EXCHANGE', 'NACRE_TEST_FENCE_EXCHANGE') {
        if (!$main -or !$secondary -or $state.issues.ContainsKey('account')) {
            throw 'The main volume and standard batch account are required.'
        }
        $diagnostics = Join-Path $StateDirectory 'observer-errors'
        $state.observer_errors_id = ''
        Save-State
        $sid = $secondary.Value
        $null = New-AgentFixtureAgentDirectory $diagnostics "(A;;0x1200ab;;;$sid)(A;OIIO;0x13019f;;;$sid)"
        $state.observer_errors_id = [AgentFixtureNative]::PathIdentity($diagnostics, $true)
        Save-State
        $observer = New-FixtureDirectory (Join-Path $main 'observer') $owner @((New-FixtureRule $secondary 'ReadAndExecute'))
        $state.observer_hashes = @{}
        foreach ($source in @($ciHelpers, (Join-Path $PSScriptRoot 'observer.ps1'),
            (Join-Path $PSScriptRoot 'Native.cs'))) {
            Copy-Item -LiteralPath $source -Destination $observer
            $state.observer_hashes[(Split-Path -Leaf $source)] = (Get-FileHash -LiteralPath $source).Hash
        }
        $state.variables.observer = $observer
        $state.variables.NACRE_TEST_ACL_EXCHANGE = New-FixtureDirectory (Join-Path $main 'acl') $owner @(
            (New-FixtureRule $secondary 'Modify'))
        $state.variables.NACRE_TEST_PIPE_EXCHANGE = New-FixtureDirectory (Join-Path $main 'pipe') $owner @(
            (New-FixtureRule $secondary 'Modify'))
        $state.variables.NACRE_TEST_FENCE_EXCHANGE = New-FixtureDirectory (Join-Path $main 'fence') $owner @(
            (New-FixtureRule $secondary 'Modify'))
    }
    Set-Fixtures @('NACRE_TEST_FILE_OTHER_ROOT', 'NACRE_EXPORT_TEST_OTHER_VOLUME', 'NACRE_TEST_QUOTA_ROOT') {
        $other = New-AgentFixtureVolume 'other' NTFS 512 -SharedWith $secondary
        $state.variables.NACRE_TEST_FILE_OTHER_ROOT = New-FixtureDirectory (Join-Path $other 'other') $owner
        $state.variables.NACRE_EXPORT_TEST_OTHER_VOLUME = $state.variables.NACRE_TEST_FILE_OTHER_ROOT
        if (!$secondary) { throw 'A standard account is required for NTFS quotas.' }
        $quota = Join-Path $other 'quota'
        # The task creates this directory so that its SID owns it and is
        # charged for files. The ancestor must also be trusted by both users.
        # Create subdirectory, traverse, read attributes and synchronize, without inheritance.
        Set-AgentFixtureVolumeRoot $other "(A;;0x1000a4;;;$($secondary.Value))"
        [AgentFixtureQuota]::Configure($other, $secondary, 64MB, 48MB)
        $state.variables.NACRE_TEST_QUOTA_ROOT = $quota
    }
    Set-Fixtures @('NACRE_TEST_FILE_UNSUPPORTED_ROOT') {
        $state.variables.NACRE_TEST_FILE_UNSUPPORTED_ROOT = New-AgentFixtureVolume 'fat' FAT32 256
    }
    Set-Fixtures @('file-root-512') {
        $small = New-AgentFixtureVolume '512' NTFS 128 512
        $null = New-PrivateWalletParent $small -VolumeRoot
        $state.variables['file-root-512'] = New-PrivateWalletParent (Join-Path $small 'wallet')
    }
    Set-Fixtures @('NACRE_TEST_WALLET_FULL_ROOT', 'NACRE_TEST_WALLET_FULL_LEASE_ROOT') {
        $full = New-AgentFixtureVolume 'full' NTFS 128
        $null = New-PrivateWalletParent $full -VolumeRoot
        $empty = New-PrivateWalletParent (Join-Path $full 'empty')
        $leased = New-PrivateWalletParent (Join-Path $full 'leased')
        New-PrivateWalletLease (Join-Path $leased '.nacre-wallet-lease')
        [AgentFixturePaths]::Fill($full, (Join-Path $full 'filler'), [long] $state.volumes.full.unit)
        $state.variables.NACRE_TEST_WALLET_FULL_ROOT = $empty
        $state.variables.NACRE_TEST_WALLET_FULL_LEASE_ROOT = $leased
    }
}

function Assert-AgentFixturePrivateDirectory {
    param([string] $Path)
    $expected = [Security.AccessControl.DirectorySecurity]::new()
    $expected.SetOwner($owner)
    $expected.SetAccessRuleProtection($true, $false)
    $expected.AddAccessRule((New-FixtureRule $owner))
    Assert-FixtureAcl ([IO.DirectoryInfo]::new($Path)) $expected
}

function Get-AgentFixtureObserverProfile {
    param([string] $Sid, [uint32] $OperationTimeoutSec)
    if ($Sid -cnotmatch '^S-1-5-21-(?:[0-9]+-){3}[0-9]+$') { throw "Invalid fixture account SID '$Sid'." }
    $options = if ($OperationTimeoutSec) { @{ OperationTimeoutSec = $OperationTimeoutSec } } else { @{} }
    Get-CimInstance -ClassName Win32_UserProfile -Filter "SID='$Sid'" @options
}

function Get-AgentFixtureProfilePath {
    param([string] $Sid, $userProfile)
    $registry = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$Sid"
    $registered = if (Test-Path -LiteralPath $registry) {
        [Environment]::ExpandEnvironmentVariables((Get-ItemPropertyValue -LiteralPath $registry -Name ProfileImagePath))
    }
    if ($userProfile -and $registered -and $userProfile.LocalPath -ine $registered) {
        throw "CIM and ProfileList disagree on the profile path for '$Sid'."
    }
    if ($userProfile) { $userProfile.LocalPath } else { $registered }
}

function Get-AgentFixtureMountedProfileHives {
    param([string] $Sid)
    $users = [Microsoft.Win32.RegistryKey]::OpenBaseKey('Users', 'Default')
    try { $users.GetSubKeyNames() | Where-Object { $_ -in @($Sid, "${Sid}_Classes") } }
    finally { $users.Dispose() }
}

function Get-AgentFixtureProfileListState {
    param([string] $Sid)
    $values = @{ present = $false; RefCount = $null; State = $null }
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
        "SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$Sid")
    if ($key) {
        try {
            $values.present = $true
            $values.RefCount = $key.GetValue('RefCount')
            $values.State = $key.GetValue('State')
        } finally { $key.Dispose() }
    }
    $values
}

function Get-AgentFixtureObserverProcesses {
    param([string] $Sid)
    $unreadable = 0
    $processMatches = [AgentFixtureNative]::ObserverProcesses($Sid, [ref] $unreadable)
    @{ matches = $processMatches; unreadable = $unreadable }
}

function Get-AgentFixtureLogonSessions {
    param([string] $Sid)
    $unreadable = 0
    $sessions = [AgentFixtureNative]::ObserverLogonSessions($Sid, [ref] $unreadable)
    @{ matches = $sessions; unreadable = $unreadable }
}

function Get-AgentFixtureHiveHandles {
    param([string] $Sid, [int] $TimeoutMs)
    $info = [Diagnostics.ProcessStartInfo]::new((Join-Path $PSHOME 'pwsh.exe'))
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $info.RedirectStandardError = $true
    $info.StandardOutputEncoding = [Text.Encoding]::UTF8
    # A probe during the unload wait shares its caller's time budget. A
    # final inventory gets its usual allowance for startup and output drain.
    $budgetMs = if ($TimeoutMs) { $TimeoutMs } else { 30000 }
    $deadlineMs = if ($TimeoutMs) { $TimeoutMs } else { $budgetMs + 10000 }
    foreach ($argument in @('-NoLogo', '-NoProfile', '-NonInteractive', '-File',
            (Join-Path $PSScriptRoot 'profile-hive-scan.ps1'), '-Sid', $Sid,
            '-BudgetMs', [string] $budgetMs, '-PerHandleMs', [string] [Math]::Min(250, $budgetMs))) {
        $info.ArgumentList.Add($argument)
    }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $scanner = [Diagnostics.Process]::Start($info)
    try {
        $stdout = $scanner.StandardOutput.ReadToEndAsync()
        $stderr = $scanner.StandardError.ReadToEndAsync()
        if (!$scanner.WaitForExit([int][Math]::Max(0, $deadlineMs - $clock.ElapsedMilliseconds)) -or
            ![Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]] @($stdout, $stderr),
                [int][Math]::Max(0, $deadlineMs - $clock.ElapsedMilliseconds))) {
            throw [TimeoutException]::new("Registry handle scanner exceeded ${deadlineMs} ms.")
        }
        if ($scanner.ExitCode) { throw [IO.IOException]::new("Registry handle scanner exited $($scanner.ExitCode). $($stderr.Result)") }
        $inventory = ConvertFrom-Json -InputObject $stdout.Result -AsHashtable
        if (!$inventory -or !$inventory.ContainsKey('matches')) {
            throw [IO.InvalidDataException]::new('Registry handle scanner returned no inventory.')
        }
        $inventory
    } finally {
        try {
            if (!$scanner.HasExited) {
                try { $scanner.Kill() } catch [InvalidOperationException] { if (!$scanner.HasExited) { throw } }
                if (!$scanner.WaitForExit(5000)) { throw [TimeoutException]::new('Registry handle scanner did not exit after termination.') }
            }
        } finally { $scanner.Dispose() }
    }
}

function Get-AgentFixtureHolderServices {
    param($Holders)
    $pids = @($Holders | ForEach-Object { [int]$_.pid } | Sort-Object -Unique)
    $servicesByPid = @{}
    foreach ($holderPid in $pids) {
        $running = @(Get-CimInstance -ClassName Win32_Service -Filter "ProcessId=$holderPid" -OperationTimeoutSec 5)
        $process = Get-Process -Id $holderPid -ErrorAction SilentlyContinue
        if (!$process) { continue }
        try {
            $started = $process.StartTime.ToUniversalTime().ToFileTimeUtc()
            $captured = @($Holders | Where-Object { $_.pid -eq $holderPid -and $_.created_filetime -ne $started })
            if (!$captured.Count -and $running.Count) {
                $servicesByPid[$holderPid] = @($running | ForEach-Object Name | Sort-Object -Unique)
            }
        } catch [InvalidOperationException] {
            # The holder exited after the handle snapshot.
        } finally { $process.Dispose() }
    }
    $servicesByPid
}

function Add-AgentFixtureHiveHandleEvidence {
    param($Attempt, [int] $TimeoutMs)
    if (!$Attempt.diagnostics.hku_sid_mounted -and !$Attempt.diagnostics.hku_classes_mounted) { return }
    try { $Attempt.diagnostics.hive_handles = Get-AgentFixtureHiveHandles $Attempt.sid $TimeoutMs }
    catch {
        $Attempt.diagnostics.hive_handles = @{ error = $_.Exception.Message }
        return
    }
    $scan = $Attempt.diagnostics.hive_handles
    try {
        $servicesByPid = Get-AgentFixtureHolderServices $scan.matches
        foreach ($holder in $scan.matches) { $holder.services = @($servicesByPid[[int]$holder.pid] | Where-Object { $_ }) }
        if ($scan.matches.Count -and !($scan.matches | Where-Object {
            $_.services.Count -ne 1 -or $_.services[0] -ine 'ProfSvc'
        })) {
            $Attempt.diagnostics['hive_hold_reason'] = 'Unreleased fixture observer profile reference in ProfSvc.'
        }
    } catch { $scan.service_lookup_error = $_.Exception.Message }
}

function Get-AgentFixtureHostProfileDeferral {
    param($Attempt, [string] $Journal, $FixtureProcessIds)
    $facts = $Attempt.diagnostics
    $scan = $facts['hive_handles']
    if (!$scan -or $scan['error'] -or $scan['service_lookup_error'] -or $scan.unexamined -or $scan.unresolved -or
        !$scan.matches.Count -or $facts.processes['error'] -or $facts.logon_sessions['error'] -or
        $facts.processes.matches.Count -or $facts.logon_sessions.matches.Count) { return }
    foreach ($holder in $scan.matches) {
        if (!$holder['services'] -or 'ProfSvc' -in $holder.services -or !$holder.image -or
            $holder.pid -in $FixtureProcessIds) { return }
    }
    [ordered]@{
        test = 'observer_profile_retirement'; status = 'host deferred'; sid = $Attempt.sid; path = $Attempt.path
        journal = $Journal; reason = 'Windows service processes hold registry keys in the observer profile after the unload wait.'
        holders = $scan.matches
    }
}

function Get-AgentFixtureProfileDiagnostics {
    param([string] $Sid, $UserProfile, [string[]] $Mounted, $Processes, $ProfileList)
    [ordered]@{
        cim_loaded = if ($UserProfile) { $UserProfile.Loaded }
        cim_ref_count = if ($UserProfile) { $UserProfile.RefCount }
        profile_list = if ($ProfileList) { $ProfileList } else {
            try { Get-AgentFixtureProfileListState $Sid } catch { @{ error = $_.Exception.Message } }
        }
        logon_sessions = $(try { Get-AgentFixtureLogonSessions $Sid } catch { @{ error = $_.Exception.Message } })
        processes = if ($Processes) { $Processes } else {
            try { Get-AgentFixtureObserverProcesses $Sid } catch { @{ error = $_.Exception.Message } }
        }
        hku_sid_mounted = $Sid -in $Mounted
        hku_classes_mounted = "${Sid}_Classes" -in $Mounted
    }
}

function Invoke-AgentFixturePendingProfileJournal {
    param([scriptblock] $Operation, [switch] $Create)
    $gate = [Threading.Mutex]::new($false, "Global\Nacre-W23F-pending-$($owner.Value)")
    $acquired = $false
    $directoryPin = $null
    try {
        try { $acquired = $gate.WaitOne(0) }
        catch [Threading.AbandonedMutexException] { $acquired = $true }
        if (!$acquired) { throw "Pending profile journals in '$pendingProfiles' are in use." }
        if (!(Test-AgentFixturePathPresent $pendingProfiles)) {
            if (!$Create) { return }
            $null = [AgentFixtureNative]::CreateOwnedDirectory($pendingProfiles, $owner.Value)
        }
        Assert-AgentFixturePrivateDirectory $pendingProfiles
        $id = [AgentFixtureNative]::PathIdentity($pendingProfiles, $true)
        $directoryPin = [AgentFixtureNative]::PinFixturePath($pendingProfiles, $id, $true)
        & $Operation
    } finally {
        if ($directoryPin) { $directoryPin.Dispose() }
        if ($acquired) { $gate.ReleaseMutex() }
        $gate.Dispose()
    }
}

function Save-AgentFixturePendingProfile {
    param($Pending)
    Invoke-AgentFixturePendingProfileJournal -Create {
        $journal = Join-Path $pendingProfiles "$($Pending.sid).json"
        $existing = @(@($journal, "$journal.tmp") | Where-Object { Test-AgentFixturePathPresent $_ })
        foreach ($candidate in $existing) {
            $saved = Read-AgentFixtureJournal $candidate
            if ($saved.sid -cne $Pending.sid -or $saved.path -ine $Pending.path) {
                throw "Pending profile identity conflicts with '$candidate'."
            }
        }
        if (!$existing.Count) { Write-AgentFixtureJournal $Pending "$journal.tmp" $journal }
    }
}

function Wait-AgentFixtureProfileUnload {
    param($Pending, [timespan] $UnloadTimeout, $Diagnostics)
    $sid = $Pending.sid
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $attempt = [ordered]@{ sid = $sid; path = $Pending.path; budget_ms = [long] $UnloadTimeout.TotalMilliseconds
        started_utc = [DateTime]::UtcNow.ToString('o'); polls = 0 }
    do {
        $attempt.polls++
        $seconds = [uint32][Math]::Max(1, [Math]::Ceiling(($UnloadTimeout - $clock.Elapsed).TotalSeconds))
        $userProfile = Get-AgentFixtureObserverProfile $sid -OperationTimeoutSec $seconds
        $path = Get-AgentFixtureProfilePath $sid $userProfile
        if ($path -and $path -ine $Pending.path) {
            throw "Observer profile '$sid' changed from '$($Pending.path)' to '$path'."
        }
        $mounted = @(Get-AgentFixtureMountedProfileHives $sid)
        $profileList = Get-AgentFixtureProfileListState $sid
        $processes = $null
        if ($null -ne $Diagnostics -and $mounted.Count -and !$attempt['first_mounted'] -and
            $clock.Elapsed -lt $UnloadTimeout) {
            $initial = [ordered]@{ sid = $sid; observed_utc = [DateTime]::UtcNow.ToString('o')
                diagnostics = Get-AgentFixtureProfileDiagnostics $sid $userProfile $mounted $null $profileList }
            $remainingMs = [int] [Math]::Clamp(
                [Math]::Floor(($UnloadTimeout - $clock.Elapsed).TotalMilliseconds), 0.0, [double][int]::MaxValue)
            if ($remainingMs -gt 0) { Add-AgentFixtureHiveHandleEvidence $initial $remainingMs }
            else { $initial.diagnostics.hive_handles = @{ error = 'Unload wait expired before the first handle scan.' } }
            $attempt.first_mounted = $initial
            # The holder scan can race with unload. Poll again before deciding.
            continue
        }
        if ((!$userProfile -or !$userProfile.Loaded) -and !$mounted.Count -and !($profileList.RefCount -gt 0)) {
            $processes = Get-AgentFixtureObserverProcesses $sid
            if (!$processes.matches.Count) {
                if ($null -ne $Diagnostics) {
                    $attempt.elapsed_ms = $clock.ElapsedMilliseconds
                    $attempt.observed_utc = [DateTime]::UtcNow.ToString('o')
                    $attempt.status = 'unloaded'
                    $attempt.diagnostics = Get-AgentFixtureProfileDiagnostics $sid $userProfile $mounted $processes $profileList
                    $Diagnostics.Add($attempt)
                }
                return $userProfile
            }
        }
        $remaining = $UnloadTimeout - $clock.Elapsed
        if ($remaining -le [timespan]::Zero) {
            $attempt.elapsed_ms = $clock.ElapsedMilliseconds
            $attempt.observed_utc = [DateTime]::UtcNow.ToString('o')
            $attempt.status = 'timeout'
            $attempt.diagnostics = Get-AgentFixtureProfileDiagnostics $sid $userProfile $mounted $processes $profileList
            if ($null -ne $Diagnostics) { $Diagnostics.Add($attempt) }
            $facts = ConvertTo-Json -InputObject $attempt -Depth 8 -Compress
            $failure = [TimeoutException]::new(
                "Observer profile '$($Pending.path)' ($sid) could not retire. $facts")
            $failure.Data['observer_profile_attempt'] = $attempt
            throw $failure
        }
        Start-Sleep -Milliseconds ([int][Math]::Min(250, [Math]::Ceiling($remaining.TotalMilliseconds)))
    } while ($true)
}

function Assert-AgentFixtureProfileAccountRemoved {
    param([string] $Sid)
    if (Get-LocalUser | Where-Object { $_.SID.Value -ceq $sid }) {
        throw "Observer account '$sid' still exists."
    }
}

function Remove-AgentFixturePendingProfile {
    param($Pending, $Diagnostics)
    $sid = $Pending.sid
    Assert-AgentFixtureProfileAccountRemoved $sid
    $userProfile = Wait-AgentFixtureProfileUnload $Pending ([timespan]::Zero) $Diagnostics
    if ($userProfile) { Remove-CimInstance -InputObject $userProfile }
    if ((Get-AgentFixtureObserverProfile $sid) -or (Get-AgentFixtureProfilePath $sid $null) -or
        (Test-AgentFixturePathPresent $Pending.path) -or (Get-AgentFixtureMountedProfileHives $sid)) {
        throw "Observer profile '$($Pending.path)' ($sid) still exists in CIM, ProfileList, on disk or as a mounted hive."
    }
}

function Read-AgentFixturePendingProfile {
    param([string] $Journal)
    $leaf = (Split-Path -Leaf $Journal) -replace '\.json(?:\.tmp)?$', ''
    $pending = Read-AgentFixtureJournal $Journal
    if ($pending.sid -cne $leaf -or $leaf -cnotmatch '^S-1-5-21-(?:[0-9]+-){3}[0-9]+$' -or
        ![IO.Path]::IsPathFullyQualified($pending.path)) {
        throw "Invalid pending profile journal '$Journal'."
    }
    $other = Join-Path $pendingProfiles "$leaf.json"
    if ($Journal.EndsWith('.tmp') -and (Test-AgentFixturePathPresent $other)) {
        $saved = Read-AgentFixtureJournal $other
        if ($saved.sid -cne $pending.sid -or $saved.path -ine $pending.path) {
            throw "Staged profile identity conflicts with '$other'."
        }
    }
    $pending
}

function Clear-AgentFixturePendingProfiles {
    param([string] $RequiredSid, [timespan] $UnloadTimeout, $Diagnostics, $HostDeferrals, $FixtureProcessIds,
        [switch] $WarnOnTimeout)
    $entries = @(Invoke-AgentFixturePendingProfileJournal {
        Get-ChildItem -LiteralPath $pendingProfiles -Force -File | Where-Object {
            $_.Name -match '\.json(?:\.tmp)?$' -and (!$RequiredSid -or
                $_.Name -in @("$RequiredSid.json", "$RequiredSid.json.tmp"))
        }
    })
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $deferred = [Collections.Generic.List[string]]::new()
    foreach ($entry in $entries) {
        $journal = $entry.FullName
        try {
            $record = Invoke-AgentFixturePendingProfileJournal {
                if (Test-AgentFixturePathPresent $journal) {
                    @{ pending = (Read-AgentFixturePendingProfile $journal); id = [AgentFixtureNative]::PathIdentity($journal, $false) }
                }
            }
            if (!$record) { continue }
            $pending = $record.pending
            Assert-AgentFixtureProfileAccountRemoved $pending.sid
            # Share the wait across the sweep and release the mutex while Windows works.
            $remaining = $UnloadTimeout - $clock.Elapsed
            if ($remaining -lt [timespan]::Zero) { $remaining = [timespan]::Zero }
            $null = Wait-AgentFixtureProfileUnload $pending $remaining $Diagnostics
            Invoke-AgentFixturePendingProfileJournal {
                if (!(Test-AgentFixturePathPresent $journal)) { return }
                $current = Read-AgentFixturePendingProfile $journal
                if ([AgentFixtureNative]::PathIdentity($journal, $false) -cne $record.id -or $current.path -ine $pending.path) {
                    throw "Pending profile identity changed at '$journal'."
                }
                Remove-AgentFixturePendingProfile $current
                [AgentFixtureNative]::DeleteFixturePath($journal, $record.id, $false)
                if (Test-AgentFixturePathPresent $journal) { throw 'Journal is pending deletion.' }
                if ($null -ne $Diagnostics) {
                    $Diagnostics.Add([ordered]@{ sid = $current.sid; path = $current.path; status = 'retired'
                        observed_utc = [DateTime]::UtcNow.ToString('o') })
                }
                Write-Host "Retired pending observer profile '$($current.path)' ($($current.sid))."
            }
        } catch {
            $failure = $_.Exception
            $issue = "Pending profile journal '$journal'. $($failure.Message)"
            $attempt = $failure.Data['observer_profile_attempt']
            if (!$attempt) { $issue; continue }
            if ($WarnOnTimeout) { $deferred.Add($issue); continue }
            if ($null -ne $Diagnostics -and !$Diagnostics.Contains($attempt)) { $Diagnostics.Add($attempt) }
            # The journal mutex is released before launching the diagnostic process.
            Add-AgentFixtureHiveHandleEvidence $attempt
            $facts = ConvertTo-Json -InputObject $attempt -Depth 12 -Compress
            $row = if ($null -ne $HostDeferrals) { Get-AgentFixtureHostProfileDeferral $attempt $journal $FixtureProcessIds }
            if ($row) {
                $HostDeferrals.Add($row)
                Write-Warning (ConvertTo-Json -InputObject $row -Depth 8 -Compress)
            } else {
                "Pending profile journal '$journal'. Observer profile '$($attempt.path)' ($($attempt.sid)) could not retire. $facts"
            }
        }
    }
    if ($deferred.Count) { Write-Warning ($deferred -join [Environment]::NewLine) }
}

function Remove-AgentFixtureAccount {
    param($Diagnostics, [timespan] $UnloadTimeout)
    $users = @(Get-LocalUser)
    $byName = $users | Where-Object Name -ieq $state.account
    $local = if ($state.sid) { $users | Where-Object { $_.SID.Value -ceq $state.sid } } else { $byName }
    if ($local -and ($local.Name -cne $state.account -or $local.Description -cne "Nacre W23F $($state.id)")) {
        throw "Observer '$($local.SID)' is now '$($local.Name)' or its description changed."
    }
    if ($byName -and (!$local -or $byName.SID.Value -cne $local.SID.Value)) {
        throw "Observer name '$($state.account)' belongs to another account."
    }
    if (!$state.sid -and $local) { $state.sid = $local.SID.Value; Save-State }
    if (!$state.sid) { return }

    if (!$state['profile_path']) {
        $userProfile = Get-AgentFixtureObserverProfile $state.sid
        $path = Get-AgentFixtureProfilePath $state.sid $userProfile
        $legacy = Join-Path $pendingProfiles "$($state.sid).json"
        $stagedLegacy = "$legacy.tmp"
        # Preserve whichever pair was recorded before the interruption.
        foreach ($candidate in @($legacy, $stagedLegacy)) {
            if (!(Test-AgentFixturePathPresent $candidate)) { continue }
            $saved = Read-AgentFixtureJournal $candidate
            if ($saved.sid -cne $state.sid -or ![IO.Path]::IsPathFullyQualified($saved.path)) {
                throw "Invalid pending observer identity at '$candidate'."
            }
            $path = $saved.path
            break
        }
        if ($path) {
            if (![IO.Path]::IsPathFullyQualified($path)) { throw "Invalid profile path '$path'." }
            $state.profile_path = $path
            Save-State
        }
    }

    $pending = $null
    $loaded = $null
    if ($state['profile_path']) {
        $pending = @{ sid = $state.sid; path = $state.profile_path }
        try {
            # Give the profile service time to finish the observer's logoff
            # while the original account can still be resolved.
            $null = Wait-AgentFixtureProfileUnload $pending $UnloadTimeout $Diagnostics
        } catch [TimeoutException] {
            $loaded = $_.Exception
            $attempt = $loaded.Data['observer_profile_attempt']
            if (!$attempt) { throw }
            Add-AgentFixtureHiveHandleEvidence $attempt
        }
    }

    $sid = [Security.Principal.SecurityIdentifier]::new($state.sid)
    # The right can remain in LSA even if the account was removed externally.
    try { Set-FixtureBatchLogon $sid $false }
    catch {
        $cause = $_.Exception.GetBaseException()
        if ($cause -isnot [ComponentModel.Win32Exception] -or $cause.NativeErrorCode -ne 2) { throw }
    }
    if ($local) {
        $null = Assert-AgentFixtureObserverAccount
        Remove-LocalUser -SID $sid
    }
    if (Get-LocalUser | Where-Object { $_.SID.Value -ceq $state.sid }) { throw "Observer '$sid' still exists." }
    if ($pending) {
        try {
            if ($loaded) { throw $loaded }
            Remove-AgentFixturePendingProfile $pending
            if ($null -ne $Diagnostics) {
                $Diagnostics.Add([ordered]@{ sid = $pending.sid; path = $pending.path; status = 'retired'
                    observed_utc = [DateTime]::UtcNow.ToString('o') })
            }
            Write-Host "Observer profile '$($pending.path)' ($sid) unloaded and removed."
        }
        catch [TimeoutException] {
            # Keep the SID/path durable so the loaded profile can be retried
            # after this fixture's storage and state directory are retired.
            $failure = $_.Exception
            try { Save-AgentFixturePendingProfile $pending }
            catch {
                $attempt = $failure.Data['observer_profile_attempt']
                if ($attempt -and !$attempt.diagnostics['hive_handles']) { Add-AgentFixtureHiveHandleEvidence $attempt }
                $facts = ConvertTo-Json -InputObject $attempt -Depth 12 -Compress
                throw "$($failure.Message) Pending profile journal handoff failed. $($_.Exception.Message) $facts"
            }
        }
    }
    elseif ((Get-AgentFixtureObserverProfile $state.sid) -or (Get-AgentFixtureProfilePath $state.sid $null)) {
        throw "Profile for '$sid' appeared during account retirement. Retry Remove."
    }
}

function Clear-AgentFixtureTreeChildren {
    param([string] $Path)
    foreach ($entry in [IO.Directory]::EnumerateFileSystemEntries($Path)) {
        $attributes = [IO.File]::GetAttributes($entry)
        if ($attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Reparse point '$entry' in fixture tree requires reconciliation."
        }
        $directory = [bool]($attributes -band [IO.FileAttributes]::Directory)
        $identity = [AgentFixtureNative]::PathIdentity($entry, $directory)
        if ($directory) { Remove-AgentFixtureOwnedTree $entry $identity }
        else { [AgentFixtureNative]::DeleteFixturePath($entry, $identity, $false) }
    }
}

function Remove-AgentFixtureOwnedTree {
    param([string] $Path, [string] $Identity)
    if (!(Test-AgentFixturePathPresent $Path)) { return }
    if (!$Identity) { throw "No recorded directory identity for '$Path'." }
    $pin = [AgentFixtureNative]::PinFixturePath($Path, $Identity, $true)
    try { Clear-AgentFixtureTreeChildren $Path } finally { $pin.Dispose() }
    [AgentFixtureNative]::DeleteFixturePath($Path, $Identity, $true)
    if (Test-AgentFixturePathPresent $Path) { throw "Fixture tree '$Path' is pending deletion." }
}

function Remove-AgentFixture {
    param($ProfileDiagnostics, [timespan] $UnloadTimeout)
    $errors = [Collections.Generic.List[string]]::new()
    $blockedImages = @{}
    if ($state.version -eq 1) {
        foreach ($name in $state.tasks) {
            if (Get-ScheduledTask | Where-Object { $_.TaskPath -eq '\' -and $_.TaskName -ieq $name }) {
                $errors.Add("Legacy task '$name' has no recorded action and principal. Reconcile it before Remove.")
            }
        }
        $legacyBuild = Join-Path $StateDirectory "build-$($state.id)"
        if (Test-AgentFixturePathPresent $legacyBuild) { $errors.Add("Legacy build '$legacyBuild' has no recorded directory identity.") }
        $taskBlocked = $errors.Count -gt 0
        if ($taskBlocked) {
            foreach ($leaf in $state.images) { $blockedImages[$leaf] = $true }
        }
    } else {
        $taskBlocked = $false
        foreach ($name in @($state.tasks.Keys)) {
            try { Close-AgentFixtureObserverTask $name }
            catch {
                $errors.Add("Task '$name'. $(Format-AgentFixtureFailure $_)")
                if ($state.tasks.Contains($name)) {
                    $taskBlocked = $true
                    $pending = $state.tasks[$name]
                    $blockedImages['main.vhdx'] = $true
                    if ($pending.role -eq 'Quota') { $blockedImages['other.vhdx'] = $true }
                    if ($pending['volume']) { $blockedImages["$($pending.volume).vhdx"] = $true }
                }
            }
        }
        if ($state['sid'] -and !$taskBlocked) {
            # Every fixture task is journaled before registration. A remaining task for
            # this account needs reconciliation before its principal can be retired.
            try {
                $principals = @($state.sid, $state.account, ".\$($state.account)", "$env:COMPUTERNAME\$($state.account)")
                $remainingTasks = @(Get-ScheduledTask | Where-Object { $_.Principal.UserId -in $principals })
                if ($remainingTasks.Count) {
                    $names = $remainingTasks | ForEach-Object { "$($_.TaskPath)$($_.TaskName)" }
                    throw "Observer '$($state.sid)' has remaining scheduled tasks: $($names -join ', ')."
                }
            } catch {
                $errors.Add("Verify observer tasks removed. $(Format-AgentFixtureFailure $_)")
                $taskBlocked = $true
                foreach ($leaf in $state.images) { $blockedImages[$leaf] = $true }
            }
        }
    }

    $processBlocked = $false
    if ($state.version -eq 2) {
        try { Clear-AgentFixtureProcessRecords -BeforeRemove }
        catch { $errors.Add($_.Exception.Message); $processBlocked = $true }
    }
    if ($taskBlocked -or $processBlocked) {
        if ($state['sid']) {
            # The unload wait cannot run while verified tasks or process
            # records still block retirement. Capture the holder here too.
            $sid = $state.sid
            try {
                $userProfile = Get-AgentFixtureObserverProfile $sid -OperationTimeoutSec 5
                $mounted = @(Get-AgentFixtureMountedProfileHives $sid)
                $blocked = [ordered]@{
                    sid = $sid; status = 'blocked'
                    path = if ($userProfile) { $userProfile.LocalPath } else { $state['profile_path'] }
                    diagnostics = Get-AgentFixtureProfileDiagnostics $sid $userProfile $mounted $null
                }
                Add-AgentFixtureHiveHandleEvidence $blocked
                if ($null -ne $ProfileDiagnostics) { $ProfileDiagnostics.Add($blocked) }
                $errors.Add("Observer profile diagnostics. $(ConvertTo-Json -InputObject $blocked -Depth 12 -Compress)")
            } catch { $errors.Add("Read observer profile diagnostics. $($_.Exception.Message)") }
        }
    } else {
        try { Remove-AgentFixtureAccount $ProfileDiagnostics $UnloadTimeout } catch { $errors.Add("Account cleanup. $($_.Exception.Message)") }
        if ($state.Contains('observer_errors_id')) {
            try {
                Remove-AgentFixtureOwnedTree (Join-Path $StateDirectory 'observer-errors') $state.observer_errors_id
                $state.Remove('observer_errors_id')
                Save-State
            } catch { $errors.Add("Observer diagnostics. $(Format-AgentFixtureFailure $_)") }
        }
    }
    if (!$processBlocked) {
        foreach ($leaf in @($state.images)) {
            if ($blockedImages[$leaf]) { continue }
            try {
                if ($leaf -cnotmatch '^(agent-[a-f0-9]{32}|main|other|fat|512|full)\.vhdx$') {
                    throw "Invalid image name '$leaf'."
                }
                Remove-AgentFixtureImage ([IO.Path]::GetFileNameWithoutExtension($leaf))
            } catch { $errors.Add("Image '$leaf'. $(Format-AgentFixtureFailure $_)") }
        }
        if ($state.version -eq 2) {
            foreach ($path in @($state.profile_controls.Keys)) {
                if ($state.tasks.Values | Where-Object { $_['profile_control'] -ceq $path }) { continue }
                try {
                    if ((Split-Path -Leaf $path) -clike 'controller-profile-*') {
                        Remove-AgentFixtureControllerProfile $path
                        continue
                    }
                    if ((Split-Path -Parent $path) -ine $StateDirectory -or
                        (Split-Path -Leaf $path) -cnotmatch '^profile-[0-9a-f]{32}$') { throw "Unexpected receipt directory '$path'." }
                    Remove-AgentFixtureOwnedTree $path $state.profile_controls[$path]
                    $state.profile_controls.Remove($path)
                    Save-State
                } catch { $errors.Add("Profile receipts '$path'. $($_.Exception.Message)") }
            }
            if ($state['build']) {
                try {
                    $build = Join-Path $StateDirectory "build-$($state.id)"
                    Remove-AgentFixtureOwnedTree $build $state.build.id
                    $state.Remove('build')
                    Save-State
                } catch { $errors.Add("Disposable Cargo target. $($_.Exception.Message)") }
            }
        }
    }
    if (!$errors.Count -and $state.version -eq 2 -and
        ($state.images.Count -or $state.volumes.Count -or $state.image_ids.Count -or
            $state.attached_image_ids.Count -or $state.attached_devices.Count -or $state.tasks.Count -or
            $state.profile_controls.Count -or $state.processes.Count -or $state['build'])) {
        $errors.Add('Fixture journal still has unretired resources.')
    }
    if (!$errors.Count -and $state['owns_directory']) {
        foreach ($entry in [IO.Directory]::EnumerateFileSystemEntries($StateDirectory)) {
            if ($entry -ine $stateFile) { $errors.Add("Unreconciled entry '$entry'.") }
        }
    }
    if ($errors.Count) { throw ($errors -join ' ') }
    $stateId = [AgentFixtureNative]::PathIdentity($stateFile, $false)
    [AgentFixtureNative]::DeleteFixturePath($stateFile, $stateId, $false)
    if (Test-AgentFixturePathPresent $stateFile) { throw "State journal '$stateFile' is pending deletion." }
}

function Assert-AgentFixtureExternalPath {
    param([string] $Path)
    # Resolve the closest existing component by handle to detect junctions,
    # mounted volumes, SUBST drives and short path aliases.
    $existing = $Path
    while (!(Test-AgentFixturePathPresent $existing)) {
        $parent = Split-Path -Parent $existing
        if (!$parent -or $parent -eq $existing) { throw "Cannot resolve storage for '$Path'." }
        $existing = $parent
    }
    $resolved = [AgentFixtureNative]::FinalFixturePath($existing).TrimEnd('\') + '\'
    $private = [AgentFixtureNative]::FinalFixturePath($StateDirectory).TrimEnd('\') + '\'
    if ($resolved.StartsWith($private, [StringComparison]::OrdinalIgnoreCase)) {
        throw "'$Path' resolves inside the disposable fixture state."
    }
    foreach ($volume in $state.volumes.Values) {
        if ($resolved.StartsWith($volume.root, [StringComparison]::OrdinalIgnoreCase)) {
            throw "'$Path' resolves on disposable fixture volume '$($volume.root)'."
        }
    }
}

function Assert-AgentFixtureObserverHelpers {
    param([switch] $ForCleanup)
    $directory = $state.variables['observer']
    $main = Join-Path $StateDirectory 'main.vhdx'
    $volume = $state.volumes['main']
    if (!$volume -or !$state.attached_image_ids['main'] -or
        [AgentFixtureNative]::PathIdentity($main, $false) -cne $state.attached_image_ids['main'] -or
        ![AgentFixtureNative]::FinalFixturePath($directory).StartsWith($volume.root, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Cannot verify the fixture volume for observer helpers at '$directory'."
    }
    foreach ($source in @($ciHelpers, (Join-Path $PSScriptRoot 'observer.ps1'), (Join-Path $PSScriptRoot 'Native.cs'))) {
        $leaf = Split-Path -Leaf $source
        $copy = Join-Path $directory $leaf
        $hash = $state.observer_hashes[$leaf]
        if (!$hash -or !(Test-AgentFixturePathPresent $copy) -or
            ([IO.File]::GetAttributes($copy) -band [IO.FileAttributes]::ReparsePoint) -or
            (Get-FileHash -LiteralPath $copy).Hash -cne $hash -or
            (!$ForCleanup -and (Get-FileHash -LiteralPath $source).Hash -cne $hash)) {
            throw "Observer helper '$copy' is stale or missing. Run Remove, then Prepare."
        }
    }
}
