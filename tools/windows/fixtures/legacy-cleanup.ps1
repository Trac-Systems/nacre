# Loaded by fixtures.ps1 while it holds the state mutex and directory pin.
function Get-AgentFixtureLegacyEntry {
    param([string] $Path, [string] $RecordedIdentity)
    $item = Get-Item -LiteralPath $Path -Force
    $entry = [pscustomobject]@{
        path = $Path
        size_bytes = if (!$item.PSIsContainer) { $item.Length }
        owner = $null
        recorded_identity = $RecordedIdentity
        observed_identity = $null
        observed_profile_path = $null
        attached = $null
        loaded = $null
        disposition = 'Retained'
        detail = ''
    }
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        $entry.detail = 'Reparse point'
        return $entry
    }
    try {
        $entry.owner = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]).Value
        $entry.observed_identity = [AgentFixtureNative]::PathIdentity($Path, $item.PSIsContainer)
    } catch { $entry.detail = Format-AgentFixtureFailure $_ }
    $entry
}

function Test-AgentFixtureLegacyImageName {
    param([string] $Leaf, $Record)
    $Record -and $Record.version -eq 1 -and $Leaf -cin $Record.images -and
        $Leaf -cmatch '^(agent-[a-f0-9]{32}|main|other|fat|512|full)\.vhdx$'
}

function Invoke-AgentFixtureLegacyCleanup {
    param($Record, [switch] $RemoveLegacy)
    $lockPath = Join-Path $StateDirectory 'state.lock'
    $hasLock = Test-AgentFixturePathPresent $lockPath
    $legacy = $Record -and $Record.version -eq 1 -and @($Record.images | Where-Object {
        Test-AgentFixtureLegacyImageName $_ $Record
    }).Count -gt 0
    $blocker = if (Test-AgentFixturePathPresent "$stateFile.tmp") { "Staged journal '$stateFile.tmp'" }
    elseif ($hasLock -and !$legacy) { 'Legacy state.lock has no matching version-1 image journal' }
    $lockEntry = $null
    $journalEntry = $null
    $legacyLock = $null
    $legacyJournal = $null
    $imageFailure = $null
    $remainingImages = [Collections.Generic.List[string]]::new()
    try {
        if ($legacy) {
            try {
                if ($hasLock) { $lockEntry = Get-AgentFixtureLegacyEntry $lockPath }
                $journalEntry = Get-AgentFixtureLegacyEntry $stateFile
                if (!$blocker) {
                    $owners = [string[]]@($owner.Value, $defaultFileOwner.Value)
                    if ($hasLock -and ($lockEntry.detail -or !$lockEntry.observed_identity -or $lockEntry.size_bytes -ne 0)) {
                        throw "Expected an ordinary empty legacy lock at '$lockPath'. $($lockEntry.detail)"
                    }
                    if ($hasLock -or $RemoveLegacy) {
                        $legacyLock = [AgentFixtureNative]::OpenLegacyFixtureFile($lockPath,
                            $(if ($hasLock) { $lockEntry.observed_identity }), $true, $owners)
                    }
                    if ($journalEntry.detail -or !$journalEntry.observed_identity -or $null -eq $journalEntry.size_bytes) {
                        throw "Expected an ordinary legacy journal at '$stateFile'. $($journalEntry.detail)"
                    }
                    $legacyJournal = [AgentFixtureNative]::OpenLegacyFixtureFile($stateFile, $journalEntry.observed_identity, $false, $owners)
                    $reader = [IO.StreamReader]::new($legacyJournal, [Text.Encoding]::UTF8, $true, 4096, $true)
                    try { $saved = ConvertFrom-Json -InputObject ($reader.ReadToEnd()) -AsHashtable }
                    finally { $reader.Dispose() }
                    Assert-AgentFixtureStateRecord $saved $directoryId
                    if ($saved.version -ne 1 -or $saved.id -cne $Record.id) { throw 'Legacy state journal changed.' }
                    $Record = $saved
                    if (Test-AgentFixturePathPresent "$stateFile.tmp") { throw "Staged journal '$stateFile.tmp'" }
                }
            } catch { $blocker = Format-AgentFixtureFailure $_ }
        }
        if (!$blocker -and $Record -and @(Get-ScheduledTask | Where-Object {
            $_.TaskName -like "$($Record.account)-*" -or
                ($Record.version -eq 1 -and $_.TaskName -in $Record['tasks'])
        }).Count) { $blocker = 'A task for this observer remains registered' }

        try {
            Invoke-AgentFixtureLegacyImageInventory $Record $blocker -RemoveLegacy:$RemoveLegacy -SkipMetadata:$legacy |
                ForEach-Object {
                    if ($_.disposition -eq 'Retained' -and
                        (Test-AgentFixtureLegacyImageName ([IO.Path]::GetFileName($_.path)) $Record)) {
                        $remainingImages.Add($_.path)
                    }
                    $_
                }
        } catch { $imageFailure = $_ }

        $metadataBlocker = if ($blocker) { $blocker }
            elseif ($imageFailure -or $remainingImages.Count) { 'Legacy images still require reconciliation' }
        foreach ($entry in @($lockEntry, $journalEntry)) {
            if (!$entry) { continue }
            try {
                $reason = $metadataBlocker
                if (!$reason -and $entry.path -eq $stateFile) { $reason = Get-AgentFixtureLegacyJournalBlocker $Record }
                if ($reason) { $entry.detail = $reason }
                elseif (!$RemoveLegacy) { $entry.disposition = 'Eligible' }
                else {
                    $held = if ($entry.path -eq $stateFile) { $legacyJournal } else { $legacyLock }
                    [AgentFixtureNative]::MarkFixtureFileForDeletion($held.SafeFileHandle, $entry.path)
                    $entry.disposition = 'Removed'
                }
            } catch {
                $entry.detail = Format-AgentFixtureFailure $_
                $metadataBlocker = $entry.detail
                if (!$imageFailure) { $imageFailure = $_ }
            }
        }
    } finally {
        try {
            if ($legacyJournal) { $legacyJournal.Dispose() }
        } finally {
            if ($legacyLock) { $legacyLock.Dispose() }
        }
    }
    foreach ($entry in @($lockEntry, $journalEntry)) {
        if (!$entry) { continue }
        if ($entry.disposition -eq 'Removed' -and (Test-AgentFixturePathPresent $entry.path)) {
            $entry.disposition = 'Retained'
            $entry.detail = 'Pending deletion'
            if (!$imageFailure) { $imageFailure = "Legacy file '$($entry.path)' is pending deletion." }
        }
        $entry
    }
    if ($RemoveLegacy -and $blocker -and $legacy) { throw "Legacy cleanup incomplete. $blocker" }
    if ($imageFailure) { throw $imageFailure }
}

function Get-AgentFixtureLegacyJournalBlocker {
    param($Record)
    foreach ($leaf in $Record.images) {
        if (!(Test-AgentFixtureLegacyImageName $leaf $Record)) { return 'Journal lists an unverified image name' }
    }
    if ($Record['volumes']) {
        $volumes = @(Get-Volume)
        foreach ($volume in $Record.volumes.Values) {
            if (!$volume.id -or ($volumes | Where-Object UniqueId -eq $volume.id)) {
                return 'A recorded volume still requires reconciliation'
            }
        }
    }
    if (Test-AgentFixturePathPresent (Join-Path $StateDirectory "build-$($Record.id)")) {
        return 'Legacy build still requires reconciliation'
    }
    if (Get-LocalUser | Where-Object { $_.Name -ieq $Record.account -or $_.SID.Value -ceq $Record.sid }) {
        return 'Observer account still requires ordinary Remove'
    }
    if ($Record.sid) {
        $userProfile = Get-AgentFixtureObserverProfile $Record.sid
        if ($userProfile -or (Get-AgentFixtureProfilePath $Record.sid $userProfile) -or
            ($Record['profile_path'] -and (Test-AgentFixturePathPresent $Record.profile_path))) {
            return 'Observer profile still requires ordinary Remove'
        }
    }
}

function Invoke-AgentFixtureLegacyImageInventory {
    param($Record, [string] $Blocker, [switch] $RemoveLegacy, [switch] $SkipMetadata)
    $errors = [Collections.Generic.List[string]]::new()
    foreach ($path in [IO.Directory]::EnumerateFileSystemEntries($StateDirectory)) {
        $leaf = [IO.Path]::GetFileName($path)
        if ($SkipMetadata -and $leaf -cin @('state.json', 'state.lock')) { continue }
        $name = [IO.Path]::GetFileNameWithoutExtension($leaf)
        $recorded = if ($Record) {
            if ($leaf -ceq "build-$($Record.id)" -and $Record['build']) { $Record.build.id }
            elseif ($Record['profile_controls'] -and $Record.profile_controls.Contains($path)) { $Record.profile_controls[$path] }
            elseif ($leaf -ceq 'observer-errors') { $Record['observer_errors_id'] }
            elseif ($leaf.EndsWith('.vhdx')) {
                if ($Record.version -eq 2) { $Record.image_ids[$name] }
                elseif ($Record['agent_image_ids']) { $Record.agent_image_ids[$name] }
            }
        }
        try {
            $entry = Get-AgentFixtureLegacyEntry $path $recorded
            if ($entry.detail) { $entry }
            elseif (Test-AgentFixtureLegacyImageName $leaf $Record) {
                try {
                    if ($null -eq $entry.size_bytes) { throw "Expected an ordinary image file at '$path'." }
                    $disk = @(Get-DiskImage -ImagePath $path)
                    if ($disk.Count -ne 1 -or $disk[0].ImagePath -ine $path) {
                        throw "Cannot verify attachment status for '$path'."
                    }
                    if ($null -eq $disk[0].Attached) { throw "Missing attachment status for '$path'." }
                    $entry.attached = [bool]$disk[0].Attached
                    if ($entry.attached) { $entry.detail = "Attached as '$($disk[0].DevicePath)'" }
                    elseif ($recorded) { $entry.detail = 'Recorded image identity requires ordinary Remove' }
                    elseif ($entry.owner -cnotin @($owner.Value, $defaultFileOwner.Value)) {
                        $entry.detail = 'Image owner differs from the fixture controller and its default file owner'
                    }
                    elseif ($blocker) { $entry.detail = $blocker }
                    elseif (!$RemoveLegacy) { $entry.disposition = 'Eligible' }
                    else {
                        [AgentFixtureNative]::DeleteUnattachedFixtureImage($path, $entry.observed_identity)
                        if (Test-AgentFixturePathPresent $path) { throw "Image '$path' is pending deletion." }
                        $entry.disposition = 'Removed'
                    }
                } catch { $entry.detail = Format-AgentFixtureFailure $_ }
                $entry
            } else {
                $entry.detail = 'Outside the legacy image journal or generated image names'
                $entry
            }
            if ($RemoveLegacy -and (Test-AgentFixtureLegacyImageName $leaf $Record) -and
                !$recorded -and $entry.disposition -ne 'Removed') { $errors.Add("$path. $($entry.detail)") }
        } catch { $errors.Add("$path. $(Format-AgentFixtureFailure $_)") }
    }
    if ($Record -and $Record.sid -and $Record['profile_path']) {
        Get-AgentFixtureLegacyProfileInventory $Record.sid $Record.profile_path
    }
    if ($errors.Count) { throw "Legacy cleanup incomplete. $($errors -join [Environment]::NewLine)" }
}

function Get-AgentFixtureLegacyProfileInventory {
    param([string] $Sid, [string] $Path)
    if (![IO.Path]::IsPathFullyQualified($Path)) { throw "Invalid profile path '$Path'." }
    $entry = if (Test-AgentFixturePathPresent $Path) { Get-AgentFixtureLegacyEntry $Path "$Sid $Path" }
        else {
            [pscustomobject]@{
                path = $Path; size_bytes = $null; owner = $null
                recorded_identity = "$Sid $Path"; observed_identity = $null
                observed_profile_path = $null; attached = $null; loaded = $null
                disposition = 'Retained'; detail = 'Directory absent'
            }
        }
    try {
        $userProfile = Get-AgentFixtureObserverProfile $Sid
        $entry.loaded = [bool]($userProfile -and $userProfile.Loaded)
        $entry.observed_profile_path = Get-AgentFixtureProfilePath $Sid $userProfile
    } catch { $entry.detail = Format-AgentFixtureFailure $_ }
    $entry
}

function Get-AgentFixtureLegacyPendingProfileInventory {
    if (!(Test-AgentFixturePathPresent $pendingProfiles)) { return }
    Assert-AgentFixturePrivateDirectory $pendingProfiles
    foreach ($path in [IO.Directory]::EnumerateFileSystemEntries($pendingProfiles)) {
        $leaf = [IO.Path]::GetFileName($path)
        $entry = Get-AgentFixtureLegacyEntry $path
        $userEntry = $null
        if (!$entry.detail -and $leaf -cmatch '^(S-1-5-21-(?:[0-9]+-){3}[0-9]+)\.json(?:\.tmp)?$') {
            try {
                $sid = $Matches[1]
                $pending = Read-AgentFixtureJournal $path
                if ($pending.sid -cne $sid -or ![IO.Path]::IsPathFullyQualified($pending.path)) {
                    throw "Invalid pending profile journal '$path'."
                }
                $entry.recorded_identity = "$sid $($pending.path)"
                $userEntry = Get-AgentFixtureLegacyProfileInventory $sid $pending.path
                $entry.loaded = $userEntry.loaded
                $entry.observed_profile_path = $userEntry.observed_profile_path
                $entry.detail = 'Use ordinary Remove to reconcile the pending profile.'
            } catch { $entry.detail = Format-AgentFixtureFailure $_ }
        }
        $entry
        if ($userEntry) { $userEntry }
    }
}
