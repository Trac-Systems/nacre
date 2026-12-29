#Requires -Version 7.0
param(
    [ValidateSet('Acl', 'Pipe', 'Remote')]
    [string] $Observer,
    [string] $Exchange,
    [string] $FileRoot,
    [string] $ExpectedSid,
    [string] $OwnerSid,
    [string] $Server
)

function Invoke-FixtureTool {
    param([string] $Program, [string[]] $ToolArgs)
    & $Program @ToolArgs
    if ($LASTEXITCODE -ne 0) { throw "$Program exited $LASTEXITCODE" }
}

function New-FixtureRule {
    param(
        [Security.Principal.SecurityIdentifier] $Sid,
        [Security.AccessControl.FileSystemRights] $Rights = 'FullControl',
        [Security.AccessControl.InheritanceFlags] $Inheritance = 'ContainerInherit,ObjectInherit'
    )
    [Security.AccessControl.FileSystemAccessRule]::new($Sid, $Rights, $Inheritance, 'None', 'Allow')
}

function Assert-FixtureAcl {
    param([IO.DirectoryInfo] $Directory, [Security.AccessControl.DirectorySecurity] $Expected,
        [Security.AccessControl.DirectorySecurity] $Actual)
    $Directory.Refresh()
    if (!$Actual) { $Actual = [IO.FileSystemAclExtensions]::GetAccessControl($Directory) }
    $sidType = [Security.Principal.SecurityIdentifier]
    $actualRules = @($actual.GetAccessRules($true, $true, $sidType))
    $expectedRules = @($Expected.GetAccessRules($true, $true, $sidType))
    if (($Directory.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        !$actual.AreAccessRulesProtected -or $actual.GetOwner($sidType) -ne $Expected.GetOwner($sidType) -or
        $actualRules.Count -ne $expectedRules.Count) {
        throw "Owner, protected DACL or ordinary directory check failed at $Directory. Actual SDDL: $($actual.Sddl)"
    }
    foreach ($rule in $expectedRules) {
        $matched = @($actualRules | Where-Object {
            $_.IdentityReference -eq $rule.IdentityReference -and !$_.IsInherited -and
            $_.AccessControlType -eq $rule.AccessControlType -and $_.FileSystemRights -eq $rule.FileSystemRights -and
            $_.InheritanceFlags -eq $rule.InheritanceFlags -and $_.PropagationFlags -eq $rule.PropagationFlags
        })
        if ($matched.Count -ne 1) { throw "Unexpected DACL at $Directory for $($rule.IdentityReference). Actual SDDL: $($actual.Sddl)" }
    }
}

function New-FixtureDirectory {
    param(
        [string] $Path,
        [Security.Principal.SecurityIdentifier] $Owner,
        [Security.AccessControl.FileSystemAccessRule[]] $ExtraRules = @(),
        [switch] $VolumeRoot
    )
    $directory = [IO.DirectoryInfo]::new($Path)
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($Owner)
    $acl.SetAccessRuleProtection($true, $false)
    $acl.AddAccessRule((New-FixtureRule $Owner))
    foreach ($rule in $ExtraRules) { $acl.AddAccessRule($rule) }
    if ($VolumeRoot) {
        # Only call this for the root of a newly formatted test VHDX.
        [IO.FileSystemAclExtensions]::SetAccessControl($directory, $acl)
    } else {
        if ($directory.Exists) { throw "Fixture already exists at $directory" }
        [IO.FileSystemAclExtensions]::Create($directory, $acl)
    }
    Assert-FixtureAcl $directory $acl
    $directory.FullName
}

function New-FixtureVolume {
    param($FixtureState, [string] $Work, [string] $Name, [string] $FileSystem, [int] $SizeMiB,
        [string] $DeviceSddl, [scriptblock] $OnImageCreated, [scriptblock] $OnImageAttached)
    if (!('NacreCiVhd' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class NacreCiVhd
{
    [StructLayout(LayoutKind.Sequential)]
    private struct StorageType { public uint DeviceId; public Guid VendorId; }
    // The Version2 member is aligned separately from the version tag.
    [StructLayout(LayoutKind.Sequential)]
    private struct CreateParameters {
        public uint Version;
        public CreateParametersV2 Parameters;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct CreateParametersV2 {
        public Guid Id;
        public ulong Size;
        public uint BlockSize, SectorSize, PhysicalSectorSize;
        public IntPtr Parent, Source;
        public uint OpenFlags;
        public StorageType ParentType, SourceType;
        public Guid ResiliencyId;
    }
    [DllImport("virtdisk.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint CreateVirtualDisk(ref StorageType storage, string path, uint access,
        IntPtr security, uint flags, uint providerFlags, ref CreateParameters parameters,
        IntPtr overlapped, out SafeFileHandle handle);
    [DllImport("virtdisk.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint OpenVirtualDisk(ref StorageType type, string path, uint access, uint flags,
        ref OpenParameters parameters, out SafeFileHandle handle);
    [DllImport("virtdisk.dll")]
    private static extern uint AttachVirtualDisk(SafeFileHandle handle, [In] byte[] descriptor, uint flags,
        uint providerFlags, ref AttachParameters parameters, IntPtr overlapped);

    [StructLayout(LayoutKind.Sequential)]
    private struct OpenParameters {
        public uint Version;
        public int GetInfoOnly, ReadOnly;
        public Guid ResiliencyId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct AttachParameters { public uint Version, Reserved; }

    public static void Attach(string path, byte[] descriptor)
    {
        var type = new StorageType { DeviceId = 3, VendorId = new Guid("ec984aec-a0f9-47e9-901f-71415a66345b") };
        // V2 requires ACCESS_NONE. ReadOnly = false opens the VHDX for a read-write attachment.
        var open = new OpenParameters { Version = 2 };
        uint error = OpenVirtualDisk(ref type, path, 0, 0, ref open, out var handle);
        if (error != 0) throw new Win32Exception((int)error, $"OpenVirtualDisk '{path}' failed with Win32 {error}.");
        using (handle)
        {
            const uint noDriveLetter = 2, permanentLifetime = 4;
            var attach = new AttachParameters { Version = 1 };
            error = AttachVirtualDisk(handle, descriptor, noDriveLetter | permanentLifetime, 0, ref attach, IntPtr.Zero);
            if (error != 0)
                throw new Win32Exception((int)error, $"AttachVirtualDisk '{path}' failed with Win32 {error}.");
        }
    }

    public static void Create(string path, ulong size) {
        var storage = new StorageType {
            DeviceId = 3, VendorId = new Guid("ec984aec-a0f9-47e9-901f-71415a66345b")
        };
        var parameters = new CreateParameters {
            Version = 2,
            Parameters = new CreateParametersV2 { Size = size, SectorSize = 512, PhysicalSectorSize = 512 }
        };
        // Version 2 uses ACCESS_NONE. Flags zero creates an expandable image.
        uint error = CreateVirtualDisk(ref storage, path, 0, IntPtr.Zero, 0, 0, ref parameters,
            IntPtr.Zero, out var handle);
        if (error != 0) throw new Win32Exception((int)error, $"CreateVirtualDisk '{path}' failed with Win32 {error}.");
        handle.Dispose();
    }
}
'@
    }
    $image = Join-Path $Work "$Name.vhdx"
    if (Test-Path -LiteralPath $image) { throw "Fixture image already exists at $image" }
    [NacreCiVhd]::Create($image, ($SizeMiB * 1MB))
    $FixtureState.Images.Add($image)
    if ($OnImageCreated) { & $OnImageCreated $image }
    $FixtureState.Mounts.Add($image)
    if ($DeviceSddl) {
        $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($DeviceSddl)
        $bytes = [byte[]]::new($descriptor.BinaryLength)
        $descriptor.GetBinaryForm($bytes, 0)
        [NacreCiVhd]::Attach($image, $bytes)
        $mounted = Get-DiskImage -ImagePath $image
    } else {
        $mounted = Mount-DiskImage -ImagePath $image -Access ReadWrite -NoDriveLetter -PassThru
    }
    if ($OnImageAttached) { & $OnImageAttached $image $mounted }
    $disks = @($mounted | Get-Disk)
    if ($disks.Count -ne 1 -or $disks[0].PartitionStyle -ne 'RAW' -or
        $disks[0].IsBoot -or $disks[0].IsSystem -or $disks[0].Size -ne ($SizeMiB * 1MB)) {
        throw "Expected one new raw disk of $SizeMiB MiB for $image"
    }
    $number = $disks[0].Number
    if ($disks[0].IsOffline) { Set-Disk -Number $number -IsOffline $false }
    Initialize-Disk -Number $number -PartitionStyle MBR
    $partition = New-Partition -DiskNumber $number -UseMaximumSize -AssignDriveLetter
    $label = if ($Name -like 'agent-*') { 'Nacre-agent' } else { "Nacre-$Name" }
    $volume = Format-Volume -Partition $partition -FileSystem $FileSystem -NewFileSystemLabel $label -Confirm:$false
    if (!$volume.DriveLetter -or $volume.DriveType -ne 'Fixed' -or $volume.FileSystem -ne $FileSystem) {
        throw "Expected fixed $FileSystem volume for $image"
    }
    Write-Host "$image mounted as $($volume.DriveLetter): ($($volume.FileSystem), $($volume.AllocationUnitSize)-byte units)"
    $volume
}

function Initialize-FixtureAliases {
    param([string] $Root, [Security.Principal.SecurityIdentifier] $Owner)
    if (!('NacreCiPaths' -as [type])) {
        Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
using System.Text;
public static class NacreCiPaths
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern uint GetShortPathName(string path, StringBuilder alias, uint capacity);
}
'@
    }
    $long = New-FixtureDirectory (Join-Path $Root 'Long name fixture') $Owner
    $buffer = [Text.StringBuilder]::new(32768)
    $length = [NacreCiPaths]::GetShortPathName($long, $buffer, $buffer.Capacity)
    $short = $buffer.ToString()
    if (!$length -or $length -ge $buffer.Capacity -or
        [IO.Path]::GetFileName($short) -eq [IO.Path]::GetFileName($long) -or
        !(Test-Path -LiteralPath $short -PathType Container)) {
        throw "Expected a distinct 8.3 spelling for $long, observed '$short'"
    }
    $probe = Join-Path $long 'same-directory'
    try {
        [IO.File]::WriteAllText($probe, '8.3')
        if ([IO.File]::ReadAllText((Join-Path $short 'same-directory')) -cne '8.3') {
            throw 'Short spelling does not resolve to the test directory'
        }
    } finally { [IO.File]::Delete($probe) }

    $caseRoot = New-FixtureDirectory (Join-Path $Root 'case-fixture') $Owner
    Invoke-FixtureTool fsutil.exe @('file', 'setCaseSensitiveInfo', $caseRoot, 'enable') | Write-Host
    $lower = Join-Path $caseRoot ('a' * 64)
    $upper = Join-Path $caseRoot ('A' * 64)
    [IO.File]::WriteAllText($lower, 'lower')
    [IO.File]::WriteAllText($upper, 'upper')
    if ([IO.File]::ReadAllText($lower) -cne 'lower' -or [IO.File]::ReadAllText($upper) -cne 'upper') {
        throw "Expected distinct case spellings in $caseRoot"
    }
    @{ NACRE_TEST_STORE_SHORT_ROOT = $short; NACRE_TEST_STORE_CASE_ROOT = $caseRoot }
}

function Initialize-FixtureQuota {
    param($Volume, [string] $Path, [string] $Account)
    $drive = "$($Volume.DriveLetter):"
    Invoke-FixtureTool fsutil.exe @('quota', 'track', $drive) | Write-Host
    Invoke-FixtureTool fsutil.exe @('quota', 'modify', $drive, '50331648', '67108864', $Account) | Write-Host
    Invoke-FixtureTool fsutil.exe @('quota', 'enforce', $drive) | Write-Host
    Invoke-FixtureTool fsutil.exe @('quota', 'query', $drive) | Write-Host

    $space = [IO.DriveInfo]::new($drive)
    $unit = $Volume.AllocationUnitSize
    $caller = $space.AvailableFreeSpace
    $free = $space.TotalFreeSpace
    if (!$unit -or $caller -lt (2 * $unit) -or $caller -gt 64MB -or ($free - $caller) -lt $unit) {
        throw "Effective quota check failed for $Account (caller=$caller, volume=$free, unit=$unit)"
    }
    $probe = Join-Path $Path 'quota-probe'
    try {
        $file = [IO.File]::Open($probe, 'CreateNew', 'Write', 'None')
        try {
            $data = [byte[]]::new(1MB)
            for ($offset = 0; $offset -le 64MB; $offset += $data.Length) {
                $file.Write($data, 0, $data.Length)
            }
            $file.Flush($true)
            throw 'The quota allowed a write past its limit'
        } catch [IO.IOException] {
            $code = $_.Exception.HResult -band 0xffff
            if ($code -notin @(112, 1295)) { throw }
            Write-Host "Quota write rejected with Win32 $code (caller=$caller, volume=$free, unit=$unit)"
        } finally { $file.Dispose() }
    } finally { [IO.File]::Delete($probe) }
    if ($space.AvailableFreeSpace -lt (2 * $unit)) { throw 'Quota headroom did not return after the probe' }
}

function Wait-FixtureMarker {
    param([string] $Path, [int] $Seconds = 7200, [string] $ErrorPath)
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        if ($ErrorPath -and (Test-Path -LiteralPath $ErrorPath)) {
            throw ([IO.File]::ReadAllText($ErrorPath))
        }
        if (Test-Path -LiteralPath $Path -PathType Leaf) { return [IO.File]::ReadAllText($Path).Trim() }
        if ($clock.Elapsed.TotalSeconds -ge $Seconds) { throw "Timed out waiting for $Path" }
        Start-Sleep -Milliseconds 100
    }
}

function Write-FixtureMarker {
    param([string] $Path, [string] $Value)
    try { [IO.File]::WriteAllText("$Path.tmp", $Value) }
    catch { throw [IO.IOException]::new("Write fixture marker stage '$Path.tmp'.", $_.Exception) }
    try { [IO.File]::Move("$Path.tmp", $Path) }
    catch { throw [IO.IOException]::new("Rename fixture marker '$Path.tmp' to '$Path'.", $_.Exception) }
}

function Assert-FixtureDenied {
    param([scriptblock] $Operation)
    try { & $Operation } catch {
        for ($cause = $_.Exception; $cause; $cause = $cause.InnerException) {
            if ($cause.HResult -eq -2147024891 -or
                ($cause -is [ComponentModel.Win32Exception] -and $cause.NativeErrorCode -eq 5)) { return }
        }
        throw
    }
    throw "Expected Win32 access denied for $Operation"
}

function Invoke-AclObserver {
    param([string] $ExchangePath, [string] $Parent, [Security.Principal.SecurityIdentifier] $Sid,
        [Security.Principal.SecurityIdentifier] $RunnerSid)
    if (!('NacreCiAclObserver' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class NacreCiAclObserver
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool MoveFileExW(string source, string destination, uint flags);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool DeleteFileW(string path);
    public static void Rename(string path, string destination) {
        if (!MoveFileExW(path, destination, 0)) throw new Win32Exception();
    }
    public static void Delete(string path) {
        if (!DeleteFileW(path)) throw new Win32Exception();
    }
}
'@
    }
    $control = Join-Path $ExchangePath 'observer-control'
    [IO.File]::WriteAllText($control, 'control')
    if ([IO.File]::ReadAllText($control) -cne 'control') { throw 'ACL exchange control read failed' }
    [NacreCiAclObserver]::Rename($control, "$control.renamed")
    [NacreCiAclObserver]::Delete("$control.renamed")
    $null = New-FixtureDirectory (Join-Path $Parent 'foreign-owner') $Sid @((New-FixtureRule $RunnerSid))
    Write-FixtureMarker (Join-Path $ExchangePath 'ready') $Sid.Value
    $shareAll = [IO.FileShare]'ReadWrite,Delete'
    foreach ($request in @('request', 'written')) {
        $phase = if ($request -eq 'request') { 'empty' } else { 'written' }
        if ((Wait-FixtureMarker (Join-Path $ExchangePath $request) 90) -cne $phase) {
            throw "Unexpected ACL observer request for $phase."
        }
        foreach ($name in @('private-first-byte.bin', 'private-dir\owned.bin')) {
            $path = Join-Path $Parent $name
            foreach ($access in @('Read', 'Write')) {
                Assert-FixtureDenied { [IO.File]::Open($path, 'Open', $access, $shareAll).Dispose() }
            }
            # File.Move checks existence before attempting the rename. Use
            # Win32 so a failed attribute lookup cannot hide the access check.
            Assert-FixtureDenied { [NacreCiAclObserver]::Rename($path, "$path.observer-rename") }
            Assert-FixtureDenied { [NacreCiAclObserver]::Delete($path) }
        }
        $reply = if ($request -eq 'request') { 'empty-ok' } else { 'written-ok' }
        Write-FixtureMarker (Join-Path $ExchangePath $reply) 'passed'
    }
}

function Invoke-PipeObserver {
    param([string] $ExchangePath, [string] $Label, [string] $Sid, [string] $RemoteHost)
    # Access masks match the remote same-owner control pipe test. These probes open and close handles.
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class NacreCiPipeObserver
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr CreateFileW(string path, uint access, uint share,
        IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr CreateNamedPipeW(string path, uint access, uint mode,
        uint instances, uint output, uint input, uint timeout, IntPtr security);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool CloseHandle(IntPtr handle);

    private static int Result(IntPtr handle) {
        if (handle == new IntPtr(-1)) return Marshal.GetLastWin32Error();
        CloseHandle(handle);
        return 0;
    }
    public static int Open(string path) {
        return Result(CreateFileW(path, 0x0012008B, 0, IntPtr.Zero, 3, 0x00110000, IntPtr.Zero));
    }
    public static int AddInstance(string path) {
        return Result(CreateNamedPipeW(path, 0x40000003, 8, 255, 0, 0, 0, IntPtr.Zero));
    }
}
'@
    Write-FixtureMarker (Join-Path $ExchangePath "$Label.ready") "$Sid $env:COMPUTERNAME"
    $request = Wait-FixtureMarker (Join-Path $ExchangePath "$Label.request")
    $paths = $request -split '\r?\n'
    $expectedCount = if ($Label -eq 'remote') { 3 } else { 2 }
    if ($paths.Count -ne $expectedCount -or
        @($paths | Where-Object { !$_.StartsWith('\\.\pipe\') }).Count) {
        throw "Invalid $Label observer request"
    }
    if ($Label -eq 'remote') {
        Write-FixtureMarker (Join-Path $ExchangePath 'remote.host') $env:COMPUTERNAME
        $codes = foreach ($path in $paths) {
            [NacreCiPipeObserver]::Open("\\$RemoteHost\" + $path.Substring(4))
        }
    } else {
        $codes = @(
            [NacreCiPipeObserver]::Open($paths[0])
            [NacreCiPipeObserver]::AddInstance($paths[0])
            [NacreCiPipeObserver]::Open($paths[1])
        )
    }
    Write-FixtureMarker (Join-Path $ExchangePath "$Label.result") "$Sid $($codes -join ' ')"
}

if ($Observer) {
    $ErrorActionPreference = 'Stop'
    $who = [Security.Principal.WindowsIdentity]::GetCurrent()
    if ($Observer -eq 'Remote') {
        if (!$Server -or !$Exchange) { throw 'Supply the test host name and the authenticated UNC exchange' }
        Invoke-PipeObserver $Exchange 'remote' $who.User.Value $Server
    } else {
        try {
            $principal = [Security.Principal.WindowsPrincipal]::new($who)
            if ($who.User.Value -cne $ExpectedSid -or $principal.IsInRole('Administrator')) {
                throw "Expected standard observer SID $ExpectedSid, observed $($who.User)"
            }
            if ($Observer -eq 'Acl') { Invoke-AclObserver $Exchange $FileRoot $who.User $OwnerSid }
            else { Invoke-PipeObserver $Exchange 'second-sid' $who.User.Value }
        } catch {
            Write-FixtureMarker (Join-Path $Exchange 'observer.error') "$_"
            throw
        }
    }
}

function Set-FixtureBatchLogon {
    param([Security.Principal.SecurityIdentifier] $Sid, [bool] $Enable)
    if (!('NacreCiBatchLogon' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class NacreCiBatchLogon
{
    [StructLayout(LayoutKind.Sequential)]
    private struct ObjectAttributes {
        public uint Length;
        public IntPtr Root, Name;
        public uint Attributes;
        public IntPtr Descriptor, QualityOfService;
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct UnicodeString {
        public ushort Length, MaximumLength;
        [MarshalAs(UnmanagedType.LPWStr)] public string Buffer;
    }
    [DllImport("advapi32.dll")]
    private static extern uint LsaOpenPolicy(IntPtr system, ref ObjectAttributes attrs, uint access, out IntPtr policy);
    [DllImport("advapi32.dll")]
    private static extern uint LsaAddAccountRights(IntPtr policy, byte[] sid, ref UnicodeString right, uint count);
    [DllImport("advapi32.dll")]
    private static extern uint LsaRemoveAccountRights(IntPtr policy, byte[] sid, byte all, ref UnicodeString right, uint count);
    [DllImport("advapi32.dll")]
    private static extern uint LsaNtStatusToWinError(uint status);
    [DllImport("advapi32.dll")]
    private static extern uint LsaClose(IntPtr policy);

    private static void Check(uint status) {
        if (status != 0) throw new Win32Exception((int)LsaNtStatusToWinError(status));
    }
    public static void Set(byte[] sid, bool enable) {
        var attrs = new ObjectAttributes { Length = (uint)Marshal.SizeOf<ObjectAttributes>() };
        // POLICY_LOOKUP_NAMES plus POLICY_CREATE_ACCOUNT on grant.
        Check(LsaOpenPolicy(IntPtr.Zero, ref attrs, enable ? 0x810u : 0x800u, out var policy));
        try {
            const string name = "SeBatchLogonRight";
            var right = new UnicodeString {
                Length = (ushort)(2 * name.Length), MaximumLength = (ushort)(2 * (name.Length + 1)), Buffer = name
            };
            if (enable) Check(LsaAddAccountRights(policy, sid, ref right, 1));
            else Check(LsaRemoveAccountRights(policy, sid, 0, ref right, 1));
        } finally { LsaClose(policy); }
    }
}
'@
    }
    $bytes = [byte[]]::new($Sid.BinaryLength)
    $Sid.GetBinaryForm($bytes, 0)
    [NacreCiBatchLogon]::Set($bytes, $Enable)
}

function Start-FixtureObserver {
    param($State, [string] $Mode, [string] $ScriptPath, [string] $ExchangePath,
        [string] $Parent, [string] $Owner)
    $arguments = "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$ScriptPath`" -Observer $Mode" +
        " -Exchange `"$ExchangePath`" -FileRoot `"$Parent`" -ExpectedSid $($State.User.SID) -OwnerSid $Owner"
    $name = "$($State.User.Name)-$Mode"
    $action = New-ScheduledTaskAction -Execute (Join-Path $PSHOME 'pwsh.exe') -Argument $arguments `
        -WorkingDirectory (Split-Path -Parent $ScriptPath)
    # S4U gives the observer a separate standard token in a headless session.
    # Task Scheduler stores no password for this logon type.
    $account = "$env:COMPUTERNAME\$($State.User.Name)"
    $principal = New-ScheduledTaskPrincipal -UserId $account -LogonType S4U -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::FromHours(2)) `
        -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $State.Tasks.Add($name)
    $null = Register-ScheduledTask -TaskName $name -Action $action -Principal $principal -Settings $settings
    Start-ScheduledTask -TaskName $name
    $ready = if ($Mode -eq 'Acl') { 'ready' } else { 'second-sid.ready' }
    try {
        $identity = Wait-FixtureMarker (Join-Path $ExchangePath $ready) 60 (Join-Path $ExchangePath 'observer.error')
        if (($identity -split ' ')[0] -cne $State.User.SID.Value) {
            throw "Unexpected observer identity '$identity'"
        }
    } catch {
        $status = Get-ScheduledTaskInfo -TaskName $name
        Write-Host "Observer task $name LastTaskResult=$($status.LastTaskResult)"
        throw
    }
}

function Initialize-WindowsFixtures {
    param($State, [string] $Work, [string] $Results, [string] $Revision, [string] $Target)
    $variables = [ordered]@{}
    try {
        foreach ($name in @('NACRE_TEST_BARE', 'NACRE_TEST_PYTHON')) {
            $pending = $name
            $path = [Environment]::GetEnvironmentVariable($name)
            if (!$path -or !(Test-Path -LiteralPath $path -PathType Leaf)) { throw 'Runtime executable is missing' }
            $variables[$name] = $path
        }

        $pending = 'native Windows fixture provisioning'
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        if (!$principal.IsInRole('Administrator')) { throw 'Run this step in elevated native PowerShell 7' }
        $owner = $identity.User

        $pending = 'NACRE_TEST_NTFS_ROOT, NACRE_TEST_FILE_ROOT, NACRE_TEST_CRASH_ROOT, ' +
            'NACRE_TEST_STORE_ROOT, NACRE_TEST_STORE_SHORT_ROOT, NACRE_TEST_STORE_CASE_ROOT, ' +
            'NACRE_TEST_STORE_POWER_ROOT, NACRE_TEST_FIXTURE_ROOT, NACRE_TEST_ACL_EXCHANGE, NACRE_TEST_PIPE_EXCHANGE'
        $main = New-FixtureVolume $State $Work 'main' NTFS 8192
        $mainDrive = "$($main.DriveLetter):"
        $mainRoot = "$mainDrive\"
        $pending = 'NACRE_TEST_ACL_EXCHANGE, NACRE_TEST_PIPE_EXCHANGE, NACRE_TEST_FILE_ROOT'
        $account = 'nacre-' + [Guid]::NewGuid().ToString('N').Substring(0, 14)
        $password = ConvertTo-SecureString ("aA9!" + [Guid]::NewGuid().ToString('N')) -AsPlainText -Force
        try {
            $State.User = New-LocalUser -Name $account -Password $password -Description 'Disposable Nacre CI observer'
            $observerSid = $State.User.SID
            $users = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545')
            if ($observerSid -notin @(Get-LocalGroupMember -SID $users | Select-Object -ExpandProperty SID)) {
                Add-LocalGroupMember -SID $users -Member $State.User
            }
        } finally { $password.Dispose() }
        Set-FixtureBatchLogon $observerSid $true
        $State.BatchLogon = $true
        $traverse = New-FixtureRule $observerSid 'ReadAndExecute' 'None'
        $readScripts = New-FixtureRule $observerSid 'ReadAndExecute'
        $modifyExchange = New-FixtureRule $observerSid 'Modify'
        # This fixture permits the SID to create directories only at the top level.
        $createForeign = New-FixtureRule $observerSid 'ReadAndExecute,CreateDirectories' 'None'

        $pending = 'NACRE_TEST_NTFS_ROOT, NACRE_TEST_FILE_ROOT, NACRE_TEST_ACL_EXCHANGE, NACRE_TEST_PIPE_EXCHANGE'
        $null = New-FixtureDirectory $mainRoot $owner @($traverse) -VolumeRoot
        $variables.NACRE_TEST_NTFS_ROOT = New-FixtureDirectory (Join-Path $mainRoot 'scratch') $owner
        $variables.NACRE_TEST_FILE_ROOT = New-FixtureDirectory (Join-Path $mainRoot 'files') $owner @($createForeign)
        $variables.NACRE_TEST_ACL_EXCHANGE = New-FixtureDirectory (Join-Path $mainRoot 'acl') $owner @($modifyExchange)
        $variables.NACRE_TEST_PIPE_EXCHANGE = New-FixtureDirectory (Join-Path $mainRoot 'pipes') $owner @($modifyExchange)
        $observerDir = New-FixtureDirectory (Join-Path $mainRoot 'observer') $owner @($readScripts)
        $observerScript = Join-Path $observerDir 'windows-fixtures.ps1'
        Copy-Item -LiteralPath $MyInvocation.MyCommand.ScriptBlock.File -Destination $observerScript
        $pending = 'NACRE_TEST_ACL_EXCHANGE, NACRE_TEST_FILE_ROOT'
        Start-FixtureObserver $State Acl $observerScript $variables.NACRE_TEST_ACL_EXCHANGE $variables.NACRE_TEST_FILE_ROOT $owner.Value
        $foreign = [IO.DirectoryInfo]::new((Join-Path $variables.NACRE_TEST_FILE_ROOT 'foreign-owner'))
        $foreignAcl = [IO.FileSystemAclExtensions]::GetAccessControl($foreign)
        if ($foreignAcl.GetOwner([Security.Principal.SecurityIdentifier]) -ne $observerSid -or
            ($foreign.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Expected an ordinary foreign-owner directory owned by the observer SID'
        }
        $pending = 'NACRE_TEST_PIPE_EXCHANGE'
        Start-FixtureObserver $State Pipe $observerScript $variables.NACRE_TEST_PIPE_EXCHANGE $variables.NACRE_TEST_FILE_ROOT $owner.Value
        Write-Host "Fixture owner SID=$owner, standard observer SID=$observerSid"

        $pending = 'NACRE_TEST_FILE_OTHER_ROOT, NACRE_TEST_QUOTA_ROOT'
        $quota = New-FixtureVolume $State $Work 'quota' NTFS 512
        $quotaRoot = "$($quota.DriveLetter):\"
        if ($quotaRoot -eq $mainRoot) { throw 'Expected a separate fixed NTFS volume' }
        $null = New-FixtureDirectory $quotaRoot $owner -VolumeRoot
        $variables.NACRE_TEST_FILE_OTHER_ROOT = New-FixtureDirectory (Join-Path $quotaRoot 'other') $owner
        $pending = 'NACRE_TEST_QUOTA_ROOT'
        $variables.NACRE_TEST_QUOTA_ROOT = New-FixtureDirectory (Join-Path $quotaRoot 'quota') $owner
        Initialize-FixtureQuota $quota $variables.NACRE_TEST_QUOTA_ROOT $identity.Name

        $pending = 'NACRE_TEST_FILE_UNSUPPORTED_ROOT'
        $fat = New-FixtureVolume $State $Work 'fat' FAT32 256
        # FAT32 has no persistent owner/DACL. Access to the backing image
        # is controlled by the private NTFS work directory.
        $variables.NACRE_TEST_FILE_UNSUPPORTED_ROOT = "$($fat.DriveLetter):\"

        $pending = 'NACRE_TEST_FIXTURE_ROOT'
        $variables.NACRE_TEST_FIXTURE_ROOT = New-FixtureDirectory (Join-Path $mainRoot 'nacre sidecar fixtures') $owner
        $pending = 'NACRE_TEST_CRASH_ROOT'
        $variables.NACRE_TEST_CRASH_ROOT = New-FixtureDirectory (Join-Path $mainRoot 'crash') $owner
        $pending = 'NACRE_TEST_STORE_ROOT, NACRE_TEST_STORE_POWER_ROOT'
        $variables.NACRE_TEST_STORE_ROOT = New-FixtureDirectory (Join-Path $mainRoot 'store') $owner
        $power = New-FixtureDirectory (Join-Path $mainRoot 'power') $owner
        $variables.NACRE_TEST_STORE_POWER_ROOT = Join-Path $power 'case'
        $pending = 'NACRE_TEST_STORE_SHORT_ROOT, NACRE_TEST_STORE_CASE_ROOT'
        try { Invoke-FixtureTool fsutil.exe @('8dot3name', 'set', $mainDrive, '0') | Write-Host }
        catch { Write-Host "$_. Checking the actual alias under the current system policy." }
        $aliases = Initialize-FixtureAliases $mainRoot $owner
        foreach ($name in $aliases.Keys) { $variables[$name] = $aliases[$name] }

        $pending = $variables.Keys -join ', '
        foreach ($name in $variables.Keys) {
            [Environment]::SetEnvironmentVariable($name, $variables[$name])
            Write-Host "$name=$($variables[$name])"
        }
        $env:TEMP = $variables.NACRE_TEST_NTFS_ROOT
        $env:TMP = $env:TEMP
        [ordered]@{
            revision = $Revision
            target = $Target
            owner_sid = $owner.Value
            observer_sid = $observerSid.Value
            variables = $variables
        } | ConvertTo-Json -Depth 4 | Set-Content -Encoding utf8 -LiteralPath (Join-Path $Results 'fixtures.json')
        'Windows fixture checks passed'
    } catch {
        throw "Open gate for ${pending}: $_"
    }
}

function Remove-WindowsFixtures {
    param($State, [string] $Work)
    $failures = [Collections.Generic.List[string]]::new()
    foreach ($name in $State.Tasks) {
        try {
            $task = Get-ScheduledTask | Where-Object TaskName -eq $name
            if ($task) {
                if ($task.State -in @('Queued', 'Running')) {
                    Stop-ScheduledTask -InputObject $task
                    $timer = [Diagnostics.Stopwatch]::StartNew()
                    while ((Get-ScheduledTask -TaskName $name).State -in @('Queued', 'Running')) {
                        if ($timer.Elapsed.TotalSeconds -ge 10) { throw 'Observer task remained active' }
                        Start-Sleep -Milliseconds 100
                    }
                }
                Unregister-ScheduledTask -InputObject $task -Confirm:$false
            }
            if (Get-ScheduledTask | Where-Object TaskName -eq $name) { throw 'Observer task remains' }
        } catch { $failures.Add("observer task ${name}: $_") }
    }
    if ($State.Share) {
        try {
            $share = Get-SmbShare | Where-Object Name -eq $State.Share
            if ($share) { Remove-SmbShare -InputObject $share -Force }
            if (Get-SmbShare | Where-Object Name -eq $State.Share) { throw 'Share remains' }
        } catch { $failures.Add("$($State.Share): $_") }
    }
    if ($State.User) {
        $sid = $State.User.SID
        if ($State.BatchLogon) {
            try {
                Set-FixtureBatchLogon $sid $false
                $State.BatchLogon = $false
            }
            catch { $failures.Add("batch logon right for ${sid}: $_") }
        }
        try {
            if (Get-LocalUser | Where-Object SID -eq $sid) { Remove-LocalUser -SID $sid }
            if (Get-LocalUser | Where-Object SID -eq $sid) { throw "Local account $sid remains" }
        } catch { $failures.Add("local account $($State.User.Name): $_") }
        try {
            $profiles = @{ ClassName = 'Win32_UserProfile'; Filter = "SID='$sid'" }
            Get-CimInstance @profiles | Remove-CimInstance
            if (Get-CimInstance @profiles) { throw "Local profile $sid remains" }
        } catch { $failures.Add("observer profile $($State.User.Name): $_") }
    }
    foreach ($image in $State.Images) {
        try {
            if (!(Test-Path -LiteralPath $image)) { continue }
            if ($image -in $State.Mounts) {
                if ((Get-DiskImage -ImagePath $image).Attached) { Dismount-DiskImage -ImagePath $image }
                if ((Get-DiskImage -ImagePath $image).Attached) { throw 'VHDX remains mounted' }
            }
            Remove-Item -LiteralPath $image -Force
            if (Test-Path -LiteralPath $image) { throw 'VHDX remains on disk' }
        } catch { $failures.Add("${image}: $_") }
    }
    # Modules installed by this run and scratch are owned by the runner.
    foreach ($directory in @($State.SidecarModules, $Work)) {
        if (!$directory -or !(Test-Path -LiteralPath $directory)) { continue }
        # Retain scratch when a VHDX could not be dismounted or deleted.
        if ($directory -eq $Work -and @($State.Images | Where-Object { Test-Path -LiteralPath $_ }).Count) {
            $failures.Add("Work directory retained for fixture cleanup: $Work")
            continue
        }
        try {
            [IO.Directory]::Delete($directory, $true)
            if (Test-Path -LiteralPath $directory) { throw 'Fixture directory remains' }
        } catch { $failures.Add("${directory}: $_") }
    }
    if ($failures.Count) { throw ($failures -join [Environment]::NewLine) }
    'Windows fixtures removed and cleanup verified'
}

function Write-FixtureAgentProfileStatus {
    param($Config, [string] $Name, [string] $Value)
    $path = Join-Path $Config.status_path $Name
    $stage = "$path.$([Guid]::NewGuid().ToString('N')).tmp"
    $file = [IO.File]::Open($stage, 'CreateNew', 'Write', 'None')
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($Value)
        $file.Write($bytes, 0, $bytes.Length)
        $file.Flush($true)
    } finally { $file.Dispose() }
    [IO.File]::Move($stage, $path, $false)
}

function Test-FixtureAgentProfileFolder {
    param([string] $Path)
    if (![IO.Path]::IsPathFullyQualified($Path)) { throw "Unverified AppContainer storage path '$Path'." }
    try {
        if (!([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::Directory)) {
            throw [IO.IOException]::new("AppContainer storage '$Path' exists as a file.")
        }
        $true
    }
    catch {
        if ($_.Exception.GetBaseException() -isnot [IO.FileNotFoundException] -and
            $_.Exception.GetBaseException() -isnot [IO.DirectoryNotFoundException]) { throw }
        $false
    }
}

function Remove-FixtureAgentProfile {
    param($Config)
    if (![AgentFixtureNative]::UserHiveLoaded($Config.sid)) {
        throw "The launch user's registry hive '$($Config.sid)' must be loaded before profile retirement."
    }
    $storageRecord = Join-Path $Config.status_path 'storage'
    $storage = if ([IO.File]::Exists($storageRecord)) { [IO.File]::ReadAllText($storageRecord) }
    $mapping = [AgentFixtureNative]::AgentProfileMappingExists($Config.sid, $Config.package)
    if (!$storage) {
        try { $storage = [AgentFixtureNative]::AppContainerDirectory($Config.package) }
        catch {
            if ($_.Exception.GetBaseException().HResult -ne [int]0x80070002) { throw }
        }
    }
    try { [AgentFixtureNative]::DeleteProfile($Config.profile) }
    catch {
        if ($_.Exception.GetBaseException().HResult -ne [int]0x80070002 -or $mapping -or
            ($storage -and (Test-FixtureAgentProfileFolder $storage))) { throw }
    }
    if (($storage -and (Test-FixtureAgentProfileFolder $storage)) -or
        [AgentFixtureNative]::AgentProfileMappingExists($Config.sid, $Config.package)) {
        throw "AppContainer '$($Config.profile)' still has a storage folder or registry mapping after deletion."
    }
    Write-FixtureAgentProfileStatus $Config 'retired' $Config.package
}

function Invoke-FixtureAgentBroker {
    param($Config)
    $result = $Config.result
    $profileEvidence = Join-Path $result 'agent-profile'
    $cancel = Join-Path $Config.profile_control 'cancel'
    $retire = Join-Path $Config.profile_control 'retire'
    if ([IO.File]::Exists($retire)) {
        if ([IO.File]::ReadAllText((Join-Path $Config.status_path 'created')) -cne $Config.package) {
            throw "No ownership receipt for '$($Config.profile)'."
        }
        if (![IO.File]::Exists((Join-Path $Config.status_path 'retired'))) { Remove-FixtureAgentProfile $Config }
        return
    }
    if ([IO.File]::Exists($cancel)) { return }
    $hive = [AgentFixtureNative]::UserHiveLoaded($Config.sid)
    $classes = [AgentFixtureNative]::UserHiveLoaded("$($Config.sid)_Classes")
    $facts = @(
        "Launch user SID $($Config.sid). User hive loaded before create: $hive. Classes hive loaded: $classes."
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try { "Launch user logon ID $([AgentFixtureNative]::TokenLogonId($identity.AccessToken))." }
        finally { $identity.Dispose() }
        if ($Config['observer_probe_hive']) {
            "User hive mounted in the fixture-loaded observer probe: $($Config.observer_probe_hive)."
        }
    )
    [IO.File]::WriteAllLines($profileEvidence, [string[]]$facts)
    if (!$hive) {
        throw "The launch user's registry hive '$($Config.sid)' must be loaded before profile creation."
    }
    try { $derived = [AgentFixtureNative]::ProfileSid($Config.profile) }
    catch {
        [IO.File]::AppendAllText($profileEvidence, "Profile SID derivation failed. $($_.Exception.Message)`n")
        throw
    }
    if ($derived -cne $Config.package) { throw "Profile '$($Config.profile)' does not derive the recorded package SID." }
    [IO.File]::AppendAllText($profileEvidence, "Profile SID derivation succeeded as $($Config.sid): $derived.`n")
    Write-FixtureAgentProfileStatus $Config 'creating' $Config.package
    try { $package = [AgentFixtureNative]::CreateProfile($Config.profile) }
    catch {
        if ($_.Exception.GetBaseException().HResult -eq [int]0x800700b7) {
            Write-FixtureAgentProfileStatus $Config 'collision' $Config.package
        }
        [IO.File]::AppendAllText($profileEvidence, "CreateAppContainerProfile failed. $($_.Exception.Message)`n")
        throw
    }
    $agentFailure = $null
    try {
        if ($package -cne $Config.package) { throw "CreateAppContainerProfile returned unexpected SID '$package'." }
        Write-FixtureAgentProfileStatus $Config 'created' $package
        [IO.File]::AppendAllText($profileEvidence, "CreateAppContainerProfile succeeded as $($Config.sid): $package.`n")
        $storage = [AgentFixtureNative]::AppContainerDirectory($package)
        Write-FixtureAgentProfileStatus $Config 'storage' $storage
        $folder = Test-FixtureAgentProfileFolder $storage
        $mapping = [AgentFixtureNative]::AgentProfileMappingExists($Config.sid, $package)
        [IO.File]::AppendAllText($profileEvidence, "Profile storage folder exists: $folder. Registry mapping exists: $mapping. Folder '$storage'.`n")
        if (!$folder) { throw "AppContainer storage folder '$storage' is absent." }
        Write-FixtureMarker (Join-Path $result 'ready') $package
        $loaderLog = if ($Config['loader_snaps']) { Join-Path $result 'agent-loader' }
        if ($Config['startup_trial']) {
            if ($Config.startup_trial -cnotin @('Controller', 'NoJobController')) {
                $null = Wait-FixtureMarker (Join-Path $Config.profile_control 'launch') 20 $cancel
            }
        } else {
            $lines = (Wait-FixtureMarker (Join-Path $Config.control 'request') 120 $cancel).Split("`n")
            if ($lines.Count -ne 3 -or $lines[1] -cnotmatch '^[a-f0-9]{64}/[a-f0-9]{64}$') {
                throw 'Malformed isolated probe request.'
            }
            if (![uint16]::Parse($lines[2])) { throw 'Expected a nonzero sentinel port.' }
        }
        $hive = [AgentFixtureNative]::UserHiveLoaded($Config.sid)
        [IO.File]::AppendAllText($profileEvidence, "User hive mounted at worker launch: $hive.`n")
        if (!$hive) { throw "The launch user's registry hive '$($Config.sid)' is no longer loaded." }
        if ($Config['startup_trial']) {
            $agentProof = [AgentFixtureNative]::RunAgentStartup($Config.image, $Config.view, $package, $Config.owner,
                [string[]]$Config.libraries, $cancel, $loaderLog, $Config.startup_trial)
        } else {
            $agentProof = [AgentFixtureNative]::RunAgent($Config.image, $Config.view, $package, $lines[1], $lines[2],
                [uint64]::Parse($lines[0]), (Join-Path $Config.control 'lease'), $Config.owner, $Config.creator,
                [string[]]$Config.libraries, $cancel, $loaderLog, $Config.agent_container, $Config.receipt_pipe)
        }
        # Retain access evidence even if profile retirement fails.
        Write-FixtureMarker (Join-Path $result 'agent-access') $agentProof
    } catch {
        $agentFailure = $_
        if ($Config['receipt_pipe']) {
            # Wake the launcher and keep the original open results even if profile retirement fails.
            try { Write-FixtureMarker (Join-Path $result 'error') $agentFailure.Exception.Message }
            catch { [IO.File]::AppendAllText($profileEvidence, "Publishing receipt failure failed. $_`n") }
        }
        throw
    } finally {
        try {
            Remove-FixtureAgentProfile $Config
            [IO.File]::AppendAllText($profileEvidence, "Owned AppContainer profile retired.`n")
        } catch {
            if ($agentFailure) {
                throw "Worker failure: $($agentFailure.Exception.Message)`nProfile cleanup failure: $($_.Exception.Message)"
            }
            throw
        }
    }
    Write-FixtureMarker (Join-Path $result 'done') '0'
}
