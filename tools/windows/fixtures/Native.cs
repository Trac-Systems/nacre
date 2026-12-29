using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

public static class AgentFixturePaths
{
    public const int FixtureVersion = 18;
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetShortPathName(string path, StringBuilder alias, uint capacity);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool GetDiskFreeSpaceExW(string path, out ulong available,
        out ulong total, out ulong free);

    public static ulong CheckBuildSpace(string path, ulong required)
    {
        var (available, _) = DiskSpace(path);
        RequireBuildSpace(path, available, required);
        return available;
    }

    public static void CheckAgentSpace(string path, ulong required)
    {
        var (available, _) = DiskSpace(path);
        if (available < required)
            throw new IOException($"Stage agent view at '{path}' needs {required} bytes, with {available} available " +
                "(Win32 112).", unchecked((int)0x80070070));
    }

    internal static (ulong Caller, ulong Physical) DiskSpace(string directory)
    {
        string path = Path.EndsInDirectorySeparator(directory) ? directory : directory + Path.DirectorySeparatorChar;
        if (!GetDiskFreeSpaceExW(path, out ulong caller, out _, out ulong physical))
        {
            int code = Marshal.GetLastWin32Error();
            throw new Win32Exception(code, $"GetDiskFreeSpaceExW for '{directory}' failed with Win32 {code}.");
        }
        return (caller, physical);
    }

    private static void RequireBuildSpace(string path, ulong available, ulong required)
    {
        if (available < required)
            throw new IOException($"Cargo build in '{path}' needs {required:N0} free bytes before it starts. " +
                $"Only {available:N0} are available (Win32 112). Free space or use -BuildDirectory on a roomier volume.",
                unchecked((int)0x80070070)); // HRESULT_FROM_WIN32(ERROR_DISK_FULL)
    }

    public static string Short(string path)
    {
        uint needed = GetShortPathName(path, null, 0);
        if (needed == 0) throw ShortPathError(path);
        var result = new StringBuilder(checked((int)needed));
        uint length = GetShortPathName(path, result, needed);
        if (length == 0) throw ShortPathError(path);
        if (length >= needed) throw new IOException($"GetShortPathName for '{path}' returned {length} for a buffer of {needed}.");
        return result.ToString();
    }

    private static Win32Exception ShortPathError(string path)
    {
        int code = Marshal.GetLastWin32Error();
        return new Win32Exception(code, $"GetShortPathName for '{path}' failed with Win32 {code}.");
    }

    public static void Fill(string root, string path, long unit)
    {
        var drive = new DriveInfo(root);
        // NTFS can return a few units after the file closes. Top up until the
        // volume stays full.
        for (int pass = 0; pass < 8; pass++)
        {
            FillOnce(drive, path, unit);
            System.Threading.Thread.Sleep(500);
            if (drive.TotalFreeSpace < unit) return;
        }
        throw new IOException($"The fixture volume keeps {drive.TotalFreeSpace} free bytes.");
    }

    private static void FillOnce(DriveInfo drive, string path, long unit)
    {
        using var file = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.None);
        byte[] block = new byte[Math.Max(unit, 1024 * 1024)];
        long initial = drive.TotalFreeSpace;
        // Bound by the initial supply. Each successful iteration writes at
        // least one allocation unit unless an independent writer took it.
        for (long attempt = 0; attempt <= initial / unit; attempt++)
        {
            long room = drive.TotalFreeSpace;
            if (room < unit) return;
            int request = (int)Math.Min(block.Length, room / unit * unit);
            try
            {
                file.Write(block, 0, request);
                file.Flush(true);
            }
            catch (IOException error) when ((error.HResult & 0xffff) == 112 && drive.TotalFreeSpace < unit)
            {
                return;
            }
        }
        throw new IOException("The fixture volume did not reach zero free allocation units.");
    }
}

public static class AgentFixtureNative
{
    private const uint KillOnClose = 0x2000;
    private const uint SilentBreakaway = 0x1000;
    private const uint LimitActiveProcess = 0x8;
    private const uint WorkerProcessLimit = 1;
    private const int JobExtendedLimits = 9;
    private const uint StartSuspended = 4;
    private const uint DetachedProcess = 8;
    private const uint ExtendedStartup = 0x00080000;
    private const uint UnicodeEnvironment = 0x400;
    private const uint NoWindow = 0x08000000;
    private const uint UseStandardHandles = 0x100;
    private const int HandleList = 0x00020002;
    private const int SecurityCapabilities = 0x00020009;
    private const int AllApplicationPackagesPolicy = 0x0002000f;
    private const int JobList = 0x0002000d;
    private const int ChildProcessPolicy = 0x0002000e;
    private const uint ChildProcessRestricted = 0x1;
    private const int ProcessChildProcessPolicy = 13;
    private const int TokenUser = 1;
    private const int TokenIsAppContainer = 29;
    private const int TokenCapabilities = 30;
    private const int TokenAppContainerSid = 31;
    private const int TokenSecurityAttributes = 39;
    private const int TokenIsLessPrivilegedAppContainer = 46;
    private const uint GroupEnabled = 0x4, GroupUseForDenyOnly = 0x10;
    private const string RegistryReadSid = "S-1-15-3-1024-1065365936-1281604716-3511738428-1654721687-432734479-3232135806-4053264122-3456934681";
    private const string LpacComSid = "S-1-15-3-1024-2405443489-874036122-4286035555-1823921565-1746547431-2453885448-3625952902-991631256";

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Length;
        public IntPtr Descriptor;
        public int Inherit;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Capabilities
    {
        public IntPtr Sid, Groups;
        public uint Count;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SidAndAttributes
    {
        public IntPtr Sid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Startup
    {
        public int Size;
        public IntPtr Reserved, Desktop, Title;
        public uint X, Y, XSize, YSize, XCount, YCount, Fill, Flags;
        public ushort Show, ReservedSize;
        public IntPtr ReservedBytes, Input, Output, Error, Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInfo
    {
        public IntPtr Process, Thread;
        public uint ProcessId, ThreadId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BasicLimit
    {
        public long ProcessTime, JobTime;
        public uint Flags;
        public UIntPtr MinWorkingSet, MaxWorkingSet;
        public uint ActiveLimit;
        public UIntPtr Affinity;
        public uint PriorityClass, SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IoCounters
    {
        public ulong ReadOperations, WriteOperations, OtherOperations, ReadBytes, WriteBytes, OtherBytes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ExtendedLimit
    {
        public BasicLimit Limit;
        public IoCounters Io;
        public UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Accounting
    {
        public long User, Kernel, PeriodUser, PeriodKernel;
        public uint Faults, Total, Active, Terminated;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeFileHandle CreateJobObjectW(IntPtr attributes, IntPtr name);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(SafeFileHandle job, int type,
        ref ExtendedLimit limit, int size);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool QueryInformationJobObject(SafeFileHandle job, int type,
        out Accounting value, int size, IntPtr length);
    [DllImport("kernel32.dll", EntryPoint = "QueryInformationJobObject", SetLastError = true)]
    private static extern bool QueryJobLimits(SafeFileHandle job, int type,
        out ExtendedLimit value, int size, IntPtr length);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool IsProcessInJob(SafeFileHandle process, SafeFileHandle job, out bool member);
    [DllImport("kernel32.dll", EntryPoint = "IsProcessInJob", SetLastError = true)]
    private static extern bool IsInJob(IntPtr process, IntPtr job, out bool member);
    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    public static bool CurrentProcessInJob()
    {
        Check(IsInJob(GetCurrentProcess(), IntPtr.Zero, out var member), "Read controller job membership");
        return member;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateJobObject(SafeFileHandle job, uint exitCode);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(SafeFileHandle job, SafeFileHandle process);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, uint share,
        ref SecurityAttributes attributes, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool InitializeProcThreadAttributeList(IntPtr list, int count,
        uint flags, ref UIntPtr size);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attribute,
        IntPtr value, UIntPtr size, IntPtr previous, IntPtr returnedSize);
    [DllImport("kernel32.dll")]
    private static extern void DeleteProcThreadAttributeList(IntPtr list);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool CreateProcessW(string image, StringBuilder command, IntPtr processAttributes,
        IntPtr threadAttributes, bool inherit, uint flags, IntPtr environment, string directory,
        ref Startup startup, out ProcessInfo process);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint ResumeThread(SafeFileHandle thread);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateProcess(SafeFileHandle process, uint code);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeProcess(SafeFileHandle process, out uint exitCode);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessMitigationPolicy(SafeFileHandle process, int policy, out uint flags, UIntPtr size);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(SafeFileHandle handle, uint timeout);
    [DllImport("kernel32.dll")]
    public static extern ulong GetTickCount64();
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern uint GetSystemWindowsDirectoryW(StringBuilder path, uint size);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(SafeFileHandle process, uint access, out SafeAccessTokenHandle token);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeFileHandle OpenProcess(uint access, bool inherit, int pid);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(SafeAccessTokenHandle token, int type,
        IntPtr buffer, int length, out int required);
    [DllImport("advapi32.dll", EntryPoint = "GetTokenInformation", SetLastError = true)]
    private static extern bool GetTokenDword(SafeAccessTokenHandle token, int type,
        out uint value, int length, out int required);
    [DllImport("userenv.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int CreateAppContainerProfile(string name, string display, string description,
        IntPtr groups, uint count, out IntPtr sid);
    [DllImport("userenv.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int DeriveAppContainerSidFromAppContainerName(string name, out IntPtr sid);
    [DllImport("userenv.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int DeleteAppContainerProfile(string name);
    [DllImport("userenv.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int GetAppContainerFolderPath(string sid, out IntPtr path);
    [DllImport("advapi32.dll")]
    private static extern IntPtr FreeSid(IntPtr sid);

    private static void CheckProfile(int status, string operation, string profile)
    {
        if (status != 0)
            throw new COMException($"{operation} for '{profile}' failed with HRESULT 0x{status:X8}.", status);
    }

    public static string CreateProfile(string name)
    {
        int status = CreateAppContainerProfile(name, name, "Nacre fixture process", IntPtr.Zero, 0, out var sid);
        CheckProfile(status, "CreateAppContainerProfile", name);
        try { return new SecurityIdentifier(sid).Value; }
        finally { FreeSid(sid); }
    }

    public static void DeleteProfile(string name) => CheckProfile(DeleteAppContainerProfile(name), "DeleteAppContainerProfile", name);

    public static string ProfileSid(string name)
    {
        CheckProfile(DeriveAppContainerSidFromAppContainerName(name, out var sid),
            "DeriveAppContainerSidFromAppContainerName", name);
        try { return new SecurityIdentifier(sid).Value; }
        finally { FreeSid(sid); }
    }

    public static bool UserHiveLoaded(string sid)
    {
        using var users = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Default);
        return users.GetSubKeyNames().Contains(sid, StringComparer.OrdinalIgnoreCase);
    }

    public static bool AgentProfileMappingExists(string sid, string package)
    {
        using var users = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Default);
        using var mapping = users.OpenSubKey(sid + @"_Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings\" + package);
        return mapping != null;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ProfileInfo
    {
        public int Size, Flags;
        public string UserName, ProfilePath, DefaultPath, ServerName, PolicyPath;
        public IntPtr Handle;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool LogonUserW(string user, string domain, IntPtr password, int logonType, int provider,
        out SafeAccessTokenHandle token);
    [DllImport("userenv.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool LoadUserProfileW(SafeAccessTokenHandle token, ref ProfileInfo profile);
    [DllImport("userenv.dll", SetLastError = true)]
    private static extern bool UnloadUserProfile(SafeAccessTokenHandle token, IntPtr profile);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool CreateProcessWithTokenW(SafeAccessTokenHandle token, uint logonFlags,
        string image, StringBuilder command, uint flags, IntPtr environment, string directory,
        ref Startup startup, out ProcessInfo process);

    public sealed class ObserverProfile : IDisposable
    {
        private readonly SafeAccessTokenHandle token;
        private readonly string sid;
        private IntPtr profile;
        private SafeFileHandle job;
        private SafeFileHandle observer;
        private bool joblessWorker;

        public bool? ObserverInJobBeforeAssignment { get; private set; }

        internal ObserverProfile(SafeAccessTokenHandle token, string user, string sid)
        {
            const int noUi = 1;
            this.token = token;
            this.sid = sid;
            var info = new ProfileInfo { Size = Marshal.SizeOf<ProfileInfo>(), Flags = noUi, UserName = user };
            Check(LoadUserProfileW(token, ref info), "LoadUserProfileW for the fixture observer");
            profile = info.Handle;
        }

        public void Start(string image, string configuration, string failure, string directory, string trial)
        {
            if (profile == IntPtr.Zero || observer != null)
                throw new InvalidOperationException("The observer requires an open profile and no active launch.");
            joblessWorker = !string.IsNullOrEmpty(trial) && !AgentStartupSettings(trial).Job;
            var command = new StringBuilder($"\"{image}\" -NoLogo -NoProfile -NonInteractive " +
                $"-ExecutionPolicy RemoteSigned -File \"{Path.Combine(Path.GetDirectoryName(configuration), "observer.ps1")}\" " +
                $"-Configuration \"{configuration}\" -FailurePath \"{failure}\"");
            // A desktop name without a window station uses the batch logon's station.
            IntPtr desktop = Marshal.StringToHGlobalUni("Default");
            try
            {
                var startup = new Startup {
                    Size = Marshal.OffsetOf<Startup>(nameof(Startup.Attributes)).ToInt32(), Desktop = desktop
                };
                job = CreateJobObjectW(IntPtr.Zero, IntPtr.Zero);
                // Preserve startup controls that measure a worker without any fixture job.
                ConfigureWorkerJob(job, 0, joblessWorker ? SilentBreakaway : 0);
                // This lease already owns the profile reference. The process launch must not load it again.
                Check(CreateProcessWithTokenW(token, 0, image, command, StartSuspended | NoWindow,
                    IntPtr.Zero, directory, ref startup, out var process), "Create suspended fixture observer");
                observer = new SafeFileHandle(process.Process, true);
                using var thread = new SafeFileHandle(process.Thread, true);
                if (joblessWorker)
                {
                    Check(IsInJob(process.Process, IntPtr.Zero, out var inJob), "Read observer job membership before fixture assignment");
                    ObserverInJobBeforeAssignment = inJob;
                }
                Check(AssignProcessToJobObject(job, observer), "Assign suspended fixture observer to its job");
                Check(ResumeThread(thread) != uint.MaxValue, "Resume fixture observer");
            }
            finally { Marshal.FreeHGlobal(desktop); }
        }

        public bool IsRunning => observer != null && !HasExited(0);

        private bool HasExited(uint waitMs)
        {
            uint wait = WaitForSingleObject(observer, waitMs);
            if (wait == 258) return false;
            Check(wait == 0, "Wait for fixture observer exit");
            return true;
        }

        public void Close(uint graceMs)
        {
            if (profile == IntPtr.Zero) return;
            if (observer != null)
            {
                // Allow the broker to retire its AppContainer, then drain the whole observer job.
                HasExited(graceMs);
                if (Active(job) != 0) Check(TerminateJobObject(job, 1), "Terminate fixture observer job");
                else if (!HasExited(0)) Check(TerminateProcess(observer, 1), "Terminate suspended fixture observer");
                var clock = Stopwatch.StartNew();
                if (!HasExited(5000)) throw new TimeoutException("Fixture observer did not exit after termination.");
                while (Active(job) != 0)
                {
                    if (clock.ElapsedMilliseconds >= 5000)
                        throw new TimeoutException("Fixture observer job did not drain after termination.");
                    Thread.Sleep(10);
                }
                observer.Dispose();
                observer = null;
            }
            job?.Dispose();
            job = null;
            if (joblessWorker && ObserverProcesses(sid, out _).Length != 0)
                throw new InvalidOperationException($"Observer '{sid}' still has a process from the jobless startup trial.");
            // UnloadUserProfile takes ownership of the registry handle. Report any failure
            // so Remove can retain the profile journal for a later sweep.
            try { Check(UnloadUserProfile(token, profile), "UnloadUserProfile for the fixture observer"); }
            finally
            {
                profile = IntPtr.Zero;
                token.Dispose();
            }
        }

        public void Dispose()
        {
            Close(0);
        }
    }

    public static ObserverProfile LoadObserverProfile(string user, string sid, SecureString password)
    {
        const int logonBatch = 4, providerDefault = 0;
        IntPtr secret = Marshal.SecureStringToGlobalAllocUnicode(password);
        SafeAccessTokenHandle token = null;
        try { Check(LogonUserW(user, ".", secret, logonBatch, providerDefault, out token), "LogonUserW for the fixture observer"); }
        catch { token?.Dispose(); throw; }
        finally { Marshal.ZeroFreeGlobalAllocUnicode(secret); }

        try
        {
            if (TokenSid(token, TokenUser).Value != sid)
                throw new InvalidOperationException("The profile token belongs to a different user.");
            return new ObserverProfile(token, user, sid);
        }
        catch
        {
            token.Dispose();
            throw;
        }
    }

    private static void Check(bool success, string operation)
    {
        if (!success)
        {
            int code = Marshal.GetLastWin32Error();
            throw new Win32Exception(code, $"{operation} failed with Win32 {code}.");
        }
    }

    private static SafeFileHandle StandardHandle(uint access)
    {
        var attributes = new SecurityAttributes { Length = Marshal.SizeOf<SecurityAttributes>(), Inherit = 1 };
        var handle = CreateFileW("NUL", access, 3, ref attributes, 3, 0, IntPtr.Zero);
        Check(!handle.IsInvalid, "Open NUL");
        return handle;
    }

    private sealed class Attributes : IDisposable
    {
        public IntPtr List;
        private readonly System.Collections.Generic.List<GCHandle> values = new();

        public Attributes(int count)
        {
            UIntPtr size = UIntPtr.Zero;
            InitializeProcThreadAttributeList(IntPtr.Zero, count, 0, ref size);
            Check(size != UIntPtr.Zero, "Measure process attribute list");
            List = Marshal.AllocHGlobal(checked((int)size.ToUInt64()));
            if (!InitializeProcThreadAttributeList(List, count, 0, ref size))
            {
                int error = Marshal.GetLastWin32Error();
                Marshal.FreeHGlobal(List);
                throw new Win32Exception(error, $"InitializeProcThreadAttributeList for {count} attributes failed with Win32 {error}.");
            }
        }

        public IntPtr Pin<T>(T[] value) where T : struct
        {
            var pinned = GCHandle.Alloc(value, GCHandleType.Pinned);
            values.Add(pinned);
            return pinned.AddrOfPinnedObject();
        }

        public IntPtr PinSid(SecurityIdentifier sid)
        {
            var bytes = new byte[sid.BinaryLength];
            sid.GetBinaryForm(bytes, 0);
            return Pin(bytes);
        }

        public void Add<T>(int key, params T[] value) where T : struct
        {
            Check(UpdateProcThreadAttribute(List, 0, new IntPtr(key), Pin(value),
                (UIntPtr)checked(Marshal.SizeOf<T>() * value.Length), IntPtr.Zero, IntPtr.Zero),
                $"Set process attribute 0x{key:x}");
        }

        public void Dispose()
        {
            DeleteProcThreadAttributeList(List);
            foreach (var value in values) value.Free();
            Marshal.FreeHGlobal(List);
        }
    }

    private static uint TokenFlag(SafeAccessTokenHandle token, int type)
    {
        if (!GetTokenDword(token, type, out uint value, sizeof(uint), out int size))
        {
            int error = Marshal.GetLastWin32Error();
            // Some Windows builds refuse class 46 even with a DWORD buffer.
            if (type == TokenIsLessPrivilegedAppContainer && error is 1 or 50 or 87 or 120)
                return ReadTokenData(token, TokenSecurityAttributes, HasLpacAttribute) ? 1u : 0u;
            throw new Win32Exception(error, $"Read token flag {type} failed with Win32 {error}.");
        }
        // Most flag classes return a DWORD; some builds return a 1-byte BOOLEAN for
        // TokenHasRestrictions (21). Accept 1..4 bytes and use only the bytes written.
        if (size < 1 || size > sizeof(uint))
            throw new InvalidDataException($"Token flag {type} returned {size} bytes instead of 1 to 4.");
        if (size < sizeof(uint)) value &= (1u << (8 * size)) - 1;
        return value;
    }

    private static T ReadTokenData<T>(SafeAccessTokenHandle token, int type, Func<IntPtr, int, T> read)
    {
        bool success = GetTokenInformation(token, type, IntPtr.Zero, 0, out int size);
        int error = Marshal.GetLastWin32Error();
        if (success || error != 122 || size <= 0)
            throw new Win32Exception(error, $"Measure token information {type} failed with Win32 {error}.");
        IntPtr buffer = Marshal.AllocHGlobal(size);
        try
        {
            Check(GetTokenInformation(token, type, buffer, size, out int length), $"Read token information {type}");
            if (length <= 0 || length > size)
                throw new InvalidDataException($"Invalid size for token information {type}.");
            return read(buffer, length);
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    private static bool InTokenBuffer(IntPtr buffer, int size, IntPtr field, long length)
    {
        long offset = field.ToInt64() - buffer.ToInt64();
        return offset >= 0 && length >= 0 && offset <= size - length;
    }

    private static SecurityIdentifier TokenSid(SafeAccessTokenHandle token, int type) =>
        ReadTokenData(token, type, (buffer, size) =>
        {
            if (size < IntPtr.Size) throw new InvalidDataException($"Missing SID in token information {type}.");
            IntPtr sid = Marshal.ReadIntPtr(buffer);
            return ReadTokenSid(buffer, size, sid, type);
        });

    private static SecurityIdentifier ReadTokenSid(IntPtr buffer, int size, IntPtr sid, int type)
    {
        const int sidHeader = 8; // revision, subauthority count and identifier authority
        if (!InTokenBuffer(buffer, size, sid, sidHeader) ||
            !InTokenBuffer(buffer, size, sid, sidHeader + sizeof(uint) * Marshal.ReadByte(sid, 1)))
            throw new InvalidDataException($"Invalid SID in token information {type}.");
        return new SecurityIdentifier(sid);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LsaString { public ushort Length, MaximumLength; public IntPtr Buffer; }

    // Prefix of SECURITY_LOGON_SESSION_DATA through Sid. The remaining fields
    // are unnecessary to match the observer or correlate its process tokens.
    [StructLayout(LayoutKind.Sequential)]
    private struct LogonSessionData
    {
        public uint Size;
        public Luid LogonId;
        public LsaString User, Domain, AuthenticationPackage;
        public uint LogonType, Session;
        public IntPtr Sid;
    }

    [DllImport("secur32.dll")]
    private static extern int LsaEnumerateLogonSessions(out uint count, out IntPtr sessions);
    [DllImport("secur32.dll")]
    private static extern int LsaGetLogonSessionData(ref Luid id, out IntPtr data);
    [DllImport("secur32.dll")]
    private static extern int LsaFreeReturnBuffer(IntPtr buffer);

    private static string LogonId(Luid id) => $"0x{unchecked((uint)id.High):X8}{id.Low:X8}";

    public static string TokenLogonId(SafeAccessTokenHandle token)
    {
        const int statistics = 10;
        // TOKEN_STATISTICS starts with TokenId, then AuthenticationId.
        int stride = Marshal.SizeOf<Luid>();
        return ReadTokenData(token, statistics, (buffer, size) =>
        {
            if (size < 2 * stride) throw new InvalidDataException("Missing token authentication ID.");
            return LogonId(Marshal.PtrToStructure<Luid>(buffer + stride));
        });
    }

    public static object[] ObserverLogonSessions(string sid, out int unreadable)
    {
        var observer = new SecurityIdentifier(sid);
        var matches = new List<object>();
        unreadable = 0;
        int status = LsaEnumerateLogonSessions(out uint count, out IntPtr sessions);
        if (status != 0) throw new IOException($"LsaEnumerateLogonSessions failed with NTSTATUS 0x{status:X8}.");
        try
        {
            int stride = Marshal.SizeOf<Luid>();
            for (uint i = 0; i < count; i++)
            {
                var id = Marshal.PtrToStructure<Luid>(sessions + checked((int)(i * (long)stride)));
                status = LsaGetLogonSessionData(ref id, out IntPtr data);
                try
                {
                    if (status != 0) { unreadable++; continue; }
                    // Special logons such as LocalSystem can have no data.
                    if (data == IntPtr.Zero) continue;
                    if ((uint)Marshal.ReadInt32(data) < Marshal.SizeOf<LogonSessionData>()) { unreadable++; continue; }
                    var session = Marshal.PtrToStructure<LogonSessionData>(data);
                    if (session.Sid != IntPtr.Zero && new SecurityIdentifier(session.Sid) == observer)
                        matches.Add(new { logon_id = LogonId(id), logon_type = session.LogonType, session = session.Session });
                }
                finally { if (status == 0 && data != IntPtr.Zero) LsaFreeReturnBuffer(data); }
            }
        }
        finally { if (sessions != IntPtr.Zero) LsaFreeReturnBuffer(sessions); }
        return matches.ToArray();
    }

    public static object[] ObserverProcesses(string sid, out int unreadable)
    {
        const uint queryProcess = 0x1000, queryToken = 0x8;
        var observer = new SecurityIdentifier(sid);
        var matches = new List<object>();
        unreadable = 0;
        var processes = Process.GetProcesses();
        try
        {
            foreach (var process in processes)
            {
                using var handle = OpenProcess(queryProcess, false, process.Id);
                if (handle.IsInvalid) { unreadable++; continue; }
                bool opened = OpenProcessToken(handle, queryToken, out var token);
                using (token)
                {
                    if (!opened) { unreadable++; continue; }
                    try
                    {
                        if (TokenSid(token, TokenUser) == observer)
                        {
                            string name;
                            try { name = process.ProcessName; }
                            catch (InvalidOperationException) { name = null; }
                            catch (Win32Exception) { name = null; }
                            matches.Add(new { pid = process.Id, name, logon_id = TokenLogonId(token) });
                        }
                    }
                    catch (Win32Exception) { unreadable++; } // A process can exit during the scan.
                }
            }
        }
        finally { foreach (var process in processes) process.Dispose(); }
        return matches.ToArray();
    }

    private static (bool Lpac, string[] Sids) AgentTokenConfiguration(string mode) => mode switch
    {
        "AppContainer" => (false, Array.Empty<string>()),
        "Lpac" => (true, Array.Empty<string>()),
        "LpacRegistryRead" => (true, new[] { RegistryReadSid }),
        "LpacRegistryReadCom" => (true, new[] { RegistryReadSid, LpacComSid }),
        _ => throw new ArgumentOutOfRangeException(nameof(mode), mode, "Unknown agent token configuration.")
    };

    private static bool HasExpectedCapabilities(IntPtr buffer, int size, SecurityIdentifier[] expected)
    {
        // TOKEN_GROUPS starts with a DWORD count, then an aligned SID_AND_ATTRIBUTES array.
        if (size < sizeof(uint) || Marshal.ReadInt32(buffer) != expected.Length) return false;
        if (expected.Length == 0) return true;
        int stride = Marshal.SizeOf<SidAndAttributes>();
        IntPtr groups = buffer + IntPtr.Size;
        if (!InTokenBuffer(buffer, size, groups, (long)expected.Length * stride)) return false;
        var remaining = new HashSet<SecurityIdentifier>(expected);
        for (int i = 0; i < expected.Length; i++)
        {
            var group = Marshal.PtrToStructure<SidAndAttributes>(groups + i * stride);
            if ((group.Attributes & (GroupEnabled | GroupUseForDenyOnly)) != GroupEnabled ||
                !remaining.Remove(ReadTokenSid(buffer, size, group.Sid, TokenCapabilities))) return false;
        }
        return remaining.Count == 0;
    }

    // TOKEN_SECURITY_ATTRIBUTES_INFORMATION and TOKEN_SECURITY_ATTRIBUTE_V1 use
    // counted UTF-16 names and pointers into the returned token buffer.
    [StructLayout(LayoutKind.Sequential)]
    private struct TokenAttributes
    {
        public ushort Version, Reserved;
        public uint Count;
        public IntPtr Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenAttribute
    {
        public ushort NameLength, NameCapacity;
        public IntPtr Name;
        public ushort Type, Reserved;
        public uint Flags, ValueCount;
        public IntPtr Values;
    }

    private static bool HasLpacAttribute(IntPtr buffer, int size)
    {
        if (size < Marshal.SizeOf<TokenAttributes>()) return false;
        var attributes = Marshal.PtrToStructure<TokenAttributes>(buffer);
        int stride = Marshal.SizeOf<TokenAttribute>();
        if (attributes.Version != 1 || attributes.Count == 0 ||
            !InTokenBuffer(buffer, size, attributes.Attributes, (long)attributes.Count * stride)) return false;
        const string name = "WIN://NOALLAPPPKG";
        const ushort uint64Type = 2;
        const uint inactiveFlags = 0x1c; // deny only, disabled by default, disabled
        for (int i = 0; i < attributes.Count; i++)
        {
            var attribute = Marshal.PtrToStructure<TokenAttribute>(attributes.Attributes + i * stride);
            if (attribute.NameLength != name.Length * sizeof(char) || attribute.NameCapacity < attribute.NameLength ||
                !InTokenBuffer(buffer, size, attribute.Name, attribute.NameLength) ||
                Marshal.PtrToStringUni(attribute.Name, name.Length) != name) continue;
            return attribute.Type == uint64Type && attribute.ValueCount == 1 && (attribute.Flags & inactiveFlags) == 0 &&
                InTokenBuffer(buffer, size, attribute.Values, sizeof(ulong)) && Marshal.ReadInt64(attribute.Values) == 1;
        }
        return false;
    }

    private static string VerifyTokenAndImageAccess(SafeFileHandle process, SecurityIdentifier package,
        string image, string view, string[] libraries, string mode, bool appContainer, bool lpac, SecurityIdentifier[] capabilities)
    {
        const uint queryAndDuplicate = 0x0008 | 0x0002;
        Check(OpenProcessToken(process, queryAndDuplicate, out var token), "Open suspended worker token");
        using (token)
        using (var caller = WindowsIdentity.GetCurrent())
        {
            if (TokenSid(token, TokenUser) != caller.User ||
                TokenFlag(token, TokenIsAppContainer) != (appContainer ? 1u : 0u) ||
                (appContainer && ((TokenFlag(token, TokenIsLessPrivilegedAppContainer) != 0) != lpac ||
                    TokenSid(token, TokenAppContainerSid) != package ||
                    !ReadTokenData(token, TokenCapabilities, (buffer, size) => HasExpectedCapabilities(buffer, size, capabilities)))))
                throw new InvalidOperationException($"The suspended worker lacks the expected {mode} token.");

            // Exercise NTFS access with both halves of the verified token while
            // the loader and the worker are still suspended.
            return WithThreadImpersonation(token, () =>
            {
                const uint traverse = 0x20, list = 0x1, readAttributes = 0x80, addFile = 0x2;
                const uint readExecute = 0x80000000 | 0x20000000, genericRead = 0x80000000;
                string root = Path.GetPathRoot(view);
                var opened = new List<string>();
                try
                {
                    opened.Add(CheckAgentOpen(@"\\.\" + root.TrimEnd('\\'), false, 0, "volume device query", package));
                }
                catch (Win32Exception error)
                {
                    // Windows can restrict direct volume handles to administrators.
                    // The filesystem opens below must still succeed.
                    opened.Add(error.Message);
                }
                try
                {
                    opened.Add(CheckRootTraverse(root, package));
                    opened.Add(CheckAgentOpen(view, true, traverse, "view traverse", package));
                    opened.Add(CheckAgentOpen(view, true, list | readAttributes, "view list and attributes", package));
                    opened.Add(CheckAgentOpen(view, true, readExecute, "view read and execute", package));
                    opened.Add(CheckAgentOpen(image, false, readExecute, "image read and execute", package));
                    foreach (string library in libraries)
                        opened.Add(CheckAgentOpen(Path.Combine(view, library), false, readExecute, "DLL read and execute", package));
                    string input = Path.Combine(view, "input", "token");
                    opened.Add(CheckAgentOpen(input, false, genericRead, "input read", package));
                    opened.Add(CheckAgentOpen(input, false, 0x2, "input write", package, expectDenied: true));
                    opened.Add(CheckAgentOpen(input, false, 0x20, "input execute", package, expectDenied: true));
                    string output = Path.Combine(view, "output");
                    opened.Add(CheckAgentOpen(output, true, addFile, "output add file", package));
                    opened.Add(CheckAgentOpen(output, true, 0x40, "output delete child", package, expectDenied: true));
                }
                catch (Win32Exception error)
                {
                    throw new Win32Exception(error.NativeErrorCode, error.Message + "\n" + string.Join(Environment.NewLine, opened));
                }
                return string.Join(Environment.NewLine, opened);
            });
        }
    }

    private static string CheckAgentOpen(string path, bool directory, uint access, string operation,
        SecurityIdentifier package, bool expectDenied = false)
    {
        const uint shareReadWriteDelete = 7, openExisting = 3;
        const uint backupSemantics = 0x02000000; // required to open a directory
        var attributes = new SecurityAttributes { Length = Marshal.SizeOf<SecurityAttributes>() };
        string description = $"CreateFileW '{path}' for {operation}, mask 0x{access:X8}, package SID {package}";
        using var handle = CreateFileW(path, access, shareReadWriteDelete, ref attributes, openExisting,
            directory ? backupSemantics : 0, IntPtr.Zero);
        if (handle.IsInvalid)
        {
            int error = Marshal.GetLastWin32Error();
            if (expectDenied && error == 5) return $"{description}: expected denial (Win32 5).";
            throw new Win32Exception(error, $"{description} failed with Win32 {error}.");
        }
        if (expectDenied) throw new UnauthorizedAccessException($"{description} unexpectedly succeeded.");
        return $"{description}: Win32 0.";
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ObjectAttributes
    {
        public int Length;
        public IntPtr Root, Name;
        public uint Flags;
        public IntPtr Security, Quality;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UnicodeString
    {
        public ushort Length, MaximumLength;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IoStatusBlock { public IntPtr Status, Information; }

    [DllImport("ntdll.dll")]
    private static extern int NtOpenFile(out SafeFileHandle handle, uint access, ref ObjectAttributes attributes,
        out IoStatusBlock statusBlock, uint share, uint options);

    [DllImport("ntdll.dll")]
    private static extern uint RtlNtStatusToDosError(int status);

    private static string CheckRootTraverse(string root, SecurityIdentifier package)
    {
        // Win32 synchronous opens can add SYNCHRONIZE to the requested mask.
        // The ACL on the root intentionally permits FILE_TRAVERSE alone.
        using var handle = OpenAgentPath(root, 0x20, 7, 1, $"for ancestor traverse, mask 0x00000020, package SID {package}");
        return $"NtOpenFile '{root}' for ancestor traverse, mask 0x00000020, package SID {package}: Win32 0.";
    }

    private static SafeFileHandle OpenAgentPath(string path, uint access, uint share, uint options, string operation)
    {
        string nativePath = @"\??\" + path;
        IntPtr text = Marshal.StringToHGlobalUni(nativePath);
        IntPtr name = IntPtr.Zero;
        try
        {
            name = Marshal.AllocHGlobal(Marshal.SizeOf<UnicodeString>());
            Marshal.StructureToPtr(new UnicodeString { Buffer = text, Length = checked((ushort)(nativePath.Length * 2)),
                MaximumLength = checked((ushort)((nativePath.Length + 1) * 2)) }, name, false);
            var attributes = new ObjectAttributes { Length = Marshal.SizeOf<ObjectAttributes>(), Name = name, Flags = 0x40 };
            int status = NtOpenFile(out var handle, access, ref attributes, out _, share, options);
            if (status >= 0) return handle;
            handle?.Dispose();
            int code = unchecked((int)RtlNtStatusToDosError(status));
            var failure = new Win32Exception(code, $"NtOpenFile '{path}' {operation} failed with Win32 {code}, NTSTATUS 0x{status:X8}.");
            failure.Data["NtStatus"] = status;
            throw failure;
        }
        finally
        {
            Marshal.FreeHGlobal(name);
            Marshal.FreeHGlobal(text);
        }
    }

    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityInfo(SafeFileHandle handle, uint objectType, uint sections,
        IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl, out IntPtr descriptor);

    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityDescriptorLength(IntPtr descriptor);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr pointer);

    public static string FixtureAccessSddl(string path, bool directory)
    {
        using var handle = OpenFixturePath(path, 0x20000, directory, 7); // READ_CONTROL
        return ReadFixtureSecurity(handle, path, false).GetSddlForm(AccessControlSections.Owner | AccessControlSections.Access);
    }

    private static RawSecurityDescriptor ReadFixtureSecurity(SafeFileHandle handle, string path, bool includeLabel)
    {
        const uint fileObject = 1, ownerInformation = 1, groupInformation = 2, daclInformation = 4, labelInformation = 0x10;
        // LABEL_SECURITY_INFORMATION reads just the label, with READ_CONTROL.
        // SACL_SECURITY_INFORMATION would require a privilege the observer lacks.
        uint sections = ownerInformation | daclInformation | (includeLabel ? groupInformation | labelInformation : 0);
        uint result = GetSecurityInfo(handle, fileObject, sections, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
            out var descriptor);
        if (result != 0) throw new Win32Exception((int)result, $"GetSecurityInfo for '{path}' failed with Win32 {result}.");
        try
        {
            var bytes = new byte[GetSecurityDescriptorLength(descriptor)];
            Marshal.Copy(descriptor, bytes, 0, bytes.Length);
            return new RawSecurityDescriptor(bytes, 0);
        }
        finally { LocalFree(descriptor); }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileIdentity { public ulong Volume, Low, High; }

    [StructLayout(LayoutKind.Sequential)]
    internal struct FileStandardInfo
    {
        public long AllocationSize, EndOfFile;
        public uint NumberOfLinks;
        public byte DeletePending, Directory;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int type,
        out FileIdentity identity, uint size);
    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int type,
        out FileStandardInfo information, uint size);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    internal static extern uint GetFileAttributesW(string path);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle handle, int type, ref byte info, uint size);

    private static SafeFileHandle OpenFixturePath(string path, uint access, bool directory, uint share,
        uint disposition = 3, uint flags = 0, bool requireReadAttributes = true)
    {
        const uint readAttributes = 0x80, openReparsePoint = 0x00200000;
        const uint backupSemantics = 0x02000000;
        var attributes = new SecurityAttributes { Length = Marshal.SizeOf<SecurityAttributes>() };
        if (requireReadAttributes) access |= readAttributes;
        string operation = requireReadAttributes ? $"CreateFileW for fixture identity '{path}'" :
            $"CreateFileW for fixture security descriptor '{path}' (mask 0x{access:X8})";
        var handle = CreateFileW(path, access, share, ref attributes,
            disposition, flags | openReparsePoint | (directory ? backupSemantics : 0), IntPtr.Zero);
        Check(!handle.IsInvalid, operation);
        return handle;
    }

    private static string FixtureIdentity(SafeFileHandle handle, string path, bool directory)
    {
        const int fileIdInfo = 18;
        var flags = File.GetAttributes(handle) & (FileAttributes.Directory | FileAttributes.ReparsePoint);
        if (flags != (directory ? FileAttributes.Directory : 0))
            throw new IOException($"Unexpected fixture path attributes {flags} at '{path}'.");
        Check(GetFileInformationByHandleEx(handle, fileIdInfo, out FileIdentity identity, (uint)Marshal.SizeOf<FileIdentity>()),
            $"GetFileInformationByHandleEx(FileIdInfo) for '{path}'");
        return $"{identity.Volume:X16}{identity.Low:X16}{identity.High:X16}";
    }

    public static string PathIdentity(string path, bool directory)
    {
        using var handle = OpenFixturePath(path, 0, directory, 7);
        return FixtureIdentity(handle, path, directory);
    }

    public static SafeFileHandle PinFixturePath(string path, string expectedIdentity, bool directory)
    {
        var handle = OpenFixturePath(path, 0, directory, 3); // exclude rename and deletion
        try
        {
            if (FixtureIdentity(handle, path, directory) != expectedIdentity)
                throw new IOException($"Fixture path '{path}' was replaced.");
            return handle;
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    public static void DeleteFixturePath(string path, string expectedIdentity, bool directory)
    {
        DeleteFixturePath(path, expectedIdentity, directory, 0, 7);
    }

    public static void DeleteUnattachedFixtureImage(string path, string expectedIdentity)
    {
        // As well as rechecking identity, require an exclusive data open.
        // A live virtual-disk backing stream or a competing attach blocks it.
        DeleteFixturePath(path, expectedIdentity, false, 1, 0);
    }

    public static FileStream OpenLegacyFixtureFile(string path, string expectedIdentity, bool lockFile, string[] owners)
    {
        const uint readDataAndControl = 0x20001, writeData = 2, delete = 0x10000;
        const uint createNew = 1, openExisting = 3;
        const uint deleteOnClose = 0x04000000;
        bool create = lockFile && string.IsNullOrEmpty(expectedIdentity);
        var handle = OpenFixturePath(path, readDataAndControl | delete | (create ? writeData : 0), false, 0,
            create ? createNew : openExisting, create ? deleteOnClose : 0);
        FileStream file = null;
        try
        {
            if (FixtureIdentity(handle, path, false) != expectedIdentity && !create)
                throw new IOException($"Fixture path '{path}' was replaced.");
            file = new FileStream(handle, FileAccess.Read);
            string owner = file.GetAccessControl().GetOwner(typeof(SecurityIdentifier)).Value;
            if (!owners.Contains(owner))
                throw new UnauthorizedAccessException($"Unexpected owner {owner} at '{path}'.");
            if (lockFile && file.Length != 0)
                throw new IOException($"Legacy lock '{path}' is not empty.");
            return file;
        }
        catch
        {
            if (file != null) file.Dispose();
            else handle.Dispose();
            throw;
        }
    }

    public static void MarkFixtureFileForDeletion(SafeFileHandle handle, string path)
    {
        const int fileDispositionInfo = 4;
        byte deleteFile = 1;
        Check(SetFileInformationByHandle(handle, fileDispositionInfo, ref deleteFile, 1),
            $"SetFileInformationByHandle(FileDispositionInfo) for '{path}'");
    }

    private static void DeleteFixturePath(string path, string expectedIdentity, bool directory, uint access, uint share)
    {
        const uint delete = 0x10000;
        using var handle = OpenFixturePath(path, delete | access, directory, share);
        if (FixtureIdentity(handle, path, directory) != expectedIdentity)
            throw new IOException($"Fixture path '{path}' was replaced.");
        MarkFixtureFileForDeletion(handle, path);
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool CreateDirectoryW(string path, ref SecurityAttributes attributes);

    public static string CreateOwnedDirectory(string path, string owner)
    {
        var acl = new RawSecurityDescriptor($"O:{owner}D:P(A;OICI;FA;;;{owner})");
        var descriptor = new byte[acl.BinaryLength];
        acl.GetBinaryForm(descriptor, 0);
        var pin = GCHandle.Alloc(descriptor, GCHandleType.Pinned);
        try
        {
            var attributes = new SecurityAttributes { Length = Marshal.SizeOf<SecurityAttributes>(),
                Descriptor = pin.AddrOfPinnedObject() };
            Check(CreateDirectoryW(path, ref attributes), $"CreateDirectoryW exclusively for fixture '{path}'");
            return PathIdentity(path, true);
        }
        finally { pin.Free(); }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, StringBuilder path, uint count, uint flags);

    public static string FinalFixturePath(string path)
    {
        const uint volumeNameGuid = 1;
        var attributes = new SecurityAttributes { Length = Marshal.SizeOf<SecurityAttributes>() };
        using var handle = CreateFileW(path, 0, 7, ref attributes, 3, 0x02000000, IntPtr.Zero);
        Check(!handle.IsInvalid, $"CreateFileW to resolve storage for '{path}'");
        uint length = GetFinalPathNameByHandleW(handle, null, 0, volumeNameGuid);
        Check(length != 0, $"GetFinalPathNameByHandleW for '{path}'");
        var resolved = new StringBuilder(checked((int)length));
        uint result = GetFinalPathNameByHandleW(handle, resolved, length, volumeNameGuid);
        Check(result != 0, $"GetFinalPathNameByHandleW for '{path}'");
        if (result >= length) throw new IOException($"Resolved storage path changed for '{path}'.");
        return resolved.ToString();
    }

    private static uint Active(SafeFileHandle job)
    {
        Check(QueryInformationJobObject(job, 1, out var counts, Marshal.SizeOf<Accounting>(), IntPtr.Zero),
            "Read worker job accounting");
        return counts.Active;
    }

    private static uint WorkerJobFlags(uint activeLimit) =>
        KillOnClose | (activeLimit != 0 ? LimitActiveProcess : 0);

    private static void ConfigureWorkerJob(SafeFileHandle job, uint activeLimit, uint extraFlags = 0)
    {
        Check(!job.IsInvalid, "Create worker job");
        var limits = new ExtendedLimit {
            Limit = new BasicLimit { Flags = WorkerJobFlags(activeLimit) | extraFlags, ActiveLimit = activeLimit }
        };
        Check(SetInformationJobObject(job, JobExtendedLimits, ref limits, Marshal.SizeOf<ExtendedLimit>()),
            "Configure worker job");
    }

    private static string VerifyWorkerJob(SafeFileHandle worker, SafeFileHandle job, uint activeLimit)
    {
        Check(IsProcessInJob(worker, job, out var member), "Read worker's fixture job membership");
        Check(QueryJobLimits(job, JobExtendedLimits, out var limits, Marshal.SizeOf<ExtendedLimit>(), IntPtr.Zero),
            "Read worker job limits");
        // An exact flag match also excludes both job breakaway flags.
        if (!member || Active(job) != 1 || limits.Limit.Flags != WorkerJobFlags(activeLimit) ||
            (activeLimit != 0 && limits.Limit.ActiveLimit != activeLimit))
            throw new InvalidOperationException("The suspended worker job does not have the requested membership and limits.");
        return activeLimit == 0 ? "Suspended worker job has kill on close, no active process limit and no breakaway."
            : $"Suspended worker job has kill on close, active process limit {activeLimit} and no breakaway.";
    }

    private static string CheckChildProbeExit(uint code, bool expectDenial)
    {
        if (expectDenial && code is 5 or 1816)
            return $"Worker CreateProcessW denied (Win32 {code}).";
        if (!expectDenial && code == 0)
            return "Worker CreateProcessW succeeded and the suspended child was terminated.";
        throw new InvalidOperationException($"Worker child-creation probe exited 0x{code:X8} ({code}). " +
            $"Expected {(expectDenial ? "child creation denied" : "child created and terminated")}.");
    }

    public static string RunAgentJobChildProbe(string image)
    {
        // A standard-user check of the same job setup without the elevated fixture controller.
        var proof = new List<string>();
        foreach (uint limit in new[] { 0u, WorkerProcessLimit })
        {
            using var job = CreateJobObjectW(IntPtr.Zero, IntPtr.Zero);
            ConfigureWorkerJob(job, limit);
            using var attributes = new Attributes(1);
            attributes.Add(JobList, job.DangerousGetHandle());
            var startup = new Startup { Size = Marshal.SizeOf<Startup>(), Attributes = attributes.List };
            Check(CreateProcessW(image, new StringBuilder("\"" + image + "\""), IntPtr.Zero, IntPtr.Zero, false,
                ExtendedStartup | StartSuspended | NoWindow, IntPtr.Zero, Path.GetDirectoryName(image),
                ref startup, out var process), "Create suspended job probe");
            using var worker = new SafeFileHandle(process.Process, true);
            using var thread = new SafeFileHandle(process.Thread, true);
            try
            {
                proof.Add(VerifyWorkerJob(worker, job, limit));
                Check(ResumeThread(thread) != uint.MaxValue, "Resume job probe");
                uint wait = WaitForSingleObject(worker, 10000);
                if (wait == 258) throw new TimeoutException("Worker child-creation probe timed out.");
                Check(wait == 0, "Wait for job probe");
                Check(GetExitCodeProcess(worker, out uint code), "Read job probe exit status");
                proof.Add(CheckChildProbeExit(code, limit != 0));
            }
            finally
            {
                if (Active(job) != 0) Check(TerminateJobObject(job, 1), "Terminate job probe");
                uint wait = WaitForSingleObject(worker, 5000);
                if (wait == 258) throw new TimeoutException("Terminated job probe did not exit.");
                Check(wait == 0, "Wait for terminated job probe");
            }
        }
        return string.Join("\n", proof);
    }

    private static string RequireDataAcl(string path, Dictionary<SecurityIdentifier, int> expected,
        params SecurityIdentifier[] owners)
    {
        string sddl = FixtureAccessSddl(path, false);
        if (!HasExactDataAcl(sddl, expected, owners))
            throw new UnauthorizedAccessException($"Unexpected data ACL for '{path}'. Actual SDDL {sddl}");
        return $"Verified data ACEs for '{path}'. SDDL {sddl}";
    }

    private const uint ReceiptReadControl = 0x20000, ReceiptReadAttributes = 0x80, ReceiptSynchronize = 0x100000;
    private const int ReceiptFileRead = 0x120089, ReceiptFileWrite = 0x120116, ReceiptFileAllAccess = 0x1f01ff;
    private const uint OpenReparsePoint = 0x00200000;
    private const PipeAccessRights ReceiptPipeAccess = PipeAccessRights.ReadData | PipeAccessRights.WriteData |
        PipeAccessRights.ReadAttributes | PipeAccessRights.Synchronize;
    private const byte ReceiptReplyAcknowledged = 2;
    private static readonly uint[] ReceiptCheckMasks = {
        ReceiptReadControl, ReceiptReadControl | ReceiptSynchronize,
        ReceiptReadControl | ReceiptReadAttributes | ReceiptSynchronize, ReceiptFileRead
    };

    private static Dictionary<SecurityIdentifier, int> AgentReceiptAcl(SecurityIdentifier owner,
        SecurityIdentifier broker, SecurityIdentifier package, int brokerMask) => new() {
        [owner] = ReceiptFileAllAccess, [broker] = brokerMask, [package] = ReceiptFileWrite,
        [new SecurityIdentifier("S-1-3-4")] = ReceiptFileWrite // OWNER RIGHTS
    };

    private static string AgentReceiptLabel(RawSecurityDescriptor descriptor) =>
        descriptor.SystemAcl is { Count: > 0 } ? descriptor.GetSddlForm(AccessControlSections.Audit) : "<absent>";

    private static string AgentReceiptOpenEvidence(string path)
    {
        var proof = new List<string>();
        foreach (uint mask in new[] { ReceiptReadControl, ReceiptReadControl | ReceiptReadAttributes, (uint)ReceiptFileRead })
        {
            try
            {
                using var handle = OpenFixturePath(path, mask, false, 7, requireReadAttributes: false);
                proof.Add($"Before broker grant, CreateFileW '{path}' mask 0x{mask:X8}: Win32 0.");
            }
            catch (Win32Exception error) { proof.Add($"Before broker grant, {error.Message}"); }
        }
        foreach (uint mask in ReceiptCheckMasks)
        {
            string operation = $"with exact mask 0x{mask:X8}";
            try
            {
                using var handle = OpenAgentPath(path, mask, 7, OpenReparsePoint, operation);
                proof.Add($"Before broker grant, NtOpenFile '{path}' {operation}: NTSTATUS 0x00000000.");
            }
            catch (Win32Exception error) { proof.Add($"Before broker grant, {error.Message}"); }
        }
        return string.Join("\n", proof);
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafePipeHandle OpenReceiptPipe(string path, uint access, uint share,
        IntPtr attributes, uint disposition, uint flags, IntPtr template);

    private static string RequireAgentReceipt(string path, SecurityIdentifier owner, SecurityIdentifier package,
        WindowsIdentity caller, string pipe, ulong deadline)
    {
        string evidence = AgentReceiptOpenEvidence(path);
        try
        {
            // The controller sees the original descriptor before changing the broker's leaf ACE.
            ulong now = GetTickCount64();
            if (now >= deadline) throw new TimeoutException("Worker receipt inspection exceeded the launcher deadline.");
            int remaining = checked((int)(deadline - now));
            using var expiry = new CancellationTokenSource(remaining);
            // GENERIC_WRITE includes FILE_CREATE_PIPE_INSTANCE. Request only the client data rights.
            const uint overlapped = 0x40000000, sqosPresent = 0x100000, securityImpersonation = 0x20000;
            using var pipeHandle = OpenReceiptPipe(@"\\.\pipe\" + pipe, (uint)ReceiptPipeAccess, 0, IntPtr.Zero, 3,
                overlapped | sqosPresent | securityImpersonation, IntPtr.Zero);
            Check(!pipeHandle.IsInvalid, "Open controller receipt inspection pipe");
            // .NET 10 marks this overload obsolete (SYSLIB0063); the replacement does not exist in older
            // runtimes, so keep the overload that every supported PowerShell host provides.
#pragma warning disable SYSLIB0063
            using var client = new NamedPipeClientStream(PipeDirection.InOut, true, true, pipeHandle);
#pragma warning restore SYSLIB0063
            byte[] signal = { 1 };
            client.WriteAsync(signal.AsMemory(), expiry.Token).AsTask().GetAwaiter().GetResult();
            if (client.ReadAsync(signal.AsMemory(), expiry.Token).AsTask().GetAwaiter().GetResult() != 1)
                throw new IOException("The controller did not reply to receipt inspection.");
            bool granted = signal[0] == 1;
            signal[0] = ReceiptReplyAcknowledged;
            client.WriteAsync(signal.AsMemory(), expiry.Token).AsTask().GetAwaiter().GetResult();
            if (client.ReadAsync(signal.AsMemory(), expiry.Token).AsTask().GetAwaiter().GetResult() != 0)
                throw new IOException("The controller did not close the receipt inspection pipe.");
            if (!granted)
                throw new UnauthorizedAccessException("The controller did not verify and grant broker read access to the receipt.");

            using var handle = OpenFixturePath(path, ReceiptFileRead, false, 7, requireReadAttributes: false);
            var descriptor = ReadFixtureSecurity(handle, path, true);
            string sddl = descriptor.GetSddlForm(AccessControlSections.Owner | AccessControlSections.Group |
                AccessControlSections.Access);
            string verified = $"Read receipt owner, group and protected DACL for '{path}' using FILE_GENERIC_READ. SDDL {sddl}\n" +
                $"Receipt mandatory label SDDL {AgentReceiptLabel(descriptor)}";
            if ((descriptor.ControlFlags & ControlFlags.DiscretionaryAclProtected) == 0 ||
                !HasExactDataAcl(descriptor, AgentReceiptAcl(owner, caller.User, package, ReceiptFileRead),
                    new[] { caller.User, caller.Owner, package }))
                throw new UnauthorizedAccessException($"Unexpected receipt ACL after broker grant.\n{verified}");

            using var stream = new FileStream(handle, FileAccess.Read);
            foreach (byte value in Encoding.ASCII.GetBytes("read input, wrote output, denied six sentinels"))
                if (stream.ReadByte() != value) throw new InvalidDataException("Worker receipt bytes do not match.");
            if (stream.ReadByte() != -1) throw new InvalidDataException("Worker receipt has unexpected trailing bytes.");
            return $"{evidence}\n{verified}\nBroker verified the exact worker receipt bytes.";
        }
        catch (Exception error)
        {
            throw new IOException($"Worker exited 0, but receipt verification failed. {error.Message}\n{evidence}", error);
        }
    }

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentThread();
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenThreadToken(IntPtr thread, uint access, bool openAsSelf, out SafeAccessTokenHandle token);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool ImpersonateLoggedOnUser(SafeAccessTokenHandle token);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool SetThreadToken(IntPtr thread, SafeAccessTokenHandle token);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool RevertToSelf();

    // The file checks are synchronous. Keep impersonation on this thread so
    // that no ExecutionContext owns a copy of the token after the check.
    private static T WithThreadImpersonation<T>(SafeAccessTokenHandle token, Func<T> operation)
    {
        const uint impersonate = 0x4;
        const int noToken = 1008;
        bool hadToken = OpenThreadToken(GetCurrentThread(), impersonate, true, out var previous);
        using (previous)
        {
            if (!hadToken && Marshal.GetLastWin32Error() != noToken)
                Check(false, "Save the current thread token");
            Check(ImpersonateLoggedOnUser(token), "Impersonate the fixture token");
            try { return operation(); }
            finally
            {
                if (!(hadToken ? SetThreadToken(IntPtr.Zero, previous) : RevertToSelf()))
                    Environment.FailFast($"Restore the fixture thread token failed with Win32 {Marshal.GetLastWin32Error()}.");
            }
        }
    }
    [DllImport("advapi32.dll")]
    private static extern bool IsTokenRestricted(SafeAccessTokenHandle token);

    [StructLayout(LayoutKind.Sequential)]
    private struct Luid { public uint Low; public int High; }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool LookupPrivilegeNameW(string system, ref Luid luid, StringBuilder name, ref uint length);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool LookupPrivilegeValueW(string system, string name, out Luid luid);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DuplicateTokenEx(SafeAccessTokenHandle source, uint access, IntPtr attributes, int level,
        int type, out SafeAccessTokenHandle token);

    [StructLayout(LayoutKind.Sequential)]
    private struct SinglePrivilege { public uint Count; public Luid Luid; public uint Attributes; }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(SafeAccessTokenHandle token, bool disableAll,
        ref SinglePrivilege state, uint size, IntPtr previous, IntPtr returnedLength);

    private static SafeFileHandle OpenAgentDiagnosticPath(string path, List<string> proof)
    {
        const uint access = ReceiptReadControl | ReceiptReadAttributes, share = 3;
        try { return OpenAgentPath(path, access, share, OpenReparsePoint, "for controller receipt diagnostics"); }
        catch (Win32Exception error) when (error.NativeErrorCode == 5 && error.Data["NtStatus"] is unchecked((int)0xc0000022))
        {
            proof.Add($"{error.Message} Retrying the read with the controller's backup privilege.");
            // Read just the descriptor and file metadata if the inherited owner ACE is absent.
            using var caller = WindowsIdentity.GetCurrent(TokenAccessLevels.Duplicate);
            const uint queryAdjustImpersonate = 0x8 | 0x20 | 0x4;
            Check(DuplicateTokenEx(caller.AccessToken, queryAdjustImpersonate, IntPtr.Zero, 2, 2, out var token),
                "Duplicate controller token for receipt diagnostics");
            using (token)
            {
                Check(LookupPrivilegeValueW(null, "SeBackupPrivilege", out var luid), "Look up SeBackupPrivilege");
                var privilege = new SinglePrivilege { Count = 1, Luid = luid, Attributes = 2 };
                bool enabled = AdjustTokenPrivileges(token, false, ref privilege, 0, IntPtr.Zero, IntPtr.Zero);
                int code = Marshal.GetLastWin32Error();
                if (!enabled || code != 0) throw new Win32Exception(code, $"Enable SeBackupPrivilege failed with Win32 {code}.");
                const uint backupIntent = 0x4000;
                return WithThreadImpersonation(token, () => OpenAgentPath(path, access, share,
                    OpenReparsePoint | backupIntent, "for controller receipt diagnostics with backup intent"));
            }
        }
    }

    private static string TokenPrivilegeName(Luid luid)
    {
        uint length = 0;
        if (!LookupPrivilegeNameW(null, ref luid, null, ref length) && Marshal.GetLastWin32Error() == 122 && length > 0)
        {
            var name = new StringBuilder(checked((int)length));
            if (LookupPrivilegeNameW(null, ref luid, name, ref length)) return name.ToString();
        }
        return $"LUID 0x{luid.High:X8}{luid.Low:X8} (LookupPrivilegeNameW Win32 {Marshal.GetLastWin32Error()})";
    }

    private static string TokenGroups(SafeAccessTokenHandle token, int type) =>
        ReadTokenData(token, type, (buffer, size) =>
        {
            int stride = Marshal.SizeOf<SidAndAttributes>();
            int count = TokenEntryCount(buffer, size, IntPtr.Size, stride);
            var groups = new string[count];
            for (int i = 0; i < count; i++)
            {
                var group = Marshal.PtrToStructure<SidAndAttributes>(buffer + IntPtr.Size + i * stride);
                groups[i] = $"{ReadTokenSid(buffer, size, group.Sid, type)} (0x{group.Attributes:X8})";
            }
            return count == 0 ? "<none>" : string.Join(", ", groups);
        });

    private static int TokenEntryCount(IntPtr buffer, int size, int offset, int stride)
    {
        if (size < sizeof(uint)) throw new InvalidDataException("Missing token entry count.");
        int count = Marshal.ReadInt32(buffer);
        if (count < 0 || (count > 0 && !InTokenBuffer(buffer, size, buffer + offset, (long)count * stride)))
            throw new InvalidDataException("Token entries exceed the returned buffer.");
        return count;
    }

    private static string TokenPrivileges(SafeAccessTokenHandle token) =>
        ReadTokenData(token, 3, (buffer, size) => // TokenPrivileges
        {
            const int stride = 12; // LUID_AND_ATTRIBUTES: two DWORDs for the LUID and one for the attributes
            int count = TokenEntryCount(buffer, size, sizeof(uint), stride);
            var privileges = new string[count];
            for (int i = 0; i < count; i++)
            {
                IntPtr entry = buffer + sizeof(uint) + i * stride;
                var luid = Marshal.PtrToStructure<Luid>(entry);
                privileges[i] = $"{TokenPrivilegeName(luid)} (0x{Marshal.ReadInt32(entry, 8):X8})";
            }
            return count == 0 ? "<none>" : string.Join(", ", privileges);
        });

    [StructLayout(LayoutKind.Sequential)]
    private struct GenericMapping { public uint Read, Write, Execute, All; }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AccessCheck(byte[] descriptor, SafeAccessTokenHandle token, uint desired,
        ref GenericMapping mapping, IntPtr privileges, ref uint size, out uint granted, out bool accessStatus);

    private static (bool Checked, bool Allowed, string Evidence) CheckReceiptAccess(byte[] descriptor,
        SafeAccessTokenHandle token, uint mask)
    {
        var mapping = new GenericMapping { Read = ReceiptFileRead, Write = ReceiptFileWrite, Execute = 0x1200a0,
            All = ReceiptFileAllAccess };
        uint size = 0;
        bool success = AccessCheck(descriptor, token, mask, ref mapping, IntPtr.Zero, ref size, out uint granted, out bool access);
        int error = success ? 0 : Marshal.GetLastWin32Error();
        if (error == 122 && size > 0)
        {
            IntPtr privileges = Marshal.AllocHGlobal(checked((int)size));
            try
            {
                success = AccessCheck(descriptor, token, mask, ref mapping, privileges, ref size, out granted, out access);
                error = success ? 0 : Marshal.GetLastWin32Error();
            }
            finally { Marshal.FreeHGlobal(privileges); }
        }
        string outcome = success ? $"access status {access}, granted 0x{granted:X8}." : $"API failed with Win32 {error}.";
        return (success, success && access && granted == mask, $"Controller AccessCheck receipt mask 0x{mask:X8}: {outcome}");
    }

    [DllImport("advapi32.dll")]
    private static extern uint SetSecurityInfo(SafeFileHandle handle, uint objectType, uint sections,
        IntPtr owner, IntPtr group, byte[] dacl, IntPtr sacl);

    private static void SetAgentReceiptAcl(SafeFileHandle handle, Dictionary<SecurityIdentifier, int> expected)
    {
        var acl = new RawAcl(GenericAcl.AclRevision, expected.Count);
        foreach (var grant in expected)
            acl.InsertAce(acl.Count, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, grant.Value, grant.Key, false, null));
        byte[] bytes = new byte[acl.BinaryLength];
        acl.GetBinaryForm(bytes, 0);
        const uint fileObject = 1, protectedDacl = 0x80000004;
        uint result = SetSecurityInfo(handle, fileObject, protectedDacl, IntPtr.Zero, IntPtr.Zero, bytes, IntPtr.Zero);
        if (result != 0) throw new Win32Exception((int)result, $"SetSecurityInfo for receipt DACL failed with Win32 {result}.");
    }

    public sealed class AgentReceiptInspection : IDisposable
    {
        private readonly NamedPipeServerStream server;
        private readonly CancellationTokenSource stop = new();
        private readonly Task<string> inspection;

        public AgentReceiptInspection(string pipe, string view, string ownerSid, string brokerSid, string packageSid)
        {
            var owner = new SecurityIdentifier(ownerSid);
            var broker = new SecurityIdentifier(brokerSid);
            var package = new SecurityIdentifier(packageSid);
            var security = new PipeSecurity();
            security.SetAccessRuleProtection(true, false);
            security.AddAccessRule(new PipeAccessRule(owner, PipeAccessRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new PipeAccessRule(broker, ReceiptPipeAccess, AccessControlType.Allow));
            server = NamedPipeServerStreamAcl.Create(pipe, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous, 0, 0, security);
            inspection = Inspect(view, owner, broker, package);
        }

        private async Task<string> Inspect(string view, SecurityIdentifier owner, SecurityIdentifier broker, SecurityIdentifier package)
        {
            var proof = new List<string>();
            byte[] signal = new byte[1];
            string output = Path.Combine(view, "output");
            string receipt = Path.Combine(output, "receipt");
            try
            {
                await server.WaitForConnectionAsync(stop.Token).ConfigureAwait(false);
                if (await server.ReadAsync(signal.AsMemory(), stop.Token).ConfigureAwait(false) != 1 || signal[0] != 1)
                    throw new InvalidDataException("Missing broker receipt inspection request.");

                SafeAccessTokenHandle token = null;
                try
                {
                    server.RunAsClient(() => Check(OpenThreadToken(GetCurrentThread(), 8, false, out token), "Open broker token for query"));
                    RecordAndGrant(output, receipt, proof, token, owner, broker, package);
                    signal[0] = 1;
                }
                catch (Exception error)
                {
                    proof.Add($"Controller receipt inspection failed. {error.Message}");
                    signal[0] = 0;
                    if (token == null || token.IsInvalid) RecordPaths(output, receipt, proof);
                }
                finally { token?.Dispose(); }
                await server.WriteAsync(signal.AsMemory(), stop.Token).ConfigureAwait(false);
                // The pipe retains the last client's security context. Wait for the broker to
                // consume the reply, then release the pipe before it can exit its task.
                if (await server.ReadAsync(signal.AsMemory(), stop.Token).ConfigureAwait(false) != 1 ||
                    signal[0] != ReceiptReplyAcknowledged)
                    throw new InvalidDataException("Missing broker receipt inspection acknowledgement.");
                proof.Add("Controller closed the receipt inspection pipe after the broker acknowledged the reply.");
            }
            catch (Exception error)
            {
                proof.Add($"Controller receipt inspection exchange failed. {error.Message}");
                if (proof.Count == 1) RecordPaths(output, receipt, proof);
            }
            finally { server.Dispose(); }
            return string.Join("\n", proof);
        }

        private static void RecordPaths(string output, string receipt, List<string> proof)
        {
            using var directory = InspectPath(output, true, proof, out _);
            using var file = InspectPath(receipt, false, proof, out _);
        }

        private static SafeFileHandle InspectPath(string path, bool directory, List<string> proof,
            out RawSecurityDescriptor descriptor)
        {
            descriptor = null;
            SafeFileHandle handle = null;
            try
            {
                handle = OpenAgentDiagnosticPath(path, proof); // pin the name against deletion and rename
                var attributes = File.GetAttributes(handle);
                Check(GetFileInformationByHandleEx(handle, 1, out FileStandardInfo state, (uint)Marshal.SizeOf<FileStandardInfo>()),
                    $"Read FileStandardInfo for '{path}'");
                proof.Add($"Controller '{path}': attributes 0x{(int)attributes:X8} ({attributes}), " +
                    $"delete pending {state.DeletePending != 0}, links {state.NumberOfLinks}, bytes {state.EndOfFile}.");
                descriptor = ReadFixtureSecurity(handle, path, true);
                proof.Add($"Controller '{path}': descriptor flags {descriptor.ControlFlags}, owner/group/DACL SDDL " +
                    descriptor.GetSddlForm(AccessControlSections.Owner | AccessControlSections.Group | AccessControlSections.Access) +
                    $", mandatory label SDDL {AgentReceiptLabel(descriptor)}.");
                if ((attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) !=
                    (directory ? FileAttributes.Directory : 0) || state.DeletePending != 0 ||
                    (!directory && state.NumberOfLinks != 1))
                    throw new IOException($"Expected one ordinary, live {(directory ? "directory" : "file")} at '{path}'.");
                return handle;
            }
            catch (Exception error)
            {
                handle?.Dispose();
                uint attributes = GetFileAttributesW(path);
                int code = attributes == uint.MaxValue ? Marshal.GetLastWin32Error() : 0;
                string pending = error.Data["NtStatus"] is unchecked((int)0xc0000056) ? "True" : "<unavailable>";
                proof.Add($"Controller inspection of '{path}' failed. {error.Message} " +
                    $"GetFileAttributesW returned 0x{attributes:X8}, Win32 {code}. Delete pending {pending}.");
                return null;
            }
        }

        private static bool RecordReceiptAccess(RawSecurityDescriptor descriptor, List<string> proof, SafeAccessTokenHandle token,
            bool afterGrant)
        {
            byte[] bytes = new byte[descriptor.BinaryLength];
            descriptor.GetBinaryForm(bytes, 0);
            bool checkCompleted = true;
            foreach (uint mask in ReceiptCheckMasks)
            {
                var result = CheckReceiptAccess(bytes, token, mask);
                proof.Add($"{(afterGrant ? "After" : "Before")} grant. {result.Evidence}");
                checkCompleted &= afterGrant ? result.Allowed : result.Checked;
            }
            return checkCompleted;
        }

        private static void RecordAndGrant(string output, string receipt, List<string> proof, SafeAccessTokenHandle token,
            SecurityIdentifier owner, SecurityIdentifier broker, SecurityIdentifier package)
        {
            using var directory = InspectPath(output, true, proof, out _);
            using var file = InspectPath(receipt, false, proof, out var descriptor);
            bool checkedReceipt = descriptor != null && RecordReceiptAccess(descriptor, proof, token, false);
            var user = TokenSid(token, TokenUser);
            var defaultOwner = TokenSid(token, 4); // TokenOwner
            bool lowbox = TokenFlag(token, TokenIsAppContainer) != 0;
            uint elevation = TokenFlag(token, 18); // TokenElevationType
            proof.Add($"Broker token user {user}, default owner {defaultOwner}, integrity {TokenSid(token, 25)}, " +
                $"mandatory policy 0x{TokenFlag(token, 27):X8}, restricted {IsTokenRestricted(token)}, " +
                $"has restrictions {TokenFlag(token, 21) != 0}, elevation type {elevation}, " +
                $"filtered {elevation == 3}, elevated {TokenFlag(token, 20) != 0}, lowbox {lowbox}.");
            proof.Add($"Broker token groups: {TokenGroups(token, 2)}.");
            proof.Add($"Broker token restricted SIDs: {TokenGroups(token, 11)}.");
            proof.Add($"Broker token privileges: {TokenPrivileges(token)}.");
            if (user != broker || lowbox) throw new UnauthorizedAccessException("Unexpected token on the broker receipt pipe.");
            if (!checkedReceipt || file == null || directory == null)
                throw new IOException("The controller could not complete the original receipt checks.");
            if (!HasExactDataAcl(descriptor, AgentReceiptAcl(owner, broker, package, ReceiptFileWrite),
                new[] { user, defaultOwner, package }))
                throw new UnauthorizedAccessException("The original worker receipt ACL differs from the fixture write policy.");
            string extra = Directory.EnumerateFileSystemEntries(output).FirstOrDefault(path =>
                !string.Equals(path, receipt, StringComparison.OrdinalIgnoreCase));
            if (extra != null) throw new IOException($"Unexpected worker output '{extra}'.");

            // SetSecurityInfo reads the current descriptor to compute inheritance, so the
            // handle needs READ_CONTROL as well as WRITE_DAC.
            const uint writeDacl = 0x40000, readControl = 0x20000;
            using var writableDacl = OpenAgentPath(receipt, writeDacl | readControl, 3, OpenReparsePoint,
                "to set the broker receipt ACE");
            SetAgentReceiptAcl(writableDacl, AgentReceiptAcl(owner, broker, package, ReceiptFileRead));
            var final = ReadFixtureSecurity(file, receipt, true);
            proof.Add($"Controller set the protected receipt DACL. SDDL " +
                final.GetSddlForm(AccessControlSections.Owner | AccessControlSections.Group | AccessControlSections.Access));
            if (final.Owner != descriptor.Owner || final.Group != descriptor.Group ||
                AgentReceiptLabel(final) != AgentReceiptLabel(descriptor))
                throw new UnauthorizedAccessException("The broker grant changed the receipt's owner, group or label.");
            if (!RecordReceiptAccess(final, proof, token, true))
                throw new UnauthorizedAccessException("AccessCheck did not grant the required broker receipt rights.");
        }

        public string Finish()
        {
            stop.Cancel();
            return inspection.GetAwaiter().GetResult();
        }

        public void Dispose()
        {
            try { Finish(); }
            finally { stop.Dispose(); }
        }
    }

    public static bool HasExactDataAcl(string sddl, Dictionary<SecurityIdentifier, int> expected,
        params SecurityIdentifier[] owners) => HasExactDataAcl(new RawSecurityDescriptor(sddl), expected, owners);

    private static bool HasExactDataAcl(RawSecurityDescriptor actual, Dictionary<SecurityIdentifier, int> expected,
        SecurityIdentifier[] owners)
    {
        var acl = actual.DiscretionaryAcl;
        if (!owners.Contains(actual.Owner) ||
            acl == null || acl.Count == 0 || acl.Count != expected.Count)
            return false;
        // A newly created leaf can carry its parent's effective ACEs with
        // no flags, as on the fixture NTFS volume, or mark them inherited.
        var flags = acl[0].AceFlags;
        if (flags != AceFlags.None && flags != AceFlags.Inherited) return false;
        var seen = new HashSet<SecurityIdentifier>();
        foreach (var entry in acl)
        {
            if (entry is not CommonAce ace || ace.AceType != AceType.AccessAllowed ||
                ace.AceFlags != flags || !expected.TryGetValue(ace.SecurityIdentifier, out int mask) ||
                mask != ace.AccessMask || !seen.Add(ace.SecurityIdentifier))
                return false;
        }
        return true;
    }

    private static bool LauncherAlive(string lease)
    {
        try
        {
            using var file = new FileStream(lease, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return false;
        }
        catch (IOException error) when ((error.HResult & 0xffff) == 32) { return true; }
        catch (FileNotFoundException) { return false; }
    }

    private static string SystemWindowsDirectory()
    {
        uint capacity = GetSystemWindowsDirectoryW(null, 0);
        Check(capacity != 0, "Measure system Windows directory");
        var path = new StringBuilder(checked((int)capacity));
        uint length = GetSystemWindowsDirectoryW(path, capacity);
        Check(length != 0, "Read system Windows directory");
        if (length >= capacity) throw new IOException("System Windows directory length changed.");
        return path.ToString();
    }

    public static string AppContainerDirectory(string packageSid)
    {
        CheckProfile(GetAppContainerFolderPath(packageSid, out var path), "GetAppContainerFolderPath for package SID", packageSid);
        try { return Marshal.PtrToStringUni(path); }
        finally { Marshal.FreeCoTaskMem(path); }
    }

    private static string AgentEnvironment(string windows, string profile, string localAppData,
        string view, string proof, string port)
    {
        if (!Path.IsPathFullyQualified(windows) || !Path.IsPathFullyQualified(profile) ||
            !Path.IsPathFullyQualified(localAppData))
            throw new InvalidOperationException("The worker requires absolute Windows and observer profile paths.");
        string temp = Path.Combine(localAppData, "Temp");
        var variables = new[] {
            "LOCALAPPDATA=" + localAppData,
            "NACRE_PILOT_AGENT_PROBE_PORT=" + port,
            "NACRE_PILOT_AGENT_PROBE_PRINCIPAL=" + proof,
            "NACRE_PILOT_AGENT_PROBE_ROOT=" + view,
            "SystemDrive=" + Path.GetPathRoot(windows).TrimEnd(Path.DirectorySeparatorChar),
            "SystemRoot=" + windows,
            "TEMP=" + temp,
            "TMP=" + temp,
            "USERPROFILE=" + profile
        };
        // StringToHGlobalUni contributes the second terminating NUL.
        return string.Join("\0", variables) + "\0";
    }

    public static void RequireAgentReadExecute(string path, bool directory, SecurityIdentifier owner,
        SecurityIdentifier observer, SecurityIdentifier package)
    {
        const AccessControlSections sections = AccessControlSections.Access | AccessControlSections.Owner;
        const FileSystemRights readExecute = FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize;
        try
        {
            var attributes = File.GetAttributes(path);
            if ((attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) !=
                (directory ? FileAttributes.Directory : 0))
                throw new IOException("Expected an ordinary fixture " + (directory ? "directory." : "file."));
            FileSystemSecurity acl = directory
                ? new DirectoryInfo(path).GetAccessControl(sections)
                : new FileInfo(path).GetAccessControl(sections);
            if (!acl.AreAccessRulesProtected || !owner.Equals(acl.GetOwner(typeof(SecurityIdentifier))))
                throw new UnauthorizedAccessException($"Expected a protected DACL owned by {owner}.");
            bool ownerGranted = false, observerGranted = owner.Equals(observer), packageGranted = false;
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (!rule.IsInherited && rule.AccessControlType == AccessControlType.Allow &&
                    rule.PropagationFlags == PropagationFlags.None)
                {
                    if (owner.Equals(rule.IdentityReference) && rule.FileSystemRights == FileSystemRights.FullControl)
                    {
                        ownerGranted = true;
                        continue;
                    }
                    if (rule.FileSystemRights == readExecute && rule.InheritanceFlags == InheritanceFlags.None)
                    {
                        if (observer.Equals(rule.IdentityReference)) { observerGranted = true; continue; }
                        if (package.Equals(rule.IdentityReference)) { packageGranted = true; continue; }
                    }
                }
                throw new UnauthorizedAccessException($"Unexpected ACE for {rule.IdentityReference} ({rule.FileSystemRights}).");
            }
            if (!packageGranted) throw new UnauthorizedAccessException($"Missing ReadAndExecute for package SID {package}.");
            if (!observerGranted) throw new UnauthorizedAccessException($"Missing ReadAndExecute for observer SID {observer}.");
            if (!ownerGranted) throw new UnauthorizedAccessException($"Missing FullControl for fixture owner SID {owner}.");
        }
        catch (UnauthorizedAccessException error)
        {
            throw new UnauthorizedAccessException($"LPAC image access preflight for '{path}', package SID {package}, " +
                $"HRESULT 0x{error.HResult:X8}. {error.Message}", error);
        }
        catch (IOException error)
        {
            throw new IOException($"LPAC image access preflight for '{path}', package SID {package}, " +
                $"HRESULT 0x{error.HResult:X8}. {error.Message}", error);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UserObjectFlags { public int Inherit, Reserved; public uint Flags; }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr GetProcessWindowStation();
    [DllImport("user32.dll")]
    private static extern IntPtr GetDesktopWindow();
    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentThreadId();
    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr GetThreadDesktop(uint thread);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool GetUserObjectInformationW(IntPtr handle, int index, [Out] byte[] value,
        uint size, out uint needed);
    [DllImport("user32.dll", EntryPoint = "GetUserObjectInformationW", SetLastError = true)]
    private static extern bool GetUserObjectFlags(IntPtr handle, int index, out UserObjectFlags flags,
        int size, out uint needed);

    private static string DesktopProof(bool requireNonInteractive)
    {
        const int userObjectFlags = 1;
        const uint visible = 1;
        IntPtr station = GetProcessWindowStation();
        Check(station != IntPtr.Zero, "GetProcessWindowStation for agent observer");
        Check(GetUserObjectFlags(station, userObjectFlags, out var flags, Marshal.SizeOf<UserObjectFlags>(), out _),
            "Read agent observer window station flags");
        string stationName = UserObjectName(station);
        bool interactive = (flags.Flags & visible) != 0 || stationName.Equals("WinSta0", StringComparison.OrdinalIgnoreCase);
        if (requireNonInteractive && interactive)
            throw new InvalidOperationException("The agent observer must run on a non-interactive window station.");
        IntPtr desktop = GetThreadDesktop(GetCurrentThreadId());
        Check(desktop != IntPtr.Zero, "GetThreadDesktop for agent observer");
        string context = interactive ? "Interactive" : "Non-interactive";
        return $"{context} window station '{stationName}'; inherited worker desktop '{stationName}\\{UserObjectName(desktop)}'.";
    }

    public static void AssertObserverDesktop()
    {
        // Connect User32 to the observer's desktop before checking its station.
        GetDesktopWindow();
        DesktopProof(true);
    }

    private static string UserObjectName(IntPtr handle)
    {
        const int userObjectName = 2, insufficientBuffer = 122;
        bool read = GetUserObjectInformationW(handle, userObjectName, null, 0, out uint needed);
        int error = Marshal.GetLastWin32Error();
        if (read || error != insufficientBuffer || needed <= sizeof(char) || (needed & 1) != 0)
            throw new Win32Exception(error, "Could not size the user object name.");
        var bytes = new byte[needed];
        Check(GetUserObjectInformationW(handle, userObjectName, bytes, needed, out uint actual), "Read user object name");
        if (actual != needed) throw new IOException("User object name length changed.");
        return Encoding.Unicode.GetString(bytes).TrimEnd('\0');
    }

    private sealed class LoaderDebugTrace : IDisposable
    {
        public const uint DebugOnlyThisProcess = 0x00000002;
        private const uint ExceptionEvent = 1, CreateProcessEvent = 3, ExitProcessEvent = 5,
            LoadDllEvent = 6, OutputStringEvent = 8;
        private const uint Continue = 0x00010002, ExceptionNotHandled = 0x80010001,
            Breakpoint = 0x80000003;

        // The Win64 DEBUG_EVENT union starts at offset 16. Its largest
        // member is EXCEPTION_DEBUG_INFO, including trailing alignment.
        [StructLayout(LayoutKind.Explicit, Size = 176)]
        private struct DebugEvent
        {
            [FieldOffset(0)] public uint Code;
            [FieldOffset(4)] public uint ProcessId;
            [FieldOffset(8)] public uint ThreadId;
            [FieldOffset(16)] public uint ExceptionCode;
            [FieldOffset(16)] public IntPtr FileOrString;
            [FieldOffset(24)] public IntPtr DllBase;
            [FieldOffset(24)] public ushort Unicode;
            [FieldOffset(26)] public ushort StringBytes;
            [FieldOffset(32)] public IntPtr ExceptionAddress;
            [FieldOffset(168)] public uint FirstChance;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool WaitForDebugEventEx(out DebugEvent debug, uint milliseconds);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ContinueDebugEvent(uint pid, uint thread, uint status);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ReadProcessMemory(SafeFileHandle process, IntPtr address,
            [Out] byte[] bytes, UIntPtr length, out UIntPtr copied);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern uint K32GetMappedFileNameW(SafeFileHandle process, IntPtr address,
            StringBuilder path, uint capacity);

        private readonly StreamWriter log;
        private bool initialBreakpoint = true;
        private int strings, libraries;
        private string lastDll;
        public bool Exited { get; private set; }

        public LoaderDebugTrace(string path, string image, string mode, string desktopProof)
        {
            log = new StreamWriter(new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.Read)) {
                AutoFlush = true
            };
            log.WriteLine($"Loader trace for '{image}', requested container {mode}.");
            log.WriteLine(desktopProof);
        }

        public void RecordToken(string tokenProof) => log.WriteLine(tokenProof);

        private static string DllPath(SafeFileHandle worker, SafeFileHandle file, IntPtr address)
        {
            const uint fileNameOpened = 8;
            int fileError = 0;
            bool hasFile = file != null && !file.IsInvalid;
            if (hasFile)
            {
                uint needed = GetFinalPathNameByHandleW(file, null, 0, fileNameOpened);
                if (needed != 0)
                {
                    var path = new StringBuilder(checked((int)needed));
                    uint length = GetFinalPathNameByHandleW(file, path, needed, fileNameOpened);
                    if (length != 0 && length < needed) return path.ToString();
                    fileError = length == 0 ? Marshal.GetLastWin32Error() : 122;
                }
                else fileError = Marshal.GetLastWin32Error();
            }

            // The mapping is present even when the kernel omits hFile and lpImageName.
            // A native mapped-file name is a UNICODE_STRING with a 16-bit byte length.
            uint capacity = (uint)(ushort.MaxValue / sizeof(char) + 1);
            var mapped = new StringBuilder((int)capacity);
            uint mappedLength = K32GetMappedFileNameW(worker, address, mapped, capacity);
            if (mappedLength != 0 && mappedLength < capacity) return mapped.ToString();
            int mappingError = mappedLength == 0 ? Marshal.GetLastWin32Error() : 122;
            string fileStatus = hasFile ? $"file path Win32 {fileError}" : "no file handle";
            return $"<path unavailable: {fileStatus}, mapped path Win32 {mappingError}>";
        }

        private void RecordString(SafeFileHandle worker, DebugEvent debug)
        {
            strings++;
            var bytes = new byte[debug.StringBytes];
            var length = (UIntPtr)bytes.Length;
            if (length != UIntPtr.Zero)
            {
                if (!ReadProcessMemory(worker, debug.FileOrString, bytes, length, out var copied))
                {
                    log.WriteLine($"Debug string {strings}: ReadProcessMemory failed with Win32 {Marshal.GetLastWin32Error()}.");
                    return;
                }
                if (copied != length)
                {
                    log.WriteLine($"Debug string {strings}: copied {copied} of {length} bytes.");
                    return;
                }
            }
            if (debug.Unicode != 0 && (bytes.Length & 1) != 0)
            {
                log.WriteLine($"Debug string {strings}: invalid UTF-16 byte length {length}.");
                return;
            }
            var encoding = debug.Unicode != 0 ? Encoding.Unicode : Encoding.Latin1;
            log.WriteLine($"Debug string {strings}: {encoding.GetString(bytes).TrimEnd('\0')}");
        }

        public void ReadEvent(SafeFileHandle worker, uint pid, uint milliseconds)
        {
            if (Exited) return;
            if (!WaitForDebugEventEx(out var debug, milliseconds))
            {
                int code = Marshal.GetLastWin32Error();
                if (code is 121 or 1460) return; // Windows wait timeout
                throw new Win32Exception(code, $"WaitForDebugEventEx failed with Win32 {code}.");
            }
            uint status = Continue;
            try
            {
                if (debug.ProcessId != pid)
                    throw new InvalidOperationException($"Unexpected debug event for PID {debug.ProcessId}, expected {pid}.");
                switch (debug.Code)
                {
                    case CreateProcessEvent:
                        if (debug.FileOrString != IntPtr.Zero)
                            using (var file = new SafeFileHandle(debug.FileOrString, true)) { }
                        log.WriteLine($"Create process event for PID {pid}.");
                        break;
                    case LoadDllEvent:
                        using (var file = debug.FileOrString == IntPtr.Zero ? null : new SafeFileHandle(debug.FileOrString, true))
                        {
                            lastDll = $"{DllPath(worker, file, debug.DllBase)} (base 0x{debug.DllBase.ToInt64():X})";
                            log.WriteLine($"DLL load {++libraries}: {lastDll}");
                        }
                        break;
                    case OutputStringEvent:
                        RecordString(worker, debug);
                        break;
                    case ExceptionEvent:
                        bool startupBreak = initialBreakpoint && debug.FirstChance != 0 && debug.ExceptionCode == Breakpoint;
                        if (startupBreak) initialBreakpoint = false;
                        else status = ExceptionNotHandled;
                        log.WriteLine($"Debug exception 0x{debug.ExceptionCode:X8}, first chance {debug.FirstChance}, " +
                            $"address 0x{debug.ExceptionAddress.ToInt64():X}, mapping {DllPath(worker, null, debug.ExceptionAddress)}" +
                            (startupBreak ? " (initial debugger breakpoint)." : "."));
                        break;
                    case ExitProcessEvent:
                        log.WriteLine($"PID {debug.ProcessId} exit status 0x{debug.ExceptionCode:X8}.");
                        log.WriteLine($"Last DLL loaded before exit: {lastDll ?? "<no DLL load events>"}");
                        break;
                }
            }
            finally
            {
                Check(ContinueDebugEvent(debug.ProcessId, debug.ThreadId, status), "ContinueDebugEvent");
                Exited = debug.Code == ExitProcessEvent;
            }
        }

        public void Dispose()
        {
            using (log)
            {
                log.WriteLine($"DLL load events received: {libraries}. Loader debug strings received: {strings}.");
                if (!Exited) log.WriteLine($"Trace ended before exit. Last DLL loaded: {lastDll ?? "<no DLL load events>"}");
            }
        }
    }

    private static (bool Container, bool Job, bool Handles, bool ChildPolicy, bool Controller) AgentStartupSettings(string trial) =>
        trial switch
        {
            "Baseline" => (true, true, true, true, false),
            "ObserverToken" => (false, true, true, true, false),
            "NoJob" => (true, false, true, true, false),
            "NoJobController" => (true, false, true, true, true),
            "DefaultHandles" => (true, true, false, true, false),
            "NoPolicies" => (true, true, true, false, false),
            "Controller" => (true, true, true, true, true),
            "NoAttributes" => (false, false, false, false, false),
            "ChildPolicyOnly" or "WindowlessChildPolicy" => (false, false, false, true, false),
            "ChildPolicyHandles" => (false, false, true, true, false),
            "ChildPolicyContainer" => (true, false, false, true, false),
            "JobChildControl" or "JobChildDenial" => (true, true, true, false, false),
            _ => throw new ArgumentOutOfRangeException(nameof(trial), trial, "Unknown agent startup trial.")
        };

    public static string RunAgentStartup(string image, string view, string packageSid, string ownerSid,
        string[] libraries, string cancel, string loaderLog, string trial)
    {
        if (string.IsNullOrEmpty(loaderLog)) throw new ArgumentException("Startup trials require a debugger trace.", nameof(loaderLog));
        string mode = trial is "JobChildControl" or "JobChildDenial" ? "LpacRegistryRead" : "AppContainer";
        return RunAgentCore(image, view, packageSid, "", "", GetTickCount64() + 10000, null,
            ownerSid, ownerSid, libraries, cancel, loaderLog, mode, trial, null);
    }

    public static string RunAgent(string image, string view, string packageSid, string proof,
        string port, ulong deadline, string lease, string ownerSid, string creatorSid, string[] libraries, string cancel,
        string loaderLog, string mode, string receiptPipe) =>
        RunAgentCore(image, view, packageSid, proof, port, deadline, lease, ownerSid, creatorSid, libraries, cancel,
            loaderLog, mode, null, receiptPipe);

    private static string RunAgentCore(string image, string view, string packageSid, string proof,
        string port, ulong deadline, string lease, string ownerSid, string creatorSid, string[] libraries, string cancel,
        string loaderLog, string mode, string trial, string receiptPipe)
    {
        bool diagnostic = trial != null;
        bool childProbe = trial is "JobChildControl" or "JobChildDenial";
        var (appContainer, useJob, useHandles, trialChildPolicy, controller) =
            diagnostic ? AgentStartupSettings(trial) : (true, true, true, false, false);
        bool useChildPolicy = diagnostic && trialChildPolicy;
        uint activeLimit = !diagnostic || trial == "JobChildDenial" ? WorkerProcessLimit : 0;
        var (lpac, capabilitySids) = AgentTokenConfiguration(mode);
        if (mode != "LpacRegistryRead" && string.IsNullOrEmpty(loaderLog))
            throw new InvalidOperationException("Alternate token configurations require loader diagnostics.");
        if (!appContainer) mode = "ObserverToken";
        var capabilities = Array.ConvertAll(capabilitySids, value => new SecurityIdentifier(value));
        var package = new SecurityIdentifier(packageSid);
        var owner = new SecurityIdentifier(ownerSid);
        var creator = new SecurityIdentifier(creatorSid);
        const int fileAllAccess = 0x1f01ff, fileRead = 0x120089;
        string dataProof;
        bool callerIsOwner;
        using (var caller = WindowsIdentity.GetCurrent())
        {
            callerIsOwner = owner.Equals(caller.User);
            if (diagnostic && controller != callerIsOwner)
                throw new InvalidOperationException($"Unexpected caller for startup trial {trial}.");
            var inputAcl = new Dictionary<SecurityIdentifier, int> { [owner] = fileAllAccess, [package] = fileRead };
            if (caller.User != owner) inputAcl.Add(caller.User, fileRead);
            dataProof = RequireDataAcl(Path.Combine(view, "input", "token"), inputAcl, creator, owner);
            if (!diagnostic)
            {
                var controlAcl = new Dictionary<SecurityIdentifier, int> { [owner] = fileAllAccess, [caller.User] = fileRead };
                dataProof += "\n" + RequireDataAcl(lease, controlAcl, creator, owner);
                dataProof += "\n" + RequireDataAcl(Path.Combine(Path.GetDirectoryName(lease), "request"), controlAcl, creator, owner);
            }
            RequireAgentReadExecute(view, true, owner, caller.User, package);
            RequireAgentReadExecute(image, false, owner, caller.User, package);
            foreach (string library in libraries)
                RequireAgentReadExecute(Path.Combine(view, library), false, owner, caller.User, package);
        }
        var variables = AgentEnvironment(SystemWindowsDirectory(),
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            AppContainerDirectory(packageSid), view, proof, port);
        IntPtr environment = IntPtr.Zero;
        try
        {
            environment = Marshal.StringToHGlobalUni(variables);
            using var job = useJob ? CreateJobObjectW(IntPtr.Zero, IntPtr.Zero) : null;
            if (job != null) ConfigureWorkerJob(job, activeLimit);
            using var input = useHandles ? StandardHandle(0x80000000) : null;
            using var output = useHandles ? StandardHandle(0x40000000) : null;
            using var error = useHandles ? StandardHandle(0x40000000) : null;
            int count = (appContainer ? 1 : 0) + (lpac ? 1 : 0) + (useJob ? 1 : 0) +
                (useHandles ? 1 : 0) + (useChildPolicy ? 1 : 0);
            using var attributes = count != 0 ? new Attributes(count) : null;
            var startup = new Startup {
                Size = count != 0 ? Marshal.SizeOf<Startup>() : Marshal.OffsetOf<Startup>(nameof(Startup.Attributes)).ToInt32(),
                Attributes = attributes?.List ?? IntPtr.Zero
            };
            if (useHandles)
            {
                startup.Flags = UseStandardHandles;
                startup.Input = input.DangerousGetHandle();
                startup.Output = output.DangerousGetHandle();
                startup.Error = error.DangerousGetHandle();
                attributes.Add(HandleList, startup.Input, startup.Output, startup.Error);
            }
            if (job != null) attributes.Add(JobList, job.DangerousGetHandle());
            if (appContainer)
            {
                var groups = Array.ConvertAll(capabilities, sid =>
                    new SidAndAttributes { Sid = attributes.PinSid(sid), Attributes = GroupEnabled });
                attributes.Add(SecurityCapabilities, new Capabilities {
                    Sid = attributes.PinSid(package), Count = (uint)groups.Length,
                    Groups = groups.Length == 0 ? IntPtr.Zero : attributes.Pin(groups)
                });
            }
            if (lpac) attributes.Add(AllApplicationPackagesPolicy, 1u);
            // Only startup comparisons set this DWORD. The ordinary worker is restricted by its job.
            if (useChildPolicy) attributes.Add(ChildProcessPolicy, ChildProcessRestricted);
            if (trial == "NoJobController") GetDesktopWindow();
            string desktopProof = DesktopProof(!controller || trial == "NoJobController");
            // The startup comparisons list tests to reach the harness without running a test body.
            string arguments = childProbe ? "" : diagnostic ? " --list --exact pilot_agent_isolated_child" :
                " --exact pilot_agent_isolated_child --nocapture";
            var command = new StringBuilder("\"" + image + "\"" + arguments);
            bool CanRun() => GetTickCount64() < deadline && !File.Exists(cancel) && (diagnostic || LauncherAlive(lease));
            if (!CanRun()) throw new TimeoutException("Worker launch expired or was cancelled.");
            using var trace = !string.IsNullOrEmpty(loaderLog) ? new LoaderDebugTrace(loaderLog, image, mode, desktopProof) : null;
            if (diagnostic)
                trace.RecordToken($"Startup trial {trial}. Caller: {(callerIsOwner ? "Controller" : "Observer")}. " +
                    $"Caller job: {CurrentProcessInJob()}. " +
                    $"Fixture job: {useJob}. Handle list: {useHandles}. Child policy: {useChildPolicy}. " +
                    $"AppContainer: {appContainer}. Attribute count: {count}.");
            if (useChildPolicy)
                trace.RecordToken($"Child-process policy DWORD 0x{ChildProcessRestricted:X8}, cbSize {sizeof(uint)}.");
            // A windowless console can still start a console host during DLL initialization.
            // Detach all matched startup probes before applying the child-process policy.
            bool detached = diagnostic && !childProbe && trial != "WindowlessChildPolicy";
            uint flags = StartSuspended | UnicodeEnvironment | (detached ? DetachedProcess : NoWindow);
            if (count != 0) flags |= ExtendedStartup;
            if (trace != null) flags |= LoaderDebugTrace.DebugOnlyThisProcess;
            if (diagnostic) trace.RecordToken($"Worker CreateProcessW flags 0x{flags:X8}, lpDesktop NULL, " +
                $"bInheritHandles {useHandles}, explicit Unicode environment.");
            Check(CreateProcessW(image, command, IntPtr.Zero, IntPtr.Zero, useHandles,
                flags, environment, view,
                ref startup, out var process), $"CreateProcessW suspended {mode} worker '{image}', " +
                    $"working directory '{view}', package SID {package}, fixture job {useJob}");
            using var worker = new SafeFileHandle(process.Process, true);
            using var thread = new SafeFileHandle(process.Thread, true);
            Exception primary = null;
            try
            {
                string jobProof = job == null ? "" : VerifyWorkerJob(worker, job, activeLimit);
                if (job != null) trace?.RecordToken(jobProof);
                if (diagnostic)
                {
                    Check(IsInJob(process.Process, IntPtr.Zero, out var inJob), "Read suspended worker job membership");
                    trace.RecordToken($"Suspended worker in any job: {inJob}.");
                    if (trial == "NoJobController" && inJob)
                        throw new InvalidOperationException("The job-free controller's suspended worker is in a job.");
                    if (useChildPolicy)
                    {
                        Check(GetProcessMitigationPolicy(worker, ProcessChildProcessPolicy, out var policy, (UIntPtr)sizeof(uint)),
                            "Read suspended worker child-process policy");
                        if ((policy & ChildProcessRestricted) == 0)
                            throw new InvalidOperationException("The suspended worker's child-process creation is unrestricted.");
                        trace.RecordToken("Suspended worker child-process creation is restricted.");
                    }
                }
                string accessProof = VerifyTokenAndImageAccess(worker, package, image, view, libraries, mode, appContainer, lpac, capabilities);
                string tokenProof = $"Suspended worker token {mode}, capabilities " +
                    (capabilitySids.Length == 0 ? "none." : string.Join(", ", capabilitySids) + ".");
                trace?.RecordToken(tokenProof);
                if (!CanRun()) throw new TimeoutException("Worker launch expired or was cancelled.");
                Check(ResumeThread(thread) != uint.MaxValue, $"ResumeThread for '{image}' (PID {process.ProcessId})");
                while (CanRun())
                {
                    trace?.ReadEvent(worker, process.ProcessId, 10);
                    uint wait = WaitForSingleObject(worker, trace == null || trace.Exited ? 10u : 0u);
                    if (wait == 0 && (trace == null || trace.Exited) && (job == null || Active(job) == 0))
                    {
                        Check(GetExitCodeProcess(worker, out uint code), $"GetExitCodeProcess for '{image}' (PID {process.ProcessId})");
                        if (childProbe)
                            return $"{CheckChildProbeExit(code, activeLimit != 0)}\n{dataProof}\n{accessProof}";
                        if (code != 0)
                            throw new InvalidOperationException($"Sandboxed probe '{image}' (PID {process.ProcessId}, " +
                                $"package SID {package}) exited 0x{code:X8} ({code}) after image access preflight.\n{desktopProof}\n{tokenProof}\n{accessProof}");
                        if (diagnostic)
                            return $"Startup probe exited 0 after suspended access checks.\n{dataProof}\n{accessProof}";
                        using var caller = WindowsIdentity.GetCurrent();
                        string receiptProof = RequireAgentReceipt(Path.Combine(view, "output", "receipt"), owner,
                            package, caller, receiptPipe, deadline);
                        return $"Observer SID {caller.User}, package SID {package}, " +
                            $"worker '{image}' (PID {process.ProcessId}) exited 0 after suspended access checks." +
                            $"\n{desktopProof}\n{tokenProof}\n{jobProof}\nOrdinary launch child-process policy attribute: {useChildPolicy}." +
                            $"\n{dataProof}\n{accessProof}\n{receiptProof}";
                    }
                    if (wait == 0) Thread.Sleep(5);
                    else if (wait != 258) Check(false, $"WaitForSingleObject for '{image}' (PID {process.ProcessId})");
                }
                throw new TimeoutException("Sandboxed worker timed out or its launcher exited.");
            }
            catch (Exception errorDuringRun)
            {
                primary = errorDuringRun;
                throw;
            }
            finally
            {
                try
                {
                    if (job != null && Active(job) != 0) Check(TerminateJobObject(job, 1), $"Terminate worker tree for '{image}'");
                    else if (WaitForSingleObject(worker, 0) == 258)
                        Check(TerminateProcess(worker, 1), $"Terminate worker '{image}' (PID {process.ProcessId})");
                    var cleanupClock = Stopwatch.StartNew();
                    while (trace != null && !trace.Exited && cleanupClock.ElapsedMilliseconds < 5000)
                        trace.ReadEvent(worker, process.ProcessId, 10);
                    if (trace != null && !trace.Exited)
                        throw new TimeoutException($"No exit debug event for terminated worker '{image}' (PID {process.ProcessId}).");
                    uint wait = WaitForSingleObject(worker, (uint)Math.Max(0, 5000 - cleanupClock.ElapsedMilliseconds));
                    if (wait == 258) throw new TimeoutException($"Worker '{image}' (PID {process.ProcessId}) still holds its process and profile after termination.");
                    if (wait != 0) Check(false, $"Wait for terminated worker '{image}' (PID {process.ProcessId})");
                    while (job != null && Active(job) != 0)
                    {
                        long remaining = 5000 - cleanupClock.ElapsedMilliseconds;
                        if (remaining <= 0)
                            throw new TimeoutException($"Worker job for '{image}' still has active processes after termination.");
                        Thread.Sleep((int)Math.Min(10, remaining));
                    }
                }
                catch (Exception cleanup) when (primary != null)
                {
                    throw new AggregateException($"Worker failure: {primary.Message} Cleanup failure: {cleanup.Message}", primary, cleanup);
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(environment);
        }
    }
}

public static class AgentFixtureQuota
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool GetVolumeNameForVolumeMountPointW(string root, StringBuilder volume, uint capacity);

    private const int FileNotFound = 2, PathNotFound = 3, AccessDenied = 5, SharingViolation = 32, DeletePending = 303;

    private static string VolumePath(string directory)
    {
        string root = Path.GetPathRoot(directory);
        // The API returns a volume GUID path of the form \\?\Volume{GUID}\.
        var volume = new StringBuilder(50);
        if (!GetVolumeNameForVolumeMountPointW(root, volume, (uint)volume.Capacity))
        {
            int code = Marshal.GetLastWin32Error();
            throw new Win32Exception(code, $"GetVolumeNameForVolumeMountPointW for '{root}' failed with Win32 {code}.");
        }
        return Path.Combine(volume.ToString(), directory.Substring(root.Length));
    }

    private static int ProbeName(string probe)
    {
        const uint invalidAttributes = uint.MaxValue;
        uint attributes = AgentFixtureNative.GetFileAttributesW(probe);
        if (attributes == invalidAttributes) return Marshal.GetLastWin32Error();
        if ((attributes & (uint)(FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
            throw new IOException($"GetFileAttributesW for '{probe}' found unexpected attributes 0x{attributes:X}.");
        return 0;
    }

    private static void RequireQuotaParent(string parent)
    {
        uint attributes = AgentFixtureNative.GetFileAttributesW(parent);
        if (attributes == uint.MaxValue)
        {
            int code = Marshal.GetLastWin32Error();
            throw new Win32Exception(code, $"GetFileAttributesW for quota parent '{parent}' failed with Win32 {code}.");
        }
        if ((attributes & (uint)(FileAttributes.Directory | FileAttributes.ReparsePoint)) != (uint)FileAttributes.Directory)
            throw new IOException($"Quota parent '{parent}' must be an ordinary directory (attributes 0x{attributes:X}).");
    }

    private static ulong ProbeAllocation(SafeFileHandle handle, string path, ulong offset)
    {
        if (!AgentFixtureNative.GetFileInformationByHandleEx(handle, 1, out var state, (uint)Marshal.SizeOf<AgentFixtureNative.FileStandardInfo>()))
        {
            int code = Marshal.GetLastWin32Error();
            throw new Win32Exception(code, $"GetFileInformationByHandleEx(FileStandardInfo) for '{path}' at " +
                $"offset {offset} failed with Win32 {code}.");
        }
        if (state.EndOfFile < 0 || (ulong)state.EndOfFile != offset || state.AllocationSize < 0)
            throw new IOException($"Unexpected allocation {state.AllocationSize} or EOF {state.EndOfFile} for '{path}' at {offset}.");
        return (ulong)state.AllocationSize;
    }

    public static bool IsMeasuredCharge(ulong offset, ulong unit, ulong allocation,
        ulong callerUsed, ulong physicalUsed, ulong callerRemaining)
    {
        if (unit == 0 || allocation % unit != 0 || allocation < offset ||
            allocation > physicalUsed || callerUsed > physicalUsed) return false;
        // Caller-visible free space bottoms out at zero. A last successful
        // allocation can exceed the initial headroom by one measured unit.
        return callerUsed >= allocation || (callerRemaining == 0 && allocation - callerUsed <= unit);
    }

    public static bool IsBoundaryRefusal(int hresult, ulong baseline, ulong verifiedCharge, ulong unit,
        ulong attempted, ulong before, ulong atRefusal, ulong physical)
    {
        return (hresult == unchecked((int)0x80070070) || hresult == unchecked((int)0x8007050F)) &&
            attempted == unit && verifiedCharge > 0 && before < unit && atRefusal == before &&
            before <= baseline && verifiedCharge == baseline - before && physical >= attempted;
    }

    public static string RunProbe(string directory, int unit, ulong limit, SecurityIdentifier observer)
    {
        string volumeDirectory = VolumePath(directory);
        RequireQuotaParent(volumeDirectory);
        var (baseline, physical) = AgentFixturePaths.DiskSpace(volumeDirectory);
        if (unit <= 0 || baseline / (ulong)unit < 2 || baseline > limit ||
            physical < baseline || physical - baseline < (ulong)unit)
            throw new IOException($"Quota fixture '{directory}' measured {baseline} caller bytes, " +
                $"{physical} physical bytes, limit {limit}, unit {unit}.");

        string name = "quota-probe-" + Guid.NewGuid().ToString("N");
        string probe = Path.Combine(volumeDirectory, name);
        string displayPath = Path.Combine(directory, name);
        // Use the GUID path for both the file and accounting. A reassigned
        // drive letter cannot make a missing name on another volume qualify.
        string refusal = null;
        ulong atRefusal;
        int code;
        try
        {
            using var file = new FileStream(probe, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 1,
                FileOptions.WriteThrough | FileOptions.DeleteOnClose);
            if (file.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) != observer)
                throw new UnauthorizedAccessException($"Expected NTFS to assign '{displayPath}' to observer SID {observer}.");
            const FileAttributes unsupported = FileAttributes.SparseFile | FileAttributes.Compressed;
            if ((File.GetAttributes(file.SafeFileHandle) & unsupported) != 0)
                throw new IOException($"Expected an ordinary quota probe file at '{displayPath}'.");
            (refusal, atRefusal, code) = WriteToQuotaBoundary(file, displayPath, volumeDirectory, baseline, physical, unit);
        }
        catch (Exception closeError) when (refusal != null)
        {
            throw new IOException($"{refusal} Close '{displayPath}' failed with HRESULT " +
                $"0x{closeError.HResult:X8}. {closeError.Message}", closeError);
        }
        string release = ObserveProbeRelease(probe, displayPath, baseline, atRefusal, 10000, refusal);
        return $"{observer} {baseline} {physical} Win32 {code} (observer PID {Environment.ProcessId})\n{refusal}\n{release}";
    }

    private static (string Refusal, ulong Caller, int Code) WriteToQuotaBoundary(FileStream file, string displayPath,
        string volumeDirectory, ulong baseline, ulong physicalBaseline, int unit)
    {
        (string Detail, ulong Caller, ulong Volume) InspectFailure(string operation, IOException error,
            ulong offset, ulong count, ulong before)
        {
            string attempt = $"{operation} '{displayPath}' at offset {offset}, attempted {count} allocation bytes, " +
                $"caller before {before}, HRESULT 0x{error.HResult:X8}";
            try
            {
                var (caller, volume) = AgentFixturePaths.DiskSpace(volumeDirectory);
                return ($"{attempt}, caller at refusal {caller}, physical at refusal {volume}.", caller, volume);
            }
            catch (Exception queryError)
            {
                throw new IOException(attempt + ". Measuring space at refusal failed. " + queryError.Message,
                    new AggregateException(error, queryError));
            }
        }

        // One cluster establishes the charge. Aligned bulk writes then use
        // only measured headroom. The denial attempt is exactly one cluster.
        var bytes = new byte[Math.Max(unit, (1024 * 1024 / unit) * unit)];
        System.Security.Cryptography.RandomNumberGenerator.Fill(bytes);
        ulong before = baseline, verifiedCharge = 0, allocation = 0, physicalUsed = 0;
        // Include the successful write that crosses the reported headroom
        // and allow the next single-unit write to test the actual refusal.
        for (ulong offset = 0; offset <= baseline || offset - baseline <= (ulong)unit;)
        {
            ulong unitsLeft = before / (ulong)unit;
            ulong count = offset == 0 || unitsLeft <= 1 ? (ulong)unit :
                Math.Min((ulong)bytes.Length, (unitsLeft - 1) * (ulong)unit);
            try
            {
                file.Write(bytes, 0, (int)count);
            }
            catch (IOException error)
            {
                var (refusal, atRefusal, volumeFree) = InspectFailure("Write", error, offset, count, before);
                if (!IsBoundaryRefusal(error.HResult, baseline, verifiedCharge, (ulong)unit, count, before, atRefusal, volumeFree))
                    throw new IOException($"Quota write did not establish the measured boundary for '{displayPath}'. {refusal}", error);
                if (ProbeAllocation(file.SafeFileHandle, displayPath, offset) != allocation)
                    throw new IOException($"Allocation changed at quota refusal. {refusal}", error);
                return ($"{refusal} Verified charge {verifiedCharge}, allocation unit {unit}, " +
                    $"file allocation {allocation}, physical growth {physicalUsed}.", atRefusal, error.HResult & 0xffff);
            }
            try { file.Flush(true); }
            catch (IOException error)
            {
                var (failure, _, _) = InspectFailure("Flush after write", error, offset, count, before);
                throw new IOException(failure + " " + error.Message, error);
            }
            offset += count;
            allocation = ProbeAllocation(file.SafeFileHandle, displayPath, offset);
            ulong physical;
            try { (before, physical) = AgentFixturePaths.DiskSpace(volumeDirectory); }
            catch (Exception queryError)
            {
                throw new IOException($"Measure quota charge for '{displayPath}' after writing through offset {offset}. " +
                    queryError.Message, queryError);
            }
            if (before > baseline || physical > physicalBaseline ||
                !IsMeasuredCharge(offset, (ulong)unit, allocation, baseline - before, physicalBaseline - physical, before))
                throw new IOException($"Quota charge for '{displayPath}' after writing {offset} bytes, allocation {allocation}: " +
                    $"caller free {baseline} to {before}, physical free {physicalBaseline} to {physical}.");
            verifiedCharge = baseline - before;
            physicalUsed = physicalBaseline - physical;
        }
        throw new InvalidOperationException($"Quota probe '{displayPath}' exhausted its measured write range.");
    }

    private static string ObserveProbeRelease(string probe, string displayPath, ulong baseline, ulong atRefusal,
        int timeoutMilliseconds, string refusal)
    {
        string parent = Path.GetDirectoryName(probe);
        Task<string> holders = null;
        return WaitForQuotaRelease(displayPath, baseline, atRefusal, timeoutMilliseconds, refusal, () =>
        {
            int code = ProbeName(probe);
            if (code == 0 || code == DeletePending || code == SharingViolation || code == AccessDenied)
                holders ??= Task.Run(() => DescribeProbeUsers(displayPath));
            if (code == FileNotFound) RequireQuotaParent(parent);
            return code;
        }, () => AgentFixturePaths.DiskSpace(parent).Caller, () =>
            holders == null ? "" : holders.IsCompletedSuccessfully ? holders.Result :
            holders.IsFaulted ? $" Restart Manager query for '{displayPath}' failed. {holders.Exception.GetBaseException().Message}" :
            $" Restart Manager query for '{displayPath}' was {holders.Status} at the end of the poll.");
    }

    public static string WaitForQuotaRelease(string probe, ulong baseline, ulong atRefusal, int timeoutMilliseconds,
        string refusal, Func<int> lookup, Func<ulong> query, Func<string> holders)
    {
        var clock = Stopwatch.StartNew();
        ulong first = 0, last = 0, min = ulong.MaxValue, max = 0;
        int reads = 0, lastCode = -1;
        var outcomes = new Dictionary<int, int>();
        string Observation() =>
            $"Quota release for '{probe}' after {clock.ElapsedMilliseconds} ms " +
            $"(name samples {string.Join(", ", outcomes.Select(sample => $"{DescribeName(sample.Key)} × {sample.Value}"))}, last {DescribeName(lastCode)}; " +
            $"expected {baseline}, at refusal {atRefusal} caller bytes; " +
            (reads == 0 ? "0 quota samples)." :
                $"{reads} quota samples, first {first}, last {last}, range {min} to {max} caller bytes).") + holders();

        while (true)
        {
            try
            {
                lastCode = lookup();
                outcomes.TryGetValue(lastCode, out int seen);
                outcomes[lastCode] = seen + 1;
                if (lastCode != 0 && lastCode != FileNotFound && lastCode != DeletePending &&
                    lastCode != SharingViolation && lastCode != AccessDenied)
                    throw new Win32Exception(lastCode, $"GetFileAttributesW for '{probe}': {DescribeName(lastCode)}.");
                last = query();
                if (reads++ == 0) first = last;
                min = Math.Min(min, last);
                max = Math.Max(max, last);
            }
            catch (Exception error)
            {
                throw new IOException($"{refusal} {Observation()} {error.Message}", error);
            }
            if (lastCode == FileNotFound && last == baseline && clock.ElapsedMilliseconds <= timeoutMilliseconds)
                return Observation();
            long remaining = timeoutMilliseconds - clock.ElapsedMilliseconds;
            if (remaining <= 0)
                throw new TimeoutException($"{refusal} {Observation()}");
            Thread.Sleep((int)Math.Min(50, remaining));
        }
    }

    private static string DescribeName(int code) => code switch
    {
        -1 => "unmeasured",
        0 => "visible",
        FileNotFound => "absent (Win32 2)",
        PathNotFound => "parent path missing (Win32 3)",
        AccessDenied => "access denied or delete pending (Win32 5)",
        SharingViolation => "sharing violation (Win32 32)",
        DeletePending => "delete pending (Win32 303)",
        _ => $"unexpected Win32 {code}"
    };

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct RestartProcess
    {
        public uint Pid;
        public System.Runtime.InteropServices.ComTypes.FILETIME Started;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string Name;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string Service;
        public uint Type, Status, Session;
        public int Restartable;
    }

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int RmStartSession(out uint session, int flags, StringBuilder key);
    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int RmRegisterResources(uint session, uint files, string[] paths,
        uint apps, IntPtr processes, uint services, IntPtr serviceNames);
    [DllImport("rstrtmgr.dll")]
    private static extern int RmGetList(uint session, out uint needed, ref uint count,
        [In, Out] RestartProcess[] processes, out uint rebootReasons);
    [DllImport("rstrtmgr.dll")]
    private static extern int RmEndSession(uint session);

    private static string DescribeProbeUsers(string path)
    {
        const int moreData = 234;
        int result = RmStartSession(out uint session, 0, new StringBuilder(33));
        string Error(string operation, int code) => $" {operation} for '{path}' returned Win32 {code}.";
        if (result != 0) return Error("RmStartSession", result);
        string QueryProcesses()
        {
            int status = RmRegisterResources(session, 1, new[] { path }, 0, IntPtr.Zero, 0, IntPtr.Zero);
            if (status != 0) return Error("RmRegisterResources", status);
            uint count = 0;
            status = RmGetList(session, out uint needed, ref count, null, out _);
            if (status == moreData)
            {
                var processes = new RestartProcess[checked((int)needed)];
                count = needed;
                status = RmGetList(session, out needed, ref count, processes, out _);
                if (status == 0 && count != 0)
                {
                    var names = new List<string>();
                    for (int i = 0; i < count; i++)
                    {
                        var process = processes[i];
                        long started = ((long)process.Started.dwHighDateTime << 32) | (uint)process.Started.dwLowDateTime;
                        names.Add($"PID {process.Pid} ({process.Name}, service '{process.Service}', start FILETIME {started})");
                    }
                    return $" Restart Manager users of '{path}': {string.Join(", ", names)}.";
                }
            }
            return status == 0 ? $" Restart Manager found no users of '{path}'." : Error("RmGetList", status);
        }

        string observation;
        int end;
        try { observation = QueryProcesses(); }
        finally { end = RmEndSession(session); }
        return observation + (end == 0 ? "" : Error("RmEndSession", end));
    }

    private static readonly Guid DiskQuotaControl = new("7988b571-ec89-11cf-9c00-00aa00a14f56");
    private static readonly Guid DiskQuotaControlInterface = new("7988b572-ec89-11cf-9c00-00aa00a14f56");
    private const uint Track = 1;
    private const uint Enforce = 2;
    private const uint StateMask = 3;
    private const uint FileStateMask = 0x300; // incomplete or rebuilding
    private const uint NoNameResolution = 0;

    [DllImport("ole32.dll", ExactSpelling = true)]
    private static extern int CoInitializeEx(IntPtr reserved, uint flags);
    [DllImport("ole32.dll", ExactSpelling = true)]
    private static extern void CoUninitialize();
    [DllImport("ole32.dll", ExactSpelling = true)]
    private static extern int CoCreateInstance(in Guid clsid, IntPtr outer, uint context,
        in Guid iid, out IntPtr instance);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate int Initialize(IntPtr self, [MarshalAs(UnmanagedType.LPWStr)] string root, int writable);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate int SetState(IntPtr self, uint state);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate int GetState(IntPtr self, out uint state);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate int UserBySid(IntPtr self, [In, MarshalAs(UnmanagedType.LPArray)] byte[] sid, uint resolution, out IntPtr user);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate int GetBytes(IntPtr self, out long bytes);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate int SetBytes(IntPtr self, long bytes, int writeThrough);

    // Vtable order from dskquota.h. The control inherits IConnectionPointContainer,
    // so its methods start after IUnknown and two connection point methods.
    private const int InitializeSlot = 5, SetQuotaStateSlot = 6, GetQuotaStateSlot = 7,
        GetDefaultQuotaLimitSlot = 14, AddUserSidSlot = 16, FindUserSidSlot = 19;
    // The user interface inherits IUnknown.
    private const int GetQuotaThresholdSlot = 7, GetQuotaLimitSlot = 9,
        SetQuotaThresholdSlot = 14, SetQuotaLimitSlot = 15;

    private static T Method<T>(IntPtr instance, int slot) where T : Delegate =>
        Marshal.GetDelegateForFunctionPointer<T>(Marshal.ReadIntPtr(Marshal.ReadIntPtr(instance), slot * IntPtr.Size));

    private static void Check(int result, string call, string root)
    {
        if (result != 0) throw new COMException($"{call} on {root} failed with HRESULT 0x{result:X8}.", result);
    }

    private static void Ready(IntPtr control, string root, uint expected)
    {
        var getState = Method<GetState>(control, GetQuotaStateSlot);
        var timer = System.Diagnostics.Stopwatch.StartNew();
        while (true)
        {
            Check(getState(control, out uint state), "IDiskQuotaControl::GetQuotaState", root);
            if ((state & StateMask) != expected)
                throw new InvalidOperationException($"Unexpected quota state on {root} (0x{state:X}, expected {expected}).");
            if ((state & FileStateMask) == 0) return;
            if (timer.Elapsed >= TimeSpan.FromSeconds(30))
                throw new TimeoutException($"Quota information on {root} did not finish rebuilding (state 0x{state:X}).");
            Thread.Sleep(250);
        }
    }

    public static void Configure(string root, SecurityIdentifier sid, long limit, long threshold) =>
        WithQuota(root, sid, limit, threshold, true);

    public static void Verify(string root, SecurityIdentifier sid, long limit, long threshold) =>
        WithQuota(root, sid, limit, threshold, false);

    private static void WithQuota(string root, SecurityIdentifier sid, long limit, long threshold, bool configure)
    {
        // Use the documented drive-root spelling for Initialize, e.g. G:\.
        if (root.Length != 3 || root[0] is not (>= 'A' and <= 'Z' or >= 'a' and <= 'z') ||
            root[1] != ':' || root[2] != '\\')
            throw new ArgumentException($"Expected a drive-letter volume root, received '{root}'.", nameof(root));
        byte[] binarySid = new byte[sid.BinaryLength];
        sid.GetBinaryForm(binarySid, 0);
        int apartment = CoInitializeEx(IntPtr.Zero, 0); // multithreaded
        if (apartment < 0 && apartment != unchecked((int)0x80010106)) // PowerShell already initialized an STA
            Check(apartment, "CoInitializeEx", root);
        try
        {
            Check(CoCreateInstance(in DiskQuotaControl, IntPtr.Zero, 1, in DiskQuotaControlInterface, out IntPtr control),
                "CoCreateInstance(CLSID_DiskQuotaControl, IDiskQuotaControl)", root);
            try
            {
                Check(Method<Initialize>(control, InitializeSlot)(control, root, configure ? 1 : 0),
                    "IDiskQuotaControl::Initialize", root);
                if (configure)
                {
                    var setState = Method<SetState>(control, SetQuotaStateSlot);
                    Check(setState(control, Track), "IDiskQuotaControl::SetQuotaState(TRACK)", root);
                    Ready(control, root, Track);
                    Check(Method<UserBySid>(control, AddUserSidSlot)(control, binarySid, NoNameResolution, out IntPtr user),
                        $"IDiskQuotaControl::AddUserSid({sid})", root);
                    try
                    {
                        Check(Method<SetBytes>(user, SetQuotaThresholdSlot)(user, threshold, 1),
                            "IDiskQuotaUser::SetQuotaThreshold", root);
                        Check(Method<SetBytes>(user, SetQuotaLimitSlot)(user, limit, 1),
                            "IDiskQuotaUser::SetQuotaLimit", root);
                    }
                    finally { Marshal.Release(user); }
                    Check(setState(control, Enforce), "IDiskQuotaControl::SetQuotaState(ENFORCE)", root);
                }

                Ready(control, root, Enforce);
                Check(Method<UserBySid>(control, FindUserSidSlot)(control, binarySid, NoNameResolution, out IntPtr found),
                    $"IDiskQuotaControl::FindUserSid({sid})", root);
                try
                {
                    Check(Method<GetBytes>(found, GetQuotaLimitSlot)(found, out long actualLimit),
                        "IDiskQuotaUser::GetQuotaLimit", root);
                    Check(Method<GetBytes>(found, GetQuotaThresholdSlot)(found, out long actualThreshold),
                        "IDiskQuotaUser::GetQuotaThreshold", root);
                    Check(Method<GetBytes>(control, GetDefaultQuotaLimitSlot)(control, out long defaultLimit),
                        "IDiskQuotaControl::GetDefaultQuotaLimit", root);
                    if (actualLimit != limit || actualThreshold != threshold || defaultLimit == limit)
                        throw new InvalidOperationException($"Unexpected quota entry for {sid} on {root} " +
                            $"(limit {actualLimit}, threshold {actualThreshold}, default {defaultLimit}).");
                }
                finally { Marshal.Release(found); }
            }
            finally { Marshal.Release(control); }
        }
        finally { if (apartment >= 0) CoUninitialize(); }
    }
}
