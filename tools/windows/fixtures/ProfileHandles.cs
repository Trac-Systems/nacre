using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

public static class AgentFixtureProfileHandles
{
    private const int SystemExtendedHandleInformation = 64;
    private const int ObjectNameInformation = 1, ObjectTypeInformation = 2;
    private const int InfoLengthMismatch = unchecked((int)0xc0000004);
    private const int BufferTooSmall = unchecked((int)0xc0000023);
    private const int BufferOverflow = unchecked((int)0x80000005);

    [StructLayout(LayoutKind.Sequential)]
    private struct HandleEntry
    {
        public IntPtr Object, ProcessId, Handle;
        public uint Access;
        public ushort CreatorBackTraceIndex, TypeIndex;
        public uint Attributes, Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UnicodeString
    {
        public ushort Length, MaximumLength;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenPrivileges
    {
        public uint Count, LuidLow;
        public int LuidHigh;
        public uint Attributes;
    }

    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(int type, IntPtr buffer, int bytes, out int required);
    [DllImport("ntdll.dll")]
    private static extern int NtQueryObject(SafeHandle handle, int type, IntPtr buffer, int bytes, out int required);
    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeFileHandle OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DuplicateHandle(SafeFileHandle source, IntPtr handle, IntPtr target,
        out SafeFileHandle copy, uint access, bool inherit, uint options);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessTimes(SafeFileHandle process, out long created, out long exited,
        out long kernel, out long user);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool QueryFullProcessImageNameW(SafeFileHandle process, uint flags,
        StringBuilder image, ref int length);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out SafeAccessTokenHandle token);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool LookupPrivilegeValueW(string system, string name, out long luid);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(SafeAccessTokenHandle token, bool disableAll,
        ref TokenPrivileges privileges, int size, IntPtr previous, IntPtr required);

    // This runs only inside the disposable scan process. The privilege never changes on the controller.
    private static int EnableDebugPrivilege()
    {
        bool opened = OpenProcessToken(GetCurrentProcess(), 0x28, out var token); // QUERY | ADJUST_PRIVILEGES
        int error = Marshal.GetLastWin32Error();
        using (token)
        {
            if (!opened) return error;
            if (!LookupPrivilegeValueW(null, "SeDebugPrivilege", out var luid)) return Marshal.GetLastWin32Error();
            var privilege = new TokenPrivileges
            {
                Count = 1, LuidLow = unchecked((uint)luid), LuidHigh = (int)(luid >> 32), Attributes = 2
            };
            AdjustTokenPrivileges(token, false, ref privilege, 0, IntPtr.Zero, IntPtr.Zero);
            return Marshal.GetLastWin32Error(); // Also reports ERROR_NOT_ALL_ASSIGNED on API success.
        }
    }

    private static bool NeedsBuffer(int status) =>
        status == InfoLengthMismatch || status == BufferTooSmall || status == BufferOverflow;

    private static string QueryText(SafeHandle handle, int type)
    {
        int bytes = 512;
        // The native string length is a USHORT. Retry once with the exact reported buffer size.
        const int maxObjectTextBytes = ushort.MaxValue + 512; // Includes object information metadata.
        for (int attempt = 0; attempt < 2; attempt++)
        {
            IntPtr buffer = Marshal.AllocHGlobal(bytes);
            try
            {
                int status = NtQueryObject(handle, type, buffer, bytes, out var required);
                if (NeedsBuffer(status) && required > bytes && required <= maxObjectTextBytes)
                {
                    bytes = required;
                    continue;
                }
                if (status != 0)
                    throw new IOException($"NtQueryObject({type}) returned NTSTATUS 0x{status:X8}.");

                var value = Marshal.PtrToStructure<UnicodeString>(buffer);
                if (value.Length == 0) return string.Empty;
                long offset = value.Buffer.ToInt64() - buffer.ToInt64();
                if (value.Length % 2 != 0 || offset < Marshal.SizeOf<UnicodeString>() || offset > bytes - value.Length)
                    throw new InvalidDataException("NtQueryObject returned an invalid Unicode string.");
                return Marshal.PtrToStringUni(value.Buffer, value.Length / 2);
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        throw new IOException("NtQueryObject's required buffer size changed during the query.");
    }

    private static Dictionary<int, List<IntPtr>> KeyHandles(Stopwatch clock, TimeSpan budget)
    {
        // Find this boot's Key type index through a known, owned registry handle.
        using var sample = Registry.LocalMachine.OpenSubKey("SOFTWARE");
        if (sample == null) throw new IOException("Could not open the registry key used to identify the Key object type.");
        IntPtr sampleHandle = sample.Handle.DangerousGetHandle();

        int bytes = 64 * 1024;
        int header = 2 * IntPtr.Size;
        int stride = Marshal.SizeOf<HandleEntry>();
        while (clock.Elapsed < budget)
        {
            IntPtr buffer = Marshal.AllocHGlobal(bytes);
            try
            {
                int status = NtQuerySystemInformation(SystemExtendedHandleInformation, buffer, bytes, out var required);
                if (NeedsBuffer(status))
                {
                    bytes = checked(Math.Max(bytes * 2, required));
                    continue;
                }
                if (status != 0)
                    throw new IOException($"SystemExtendedHandleInformation returned NTSTATUS 0x{status:X8}.");
                long count = Marshal.ReadIntPtr(buffer).ToInt64();
                if (required == 0) required = bytes;
                if (required < header || required > bytes || count < 0 || count > (required - header) / stride)
                    throw new InvalidDataException("SystemExtendedHandleInformation returned an invalid handle table.");

                int typeIndex = -1;
                for (int i = 0; i < count; i++)
                {
                    if (clock.Elapsed >= budget)
                        throw new TimeoutException("Timed out identifying the Key object type in the system handle snapshot.");
                    var entry = Marshal.PtrToStructure<HandleEntry>(IntPtr.Add(buffer, header + i * stride));
                    if (entry.ProcessId.ToInt64() == Environment.ProcessId && entry.Handle == sampleHandle)
                    {
                        typeIndex = entry.TypeIndex;
                        break;
                    }
                }
                if (typeIndex < 0) throw new InvalidDataException("The known Key handle was missing from the system table.");

                var byPid = new Dictionary<int, List<IntPtr>>();
                for (int i = 0; i < count; i++)
                {
                    if (clock.Elapsed >= budget)
                        throw new TimeoutException("Timed out filtering the system handle snapshot.");
                    var entry = Marshal.PtrToStructure<HandleEntry>(IntPtr.Add(buffer, header + i * stride));
                    if (entry.TypeIndex != typeIndex) continue;
                    int pid = entry.ProcessId.ToInt32();
                    if (!byPid.TryGetValue(pid, out var handles)) byPid.Add(pid, handles = new List<IntPtr>());
                    handles.Add(entry.Handle);
                }
                return byPid;
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        throw new TimeoutException("Timed out acquiring the system handle snapshot.");
    }

    private static bool IsUnder(string name, string root) =>
        name.Equals(root, StringComparison.OrdinalIgnoreCase) ||
        name.StartsWith(root + @"\", StringComparison.OrdinalIgnoreCase);

    public static bool IsObserverKey(string name, string sid)
    {
        string root = @"\REGISTRY\USER\" + sid;
        return IsUnder(name, root) || IsUnder(name, root + "_Classes");
    }

    private static string ImagePath(SafeFileHandle process)
    {
        // The NT Unicode path limit is expressed in bytes.
        var image = new StringBuilder(ushort.MaxValue / sizeof(char));
        int length = image.Capacity;
        if (!QueryFullProcessImageNameW(process, 0, image, ref length)) return null;
        return image.ToString();
    }

    public static object Scan(string sid, int budgetMs, int perHandleMs)
    {
        var clock = Stopwatch.StartNew();
        var budget = TimeSpan.FromMilliseconds(budgetMs);
        int debugError = EnableDebugPrivilege();
        long snapshotStarted = DateTime.UtcNow.ToFileTimeUtc();
        var candidates = KeyHandles(clock, budget);
        int total = candidates.Values.Sum(handles => handles.Count);
        int examined = 0, disappeared = 0, unresolved = 0, timedOut = 0;
        var holders = new List<object>();
        var errors = new Dictionary<(int Pid, string Reason), int>();

        void RecordError(int pid, string reason, int count = 1)
        {
            var key = (pid, reason);
            errors.TryGetValue(key, out var previous);
            errors[key] = previous + count;
            unresolved += count;
        }

        foreach (var group in candidates)
        {
            if (clock.Elapsed >= budget) break;
            int pid = group.Key;
            using var process = OpenProcess(0x1040, false, pid); // DUP_HANDLE | QUERY_LIMITED_INFORMATION
            if (process.IsInvalid)
            {
                int error = Marshal.GetLastWin32Error();
                examined += group.Value.Count;
                if (error == 87 && pid != 0) disappeared += group.Value.Count; // The process exited.
                else RecordError(pid, $"OpenProcess Win32 {error}", group.Value.Count);
                continue;
            }
            if (!GetProcessTimes(process, out long created, out _, out _, out _))
            {
                int error = Marshal.GetLastWin32Error();
                examined += group.Value.Count;
                RecordError(pid, $"GetProcessTimes Win32 {error}", group.Value.Count);
                continue;
            }
            if (created > snapshotStarted)
            {
                examined += group.Value.Count;
                RecordError(pid, "Process started during or after the handle snapshot", group.Value.Count);
                continue;
            }

            string imagePath = null;
            foreach (IntPtr source in group.Value)
            {
                var remaining = budget - clock.Elapsed;
                if (remaining <= TimeSpan.Zero) break;
                examined++;
                // SAME_ACCESS, never CLOSE_SOURCE. Only the diagnostic copy is owned by this process.
                if (!DuplicateHandle(process, source, GetCurrentProcess(), out var copy, 0, false, 2))
                {
                    int error = Marshal.GetLastWin32Error();
                    copy?.Dispose();
                    if (error == 6) disappeared++; // The handle was closed after the snapshot.
                    else RecordError(pid, $"DuplicateHandle Win32 {error}");
                    continue;
                }

                // Recheck the duplicate's type in case Windows reused the handle value after the snapshot.
                // The task owns the copy through the query. A stalled task loses every handle at process exit.
                var query = Task.Run(() =>
                {
                    using (copy)
                    {
                        if (QueryText(copy, ObjectTypeInformation) != "Key") return null;
                        return QueryText(copy, ObjectNameInformation);
                    }
                });
                remaining = budget - clock.Elapsed;
                try
                {
                    if (!query.Wait(Math.Max(0, Math.Min(perHandleMs, (int)remaining.TotalMilliseconds))))
                    {
                        timedOut++;
                        RecordError(pid, "NtQueryObject timed out");
                        continue;
                    }
                    string name = query.Result;
                    if (name == null) { disappeared++; continue; }
                    if (name.Length == 0) { RecordError(pid, "Registry key has no object name"); continue; }
                    if (!IsObserverKey(name, sid)) continue;
                    imagePath ??= ImagePath(process);
                    holders.Add(new
                    {
                        pid, image = imagePath == null ? null : Path.GetFileName(imagePath),
                        image_path = imagePath, created_filetime = created, key_name = name
                    });
                    if (imagePath == null) RecordError(pid, "Could not read the holder image");
                }
                catch (AggregateException error) { RecordError(pid, error.GetBaseException().Message); }
            }
        }

        return new
        {
            matches = holders.ToArray(), key_handles = total, examined, disappeared, unresolved,
            timed_out = timedOut, unexamined = total - examined, debug_privilege_win32 = debugError,
            issues = errors.Select(pair => new { pid = pair.Key.Pid, reason = pair.Key.Reason, count = pair.Value }).ToArray(),
            budget_ms = budgetMs, per_handle_ms = perHandleMs, elapsed_ms = clock.ElapsedMilliseconds
        };
    }
}
