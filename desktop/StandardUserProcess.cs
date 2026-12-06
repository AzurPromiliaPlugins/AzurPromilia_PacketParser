using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;

internal static class StandardUserProcess
{
    // This bootstrap never loads plugin files. The child checks its effective token
    // before loading Python and again before loading a managed plugin assembly.
    internal static int Run(int port, string nonce, int ownerPid)
    {
        using (var owner = Process.GetProcessById(ownerPid))
        {
            var ownerHandle = owner.Handle;
            IntPtr job = IntPtr.Zero;
            var child = new ProcessInformation();
            try
            {
                job = CreateJobObject(IntPtr.Zero, null);
                if (job == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
                var limits = new JobLimits();
                limits.Basic.Flags = 0x2000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                if (!SetInformationJobObject(job, 9, ref limits, Marshal.SizeOf(typeof(JobLimits))))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                string exe = Assembly.GetExecutingAssembly().Location;
                var command = new StringBuilder("\"" + exe + "\" --user-worker " +
                    port.ToString(CultureInfo.InvariantCulture) + " " + nonce + " " + ownerPid.ToString(CultureInfo.InvariantCulture));
                child = StartDesktopWorker(exe, command);
                if (!AssignProcessToJobObject(job, child.Process) || ResumeThread(child.Thread) == UInt32.MaxValue)
                {
                    var error = Marshal.GetLastWin32Error();
                    TerminateProcess(child.Process, 1);
                    throw new Win32Exception(error);
                }
                var outcome = WaitForMultipleObjects(2, new[] { child.Process, ownerHandle }, false, UInt32.MaxValue);
                if (outcome != 0)
                {
                    TerminateProcess(child.Process, 1);
                    if (outcome != 1) throw new Win32Exception(Marshal.GetLastWin32Error());
                    return 1;
                }
                uint code;
                if (!GetExitCodeProcess(child.Process, out code))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                return unchecked((int)code);
            }
            finally
            {
                if (child.Thread != IntPtr.Zero) CloseHandle(child.Thread);
                if (child.Process != IntPtr.Zero) CloseHandle(child.Process);
                if (job != IntPtr.Zero) CloseHandle(job);
            }
        }
    }

    private static ProcessInformation StartDesktopWorker(string exe, StringBuilder command)
    {
        const uint ProcessCreateProcess = 0x0080;
        const uint ProcessQueryLimitedInformation = 0x1000;
        const uint TokenDuplicate = 0x0002;
        const uint TokenQuery = 0x0008;
        const uint CreateSuspended = 0x00000004;
        const uint CreateUnicodeEnvironment = 0x00000400;
        const uint ExtendedStartupInfoPresent = 0x00080000;
        const uint CreateNoWindow = 0x08000000;
        var parentProcessAttribute = new IntPtr(0x00020000);

        // Inherit the interactive shell's security context, including when UAC
        // used a different account to elevate the parser.
        var shell = GetShellWindow();
        uint shellPid;
        if (shell == IntPtr.Zero || GetWindowThreadProcessId(shell, out shellPid) == 0)
            throw new InvalidOperationException("No Windows desktop shell is available for the standard-user plugin worker.");
        var process = OpenProcess(ProcessCreateProcess | ProcessQueryLimitedInformation, false, shellPid);
        if (process == IntPtr.Zero)
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not open the Windows desktop shell for plugins.");
        IntPtr token = IntPtr.Zero;
        IntPtr environment = IntPtr.Zero;
        IntPtr attributes = IntPtr.Zero;
        IntPtr parent = IntPtr.Zero;
        bool initialized = false;
        try
        {
            if (!OpenProcessToken(process, TokenDuplicate | TokenQuery, out token))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not open the Windows desktop shell's token for plugins.");
            ExecutionLevel.RequireStandardUser(token);
            if (!CreateEnvironmentBlock(out environment, token, false))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not create the desktop user's environment for plugins.");

            IntPtr size = IntPtr.Zero;
            InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
            if (size == IntPtr.Zero)
                throw new Win32Exception(Marshal.GetLastWin32Error());
            attributes = Marshal.AllocHGlobal(size);
            initialized = InitializeProcThreadAttributeList(attributes, 1, 0, ref size);
            if (!initialized)
                throw new Win32Exception(Marshal.GetLastWin32Error());
            parent = Marshal.AllocHGlobal(IntPtr.Size);
            Marshal.WriteIntPtr(parent, process);
            if (!UpdateProcThreadAttribute(attributes, 0, parentProcessAttribute, parent,
                new IntPtr(IntPtr.Size), IntPtr.Zero, IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not select the Windows desktop shell for the plugin worker.");

            var startup = new StartupInfoEx { Attributes = attributes };
            startup.Info.Size = Marshal.SizeOf(typeof(StartupInfoEx));
            ProcessInformation child;
            if (!CreateProcessW(exe, command, IntPtr.Zero, IntPtr.Zero, false,
                CreateSuspended | CreateUnicodeEnvironment | ExtendedStartupInfoPresent | CreateNoWindow,
                environment, Path.GetDirectoryName(exe), ref startup, out child))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not start the standard-user plugin worker.");
            return child;
        }
        finally
        {
            if (initialized) DeleteProcThreadAttributeList(attributes);
            Marshal.FreeHGlobal(attributes);
            Marshal.FreeHGlobal(parent);
            if (environment != IntPtr.Zero) DestroyEnvironmentBlock(environment);
            if (token != IntPtr.Zero) CloseHandle(token);
            CloseHandle(process);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfo
    {
        public int Size;
        public IntPtr Reserved, Desktop, Title;
        public int X, Y, XSize, YSize, XCount, YCount, Fill, Flags;
        public short Show, ReservedSize;
        public IntPtr ReservedBytes, Input, Output, Error;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfoEx { public StartupInfo Info; public IntPtr Attributes; }
    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation { public IntPtr Process, Thread; public uint Pid, Tid; }
    [StructLayout(LayoutKind.Sequential)]
    private struct BasicLimits
    {
        public long ProcessTime, JobTime;
        public uint Flags;
        public UIntPtr MinWorkingSet, MaxWorkingSet;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass, SchedulingClass;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct JobLimits
    {
        public BasicLimits Basic;
        public ulong ReadOps, WriteOps, OtherOps, ReadBytes, WriteBytes, OtherBytes;
        public UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
    }
    [DllImport("user32.dll")] private static extern IntPtr GetShellWindow();
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr window, out uint pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("userenv.dll", SetLastError = true)]
    private static extern bool CreateEnvironmentBlock(out IntPtr environment, IntPtr token, bool inherit);
    [DllImport("userenv.dll")] private static extern bool DestroyEnvironmentBlock(IntPtr environment);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, uint flags, ref IntPtr size);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attribute, IntPtr value,
        IntPtr size, IntPtr previous, IntPtr returnedSize);
    [DllImport("kernel32.dll")] private static extern void DeleteProcThreadAttributeList(IntPtr list);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateJobObject(IntPtr attributes, string name);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(IntPtr job, int kind, ref JobLimits value, int size);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool CreateProcessW(string application, StringBuilder command, IntPtr processAttributes,
        IntPtr threadAttributes, bool inheritHandles, uint flags, IntPtr environment, string directory,
        ref StartupInfoEx startup, out ProcessInformation child);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForMultipleObjects(uint count, IntPtr[] handles, bool all, uint timeout);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetExitCodeProcess(IntPtr process, out uint code);
    [DllImport("kernel32.dll")] private static extern bool TerminateProcess(IntPtr process, uint code);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
}
