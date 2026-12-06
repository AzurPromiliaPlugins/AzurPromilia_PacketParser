using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;

internal static class PythonRuntime
{
    private const uint SearchDllLoadDirectory = 0x100;
    private const uint SearchSystem32 = 0x800;

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int PyMain(int argc, IntPtr argv);

    public static int Run(string directory, string host, string[] arguments, string script = "analyze_capture.py")
    {
        var runtime = Path.Combine(directory, "_runtime");
        var libraryName = File.ReadAllText(Path.Combine(runtime, "python-runtime.txt")).Trim();
        if (libraryName.Length == 0 || Path.GetFileName(libraryName) != libraryName)
            throw new InvalidDataException("Invalid bundled Python library name.");
        var library = LoadLibraryEx(Path.Combine(runtime, libraryName), IntPtr.Zero,
            SearchDllLoadDirectory | SearchSystem32);
        if (library == IntPtr.Zero)
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Could not load the bundled Python runtime.");
        var entry = GetProcAddress(library, "Py_Main");
        if (entry == IntPtr.Zero)
            throw new InvalidDataException("The bundled Python library does not export Py_Main.");

        Environment.SetEnvironmentVariable("AZUR_PACKET_PARSER_HOST", host);
        var command = new string[arguments.Length + 4];
        command[0] = host;
        command[1] = "-I";
        command[2] = "-B";
        command[3] = Path.Combine(runtime, script);
        Array.Copy(arguments, 0, command, 4, arguments.Length);

        var strings = new IntPtr[command.Length];
        var argv = Marshal.AllocHGlobal((command.Length + 1) * IntPtr.Size);
        try
        {
            for (var i = 0; i < command.Length; ++i)
            {
                strings[i] = Marshal.StringToHGlobalUni(command[i]);
                Marshal.WriteIntPtr(argv, i * IntPtr.Size, strings[i]);
            }
            Marshal.WriteIntPtr(argv, command.Length * IntPtr.Size, IntPtr.Zero);
            return ((PyMain)Marshal.GetDelegateForFunctionPointer(entry, typeof(PyMain)))(command.Length, argv);
        }
        finally
        {
            foreach (var item in strings)
                Marshal.FreeHGlobal(item);
            Marshal.FreeHGlobal(argv);
        }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr LoadLibraryEx(string fileName, IntPtr file, uint flags);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern IntPtr GetProcAddress(IntPtr module, string name);
}
