using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

internal static class PluginProcess
{
    [STAThread]
    private static int Main(string[] args)
    {
        bool waitingForDescriptor = false;
        try
        {
            if (args.Length == 4 && (args[0] == "--worker" || args[0] == "--user-worker"))
            {
                int port, parent;
                if (!int.TryParse(args[1], out port) || port < 1 || port > 65535 ||
                    !System.Text.RegularExpressions.Regex.IsMatch(args[2], @"\A[0-9a-f]{64}\z") ||
                    !int.TryParse(args[3], out parent) || parent <= 0)
                    throw new ArgumentException("Invalid plugin worker endpoint.");
                if (args[0] == "--worker" && ExecutionLevel.IsElevated())
                    return StandardUserProcess.Run(port, args[2], parent);
                ExecutionLevel.RequireStandardUser();
                if (args[0] == "--worker")
                    WatchParser(parent);
                var directory = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
                return PythonRuntime.Run(directory, Path.Combine(directory, "AzurPromilia_PacketParser.exe"),
                    new[] { args[1], args[2] }, "plugin_worker.py");
            }
            Console.InputEncoding = new UTF8Encoding(false);
            Console.OutputEncoding = new UTF8Encoding(false);
            waitingForDescriptor = true;
            ExecutionLevel.RequireStandardUser();
            if ((args.Length != 2 && args.Length != 3) || (args[1] != "live" && args[1] != "replay"))
                throw new ArgumentException("Expected a plugin DLL path, capture mode, and optional parser process ID.");
            if (args.Length == 3)
                WatchParser(int.Parse(args[2], CultureInfo.InvariantCulture));
            var entry = LoadPlugin(Path.GetFullPath(args[0])).GetType("AzurPacketPlugin.Entry", true);
            var describe = entry.GetMethod("Describe", Type.EmptyTypes);
            var run = entry.GetMethod("Run", new[] { typeof(bool) });
            if (describe == null || !describe.IsStatic || describe.ReturnType != typeof(string) ||
                run == null || !run.IsStatic || run.ReturnType != typeof(void))
                throw new InvalidOperationException("The DLL does not provide the managed packet plugin contract.");
            Console.WriteLine((string)describe.Invoke(null, null));
            Console.Out.Flush();
            waitingForDescriptor = false;
            if (Console.ReadLine() == "show")
                run.Invoke(null, new object[] { args[1] == "live" });
            return 0;
        }
        catch (Exception error)
        {
            var cause = error is TargetInvocationException ? error.GetBaseException() : error;
            var message = cause.Message;
            var native = cause as Win32Exception;
            if (native != null)
                message += " (Win32 error " + native.NativeErrorCode.ToString(CultureInfo.InvariantCulture) + ")";
            if (waitingForDescriptor)
                Console.WriteLine("error\t" + message.Replace('\r', ' ').Replace('\n', ' '));
            else
                using (var output = new StreamWriter(Console.OpenStandardError(), new UTF8Encoding(false)))
                    output.WriteLine(message);
            return 1;
        }
    }

    private static Assembly LoadPlugin(string path)
    {
        try
        {
            return Assembly.LoadFrom(path);
        }
        catch (FileLoadException error)
        {
            // .NET Framework refuses Internet-zone assemblies with COR_E_NOTSUPPORTED.
            if (error.HResult != unchecked((int)0x80131515))
                throw;
            var root = AppDomain.CurrentDomain.BaseDirectory;
            var manifest = Path.Combine(root, "bundled-plugins.sha256");
            if (String.Equals(Path.GetDirectoryName(path), Path.Combine(root, "plugins"), StringComparison.OrdinalIgnoreCase)
                && !new Uri(path).IsUnc && new DriveInfo(Path.GetPathRoot(path)).DriveType != DriveType.Network
                && File.Exists(manifest))
            {
                var bytes = File.ReadAllBytes(path);
                using (var sha = SHA256.Create())
                {
                    var digest = BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-", "");
                    var expected = digest + "  " + Path.GetFileName(path);
                    foreach (var line in File.ReadLines(manifest))
                        if (String.Equals(line, expected, StringComparison.OrdinalIgnoreCase))
                            return Assembly.Load(bytes);
                }
            }
            throw new FileLoadException("Windows marked this DLL as an Internet download (0x80131515). " +
                "If you trust the plugin's source, select it in the platform and choose Unblock DLL, " +
                "or use Unblock in the DLL's Windows file properties.", path, error);
        }
    }

    private static void WatchParser(int parserId)
    {
        // A standard-user worker cannot open an elevated parser with full access. Use
        // synchronization-only rights, and continue without a watcher when even those
        // are denied so the plugin still loads during live capture.
        var handle = OpenProcess(Synchronize | QueryLimitedInformation, false, parserId);
        if (handle == IntPtr.Zero)
            return;
        var watcher = new Thread(() =>
        {
            WaitForSingleObject(handle, Infinite);
            CloseHandle(handle);
            Environment.Exit(0);
        }) { IsBackground = true };
        watcher.Start();
    }

    private const uint Synchronize = 0x00100000;
    private const uint QueryLimitedInformation = 0x1000;
    private const uint Infinite = 0xFFFFFFFF;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);
}
