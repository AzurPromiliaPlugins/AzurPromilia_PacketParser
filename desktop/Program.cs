using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Windows.Forms;

[assembly: AssemblyTitle("Azur Promilia Packet Parser")]
[assembly: AssemblyProduct("Azur Promilia Packet Parser")]

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        var parser = Assembly.GetExecutingAssembly().Location;
        var directory = Path.GetDirectoryName(parser);
        var captureWindow = args.Length > 0 && args[0] == "--capture-desktop";
        var captureConsole = args.Length > 0 && args[0] == "--capture-console";
        var fromSource = args.Length > 0 && args[0] == "--python";
        var desktop = args.Length == 0 || captureWindow || fromSource;
        try
        {
            if (ExecutionLevel.IsElevated() && fromSource)
                throw new InvalidOperationException("Run the source launcher from a standard-user shell.");
            if ((captureWindow || captureConsole) && !ExecutionLevel.IsAdministrator())
            {
                throw new InvalidOperationException("Windows did not grant administrator access.");
            }
            if (args.Length > 0 && args[0] == "--request-capture-console")
            {
                using (var child = RequestCapture(directory, new[] { "--capture-console" }.Concat(args.Skip(1)), IntPtr.Zero))
                {
                    child.WaitForExit();
                    return child.ExitCode;
                }
            }
            if (!desktop)
                return PythonRuntime.Run(directory, parser, captureConsole ? args.Skip(1).ToArray() : args);
            return OpenDesktop(parser, directory, fromSource ? args : null, captureWindow ? args : null);
        }
        catch (Exception error)
        {
            var message = LocalText.Text(error.GetBaseException().Message);
            if (desktop)
                MessageBox.Show(message, LocalText.Text("Azur Promilia Packet Parser"), MessageBoxButtons.OK, MessageBoxIcon.Error);
            else
                Console.Error.WriteLine(message);
            return 1;
        }
    }

    internal static Process RequestCapture(string directory, IEnumerable<string> arguments, IntPtr owner)
    {
        var executable = Path.Combine(directory, "AzurPromilia_PacketParser.exe");
        if (!File.Exists(executable))
            throw new InvalidOperationException("The parser executable was not found beside the launcher. Extract the complete ZIP and try again.");
        try
        {
            var child = Process.Start(CaptureStartInfo(executable, arguments, owner));
            if (child == null)
                throw new InvalidOperationException(LocalText.Text("Could not start the packet parser."));
            return child;
        }
        catch (Win32Exception error)
        {
            if (error.NativeErrorCode != 1223) throw;
            throw new InvalidOperationException(LocalText.Text("Administrator access was cancelled. Live capture did not start."));
        }
    }

    internal static ProcessStartInfo CaptureStartInfo(string executable, IEnumerable<string> arguments, IntPtr owner)
    {
        return new ProcessStartInfo(executable, String.Join(" ", arguments.Select(ParserRun.QuoteArgument)))
        {
            UseShellExecute = true, Verb = "runas", WorkingDirectory = Path.GetDirectoryName(executable),
            ErrorDialogParentHandle = owner
        };
    }

    private static int OpenDesktop(string parser, string directory, string[] sourceArgs, string[] captureArgs)
    {
        FreeConsole();
        LanguageMenu.Initialize();
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        string source = null;
        if (sourceArgs != null)
        {
            if (sourceArgs.Length == 4 && sourceArgs[2] == "--source" && File.Exists(sourceArgs[1]) && File.Exists(sourceArgs[3]))
            {
                Environment.SetEnvironmentVariable("AZUR_PACKET_PARSER_HOST", parser);
                parser = Path.GetFullPath(sourceArgs[1]);
                source = Path.GetFullPath(sourceArgs[3]);
            }
            else
            {
                MessageBox.Show(LocalText.Text("Use --python <python.exe> --source <analyze_capture.py> with existing files."),
                    LocalText.Text("Azur Promilia Packet Parser"), MessageBoxButtons.OK, MessageBoxIcon.Error);
                return 1;
            }
        }

        using (var icon = Icon.ExtractAssociatedIcon(Assembly.GetExecutingAssembly().Location))
        using (var window = new ParserWindow(parser, source, directory) { Icon = icon })
        {
            if (captureArgs != null)
                window.PrepareLiveCapture(captureArgs);
            Application.Run(window);
        }
        return 0;
    }

    [DllImport("kernel32.dll")]
    private static extern bool FreeConsole();
}
