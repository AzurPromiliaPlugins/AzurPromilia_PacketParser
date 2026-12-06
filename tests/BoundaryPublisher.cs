using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Reflection;
using System.Security.Principal;
using System.Text;
using System.Threading;

// Offline release fixture. The only child it starts is a second copy serving two synthetic ping records.
internal static class BoundaryPublisher
{
    private static int Main(string[] args)
    {
        if (args.Length == 1 && args[0] == "--serve")
        {
            using (new Timer(delegate { Environment.Exit(1); }, null, 15000, Timeout.Infinite))
                Serve();
            return 0;
        }
        if (args.Length != 4 || args[0] != "--dll" || args[2] != "--timeout-ms")
            return 1;
        var executable = Assembly.GetExecutingAssembly().Location;
        // A separate shell launch keeps the helper's redirected stdout out of the server.
        // The parser waits for EOF on that stream before it connects.
        var start = new ProcessStartInfo(executable, "--serve") {
            UseShellExecute = true, WindowStyle = ProcessWindowStyle.Hidden, WorkingDirectory = Path.GetDirectoryName(executable)
        };
        using (var child = Process.Start(start))
        {
            var pid = child.Id.ToString(CultureInfo.InvariantCulture);
            File.WriteAllText(Path.Combine(Path.GetDirectoryName(executable), "fixture-publisher.pid"), pid);
            Console.WriteLine("pid=" + pid);
        }
        return 0;
    }

    private static void Serve()
    {
        int pid;
        using (var current = Process.GetCurrentProcess()) pid = current.Id;
        using (var pipe = new NamedPipeServerStream("azur-capture-v2-" + pid.ToString(CultureInfo.InvariantCulture),
            PipeDirection.InOut, 1, PipeTransmissionMode.Byte))
        {
            pipe.WaitForConnection();
            using (var reader = new BinaryReader(pipe, Encoding.ASCII, true))
            using (var writer = new BinaryWriter(pipe, Encoding.ASCII, true))
            {
                if (Encoding.ASCII.GetString(reader.ReadBytes(4)) != "ABS1")
                    throw new InvalidDataException("Missing subscription header.");
                var count = reader.ReadUInt32();
                if (count > 4096) throw new InvalidDataException("Invalid route count.");
                bool subscribed = false;
                for (uint i = 0; i < count; i++)
                {
                    var direction = reader.ReadUInt32();
                    var number = reader.ReadUInt32();
                    subscribed |= (direction == 2 && number == 503) || (direction == 0 && number == 0);
                }
                if (!subscribed) throw new InvalidDataException("Missing fixture subscription.");
                bool admin;
                using (var id = WindowsIdentity.GetCurrent())
                    admin = new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
                for (ulong sequence = 1; sequence <= 2; sequence++)
                {
                    writer.Write((uint)34);
                    writer.Write((ushort)1);
                    writer.Write((byte)1);
                    writer.Write((byte)2);
                    writer.Write(sequence);
                    writer.Write((ulong)pid);
                    writer.Write((uint)503);
                    writer.Write((uint)0);
                    writer.Write((byte)8);
                    writer.Write((byte)(admin ? 8 : 7));
                }
                writer.Flush();
                pipe.WaitForPipeDrain();
            }
        }
    }

}
