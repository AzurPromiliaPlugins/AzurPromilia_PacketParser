using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;

internal sealed class ParserRun : IDisposable
{
    private const int PendingLineLimit = 160;
    private const int LineLengthLimit = 8192;
    private const string PacketLogPrefix = "Packet log: ";
    private const string DiagnosticCapturePrefix = "Diagnostic capture: ";
    private const string PublisherConnectedMessage = "Connected to the capture publisher; waiting for packets.";
    public const int CaptureFailedExitCode = 3;
    private readonly Process process;
    private readonly bool expectPacketLogPath;
    private readonly object outputLock = new object();
    private readonly PreviewBuffer packets = new PreviewBuffer();
    private readonly PreviewBuffer diagnostics = new PreviewBuffer();
    private readonly object inputLock = new object();
    private bool outputEnded;
    private bool errorEnded;
    private bool publisherConnected;
    private bool stopRequested;
    private string packetLogPath;
    private string diagnosticPath;
    private bool diagnosticStateChanged;

    public bool CanToggleDiagnostic { get; private set; }

    public ParserRun(string parser, string script, uint gamePid, string replayPath, string packetLogDirectory,
        IEnumerable<string> plugins, bool diagnosticCapture = false)
    {
        expectPacketLogPath = packetLogDirectory != null;
        CanToggleDiagnostic = replayPath == null && expectPacketLogPath;
        var arguments = new StringBuilder();
        if (script != null)
            arguments.Append("-B ").Append(QuoteArgument(script)).Append(' ');
        arguments.Append("--stop-on-stdin --desktop-output --plugin-windows");
        if (replayPath != null)
            arguments.Append(" --replay ").Append(QuoteArgument(replayPath));
        else if (gamePid != 0)
            arguments.Append(" --game-pid ").Append(gamePid.ToString(CultureInfo.InvariantCulture));
        if (packetLogDirectory != null)
            arguments.Append(diagnosticCapture ? " --diagnostic-capture-dir " : " --packet-log-dir ")
                .Append(QuoteArgument(packetLogDirectory));
        foreach (var plugin in plugins)
            arguments.Append(" --plugin ").Append(QuoteArgument(plugin));

        process = new Process
        {
            StartInfo = new ProcessStartInfo(parser, arguments.ToString())
            {
                WorkingDirectory = Path.GetDirectoryName(parser),
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            }
        };
        process.OutputDataReceived += delegate(object sender, DataReceivedEventArgs e) { Record(e.Data, false); };
        process.ErrorDataReceived += delegate(object sender, DataReceivedEventArgs e) { Record(e.Data, true); };
        try
        {
            if (!process.Start())
                throw new InvalidOperationException(LocalText.Text("Could not start the packet parser."));
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    public bool HasFinished
    {
        get
        {
            if (!process.HasExited)
                return false;
            lock (outputLock)
                return outputEnded && errorEnded;
        }
    }

    public int ExitCode { get { return process.ExitCode; } }

    public string PacketLogPath
    {
        get { lock (outputLock) return diagnosticPath ?? packetLogPath; }
    }

    public bool ReadDiagnosticState(out bool enabled)
    {
        lock (outputLock)
        {
            enabled = diagnosticPath != null;
            var changed = diagnosticStateChanged;
            diagnosticStateChanged = false;
            return changed;
        }
    }

    public bool PublisherConnected
    {
        get { lock (outputLock) return publisherConnected; }
    }

    public void RequestStop()
    {
        if (stopRequested)
            return;
        stopRequested = true;
        lock (inputLock)
        {
            try
            {
                if (!process.HasExited)
                    WriteCommand("stop");
            }
            catch (IOException) { }
            catch (InvalidOperationException) { }
            try { process.StandardInput.Close(); }
            catch (IOException) { }
        }
    }

    public void SetPlugin(string plugin, bool enabled)
    {
        lock (inputLock)
        {
            if (process.HasExited)
                return;
            WriteCommand((enabled ? "load\t" : "unload\t") + plugin);
        }
    }

    public void SetDiagnosticCapture(bool enabled)
    {
        lock (inputLock)
        {
            if (process.HasExited) throw new InvalidOperationException(LocalText.Text("Input complete"));
            WriteCommand(enabled ? "diagnostic\t1" : "diagnostic\t0");
        }
    }

    private void WriteCommand(string command)
    {
        var data = Encoding.UTF8.GetBytes(command + "\n");
        var input = process.StandardInput.BaseStream;
        input.Write(data, 0, data.Length);
        input.Flush();
    }

    public void DrainOutput(out string packetText, out string diagnosticText)
    {
        lock (outputLock)
        {
            packetText = packets.Drain();
            diagnosticText = diagnostics.Drain();
        }
    }

    public void Dispose()
    {
        try
        {
            if (!process.HasExited)
            {
                RequestStop();
                if (!process.WaitForExit(5000))
                    process.Kill();
            }
        }
        catch (InvalidOperationException) { }
        finally
        {
            process.Dispose();
        }
    }

    private void Record(string value, bool error)
    {
        lock (outputLock)
        {
            if (value == null)
            {
                if (error)
                    errorEnded = true;
                else
                    outputEnded = true;
                return;
            }
            if (error && expectPacketLogPath && packetLogPath == null &&
                value.StartsWith(PacketLogPrefix, StringComparison.Ordinal))
            {
                packetLogPath = value.Substring(PacketLogPrefix.Length);
                return;
            }
            if (error && CanToggleDiagnostic && value.StartsWith(DiagnosticCapturePrefix, StringComparison.Ordinal))
            {
                diagnosticPath = value.Length == DiagnosticCapturePrefix.Length
                    ? null : value.Substring(DiagnosticCapturePrefix.Length);
                diagnosticStateChanged = true;
                if (diagnosticPath == null) return;
            }
            if (error && value == PublisherConnectedMessage)
                publisherConnected = true;
            (error ? diagnostics : packets).Record(value);
        }
    }

    private sealed class PreviewBuffer
    {
        private readonly Queue<string> pending = new Queue<string>();
        private int discarded;

        public void Record(string value)
        {
            if (pending.Count == PendingLineLimit)
            {
                pending.Dequeue();
                ++discarded;
            }
            if (value.Length > LineLengthLimit)
                value = value.Substring(0, LineLengthLimit) + " …";
            pending.Enqueue(value);
        }

        public string Drain()
        {
            if (pending.Count == 0)
                return String.Empty;

            var text = new StringBuilder();
            if (discarded > 0)
            {
                text.AppendLine(LocalText.Format("[{0} lines skipped in the preview]", discarded));
                discarded = 0;
            }
            while (pending.Count > 0)
                text.AppendLine(pending.Dequeue());
            return text.ToString();
        }
    }

    internal static string QuoteArgument(string value)
    {
        if (value.IndexOf('"') >= 0)
            throw new ArgumentException(LocalText.Text("Invalid input path."));
        // Double trailing backslashes so the closing quote stays a delimiter.
        var trailingBackslashes = value.Length - value.TrimEnd('\\').Length;
        return "\"" + value + new string('\\', trailingBackslashes) + "\"";
    }
}

