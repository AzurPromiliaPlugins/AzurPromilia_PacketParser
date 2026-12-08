using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using CheckBoxState = System.Windows.Forms.VisualStyles.CheckBoxState;

internal sealed class ParserWindow : Form
{
    private const int PreviewLength = 256 * 1024;
    private readonly TextBox gamePid = new TextBox();
    private readonly TextBox packetLogFolder = new TextBox();
    private readonly Button choosePacketLogFolder = new Button();
    private readonly Button clearPacketLogFolder = new Button();
    private readonly CheckBox diagnosticCapture = new CheckBox();
    private bool diagnosticChangePending;
    private bool updatingDiagnosticCheckbox;
    private readonly Button start = new Button();
    private readonly Button openReplay = new Button();
    private readonly Button stop = new Button();
    private readonly Button addPlugin = new Button();
    private readonly Button unblockPlugin = new Button();
    private readonly Button removePlugin = new Button();
    private readonly CheckedListBox plugins = new PluginCheckList();
    private readonly TextBox pluginPath = new TextBox();
    private readonly TabControl output = new TabControl();
    private readonly RichTextBox packetPreview = new RichTextBox();
    private readonly RichTextBox diagnosticPreview = new RichTextBox();
    private readonly TabPage diagnosticTab = new TabPage();
    private readonly ToolStripStatusLabel status = new ToolStripStatusLabel();
    private readonly ToolStripStatusLabel packetLogFile = new ToolStripStatusLabel
    {
        Spring = true, TextAlign = ContentAlignment.MiddleRight, Visible = false,
    };
    private readonly Timer timer = new Timer { Interval = 80 };
    private readonly string parserPath;
    private readonly string parserScript;
    private readonly PacketLogFolderSettings packetLogSettings;
    private readonly PluginSettings pluginSettings;
    private readonly string pluginDirectory;
    private PluginChoice[] installedPlugins = new PluginChoice[0];
    private Dictionary<string, PluginLoadState> pluginPreferences =
        new Dictionary<string, PluginLoadState>(StringComparer.OrdinalIgnoreCase);
    private ParserRun run;
    private bool stopping;
    private bool closeRequested;
    private CaptureStartup captureStartup;

    private enum CaptureStartup
    {
        None,
        AwaitingConnection,
        AwaitingPacket,
    }

    public ParserWindow(string parserPath)
        : this(parserPath, null, Path.GetDirectoryName(parserPath))
    {
    }

    public ParserWindow(string parserPath, string parserScript, string pluginDirectory,
        PacketLogFolderSettings packetLogSettings = null, PluginSettings pluginSettings = null)
    {
        this.parserPath = parserPath;
        this.parserScript = parserScript;
        this.packetLogSettings = packetLogSettings ?? new PacketLogFolderSettings();
        this.pluginSettings = pluginSettings ?? new PluginSettings();
        pluginDirectory = String.IsNullOrEmpty(pluginDirectory) ? Environment.CurrentDirectory : Path.GetFullPath(pluginDirectory);
        this.pluginDirectory = Path.Combine(pluginDirectory, "plugins");
        Text = LocalText.Text("Azur Promilia Packet Parser");
        StartPosition = FormStartPosition.CenterScreen;
        ClientSize = new Size(1040, 620);
        MinimumSize = new Size(780, 420);
        Font = new Font("Segoe UI", 10F);
        AutoScaleMode = AutoScaleMode.Dpi;

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 4, Padding = new Padding(16, 12, 16, 0)
        };
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        Controls.Add(layout);
        layout.Controls.Add(BuildSourceRow(), 0, 0);
        layout.Controls.Add(BuildPacketLogRow(), 0, 1);
        layout.Controls.Add(BuildBody(), 0, 2);

        var footer = new StatusStrip { SizingGrip = false, Dock = DockStyle.Fill, ShowItemToolTips = true };
        status.Text = LocalText.Text(ExecutionLevel.IsAdministrator() ? "Ready" : "Ready. Start requests administrator access for live capture.");
        try { packetLogFolder.Text = this.packetLogSettings.Load(); }
        catch (IOException error) { status.Text = LocalText.Format("Could not restore the packet log folder. {0}", error.Message); }
        catch (UnauthorizedAccessException error) { status.Text = LocalText.Format("Could not restore the packet log folder. {0}", error.Message); }
        footer.Items.Add(status);
        footer.Items.Add(packetLogFile);
        layout.Controls.Add(footer, 0, 3);
        MainMenuStrip = LanguageMenu.Create(this);
        Controls.Add(MainMenuStrip);

        RestorePlugins();
        plugins.ItemCheck += PluginCheckChanged;

        timer.Tick += delegate { RefreshOutput(); };
        timer.Start();
        FormClosing += OnWindowClosing;
        FormClosed += delegate { timer.Dispose(); };
        UpdateControls();
    }

    private void RestorePlugins()
    {
        try { pluginPreferences = pluginSettings.Load(); }
        catch (IOException error) { status.Text = LocalText.Format("Could not restore the plugins. {0}", error.Message); }
        catch (UnauthorizedAccessException error) { status.Text = LocalText.Format("Could not restore the plugins. {0}", error.Message); }

        if (Directory.Exists(pluginDirectory))
            installedPlugins = Directory.GetFiles(pluginDirectory, "*.dll")
                .OrderBy(path => path, StringComparer.OrdinalIgnoreCase)
                .Select(path => new PluginChoice(path, true)).ToArray();
        foreach (var choice in installedPlugins)
        {
            if (!File.Exists(choice.Path))
                continue;
            PluginLoadState state;
            pluginPreferences.TryGetValue(choice.SettingsKey, out state);
            if (state != PluginLoadState.Removed)
                plugins.Items.Add(choice, state == PluginLoadState.Enabled);
        }

        foreach (var preference in pluginPreferences)
        {
            var path = preference.Key;
            if (preference.Value == PluginLoadState.Removed || !File.Exists(path) ||
                !Path.IsPathRooted(path) || !String.Equals(Path.GetExtension(path), ".dll", StringComparison.OrdinalIgnoreCase))
                continue;
            if (installedPlugins.Any(choice => String.Equals(choice.Path, path, StringComparison.OrdinalIgnoreCase)))
                continue;
            plugins.Items.Add(new PluginChoice(path), preference.Value == PluginLoadState.Enabled);
        }
    }

    private void SavePluginPreferences()
    {
        var keys = plugins.Items.Cast<PluginChoice>().Select(choice => choice.SettingsKey)
            .Concat(pluginPreferences.Keys).Distinct(StringComparer.OrdinalIgnoreCase);
        try
        {
            pluginSettings.Save(keys.Where(pluginPreferences.ContainsKey)
                .Select(key => new KeyValuePair<string, PluginLoadState>(key, pluginPreferences[key])));
        }
        catch (IOException error) { status.Text = LocalText.Format("Could not save the plugins. {0}", error.Message); }
        catch (UnauthorizedAccessException error) { status.Text = LocalText.Format("Could not save the plugins. {0}", error.Message); }
        catch (Win32Exception error) { status.Text = LocalText.Format("Could not save the plugins. {0}", error.Message); }
    }

    private Control BuildSourceRow()
    {
        var row = new TableLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, ColumnCount = 5, RowCount = 1 };
        row.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        row.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
        row.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        row.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        row.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        var label = new Label { Text = LocalText.Text("Game PID (blank = auto)"), AutoSize = true, Anchor = AnchorStyles.Left };

        gamePid.Name = "gamePid";
        gamePid.AccessibleName = LocalText.Text("Optional AzurPromilia process ID");
        gamePid.Dock = DockStyle.Fill;

        SetButton(start, LocalText.Text("Start"), StartRun);
        start.Name = "startParser";
        SetButton(openReplay, LocalText.Text("Open replay…"), StartRun);
        openReplay.Name = "openReplay";
        SetButton(stop, LocalText.Text("Stop"), StopRun);
        stop.Name = "stopParser";
        row.Controls.Add(label, 0, 0);
        row.Controls.Add(gamePid, 1, 0);
        row.Controls.Add(start, 2, 0);
        row.Controls.Add(openReplay, 3, 0);
        row.Controls.Add(stop, 4, 0);
        return row;
    }

    private Control BuildPacketLogRow()
    {
        var row = new TableLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, ColumnCount = 5, RowCount = 1 };
        row.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        row.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
        row.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        row.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        row.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        var label = new Label { Text = LocalText.Text("Packet log folder"), AutoSize = true, Anchor = AnchorStyles.Left };
        packetLogFolder.Name = "packetLogFolder";
        packetLogFolder.AccessibleName = LocalText.Text("Selected packet log folder");
        packetLogFolder.ReadOnly = true;
        packetLogFolder.Dock = DockStyle.Fill;
        choosePacketLogFolder.Name = "choosePacketLogFolder";
        SetButton(choosePacketLogFolder, LocalText.Text("Choose folder…"), ChoosePacketLogFolder);
        SetButton(clearPacketLogFolder, LocalText.Text("Clear"), delegate { SetPacketLogFolder(""); });
        diagnosticCapture.Name = "diagnosticCapture";
        diagnosticCapture.Text = LocalText.Text("Diagnostic capture (all packets)");
        diagnosticCapture.AutoSize = true;
        diagnosticCapture.Anchor = AnchorStyles.Left;
        diagnosticCapture.CheckedChanged += DiagnosticCaptureChanged;
        row.Controls.Add(label, 0, 0);
        row.Controls.Add(packetLogFolder, 1, 0);
        row.Controls.Add(choosePacketLogFolder, 2, 0);
        row.Controls.Add(clearPacketLogFolder, 3, 0);
        row.Controls.Add(diagnosticCapture, 4, 0);
        return row;
    }

    private Control BuildBody()
    {
        var body = new TableLayoutPanel
        {
            Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1, Margin = new Padding(0, 10, 0, 6)
        };
        body.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 270));
        body.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));

        var pluginGroup = new GroupBox { Text = LocalText.Text("Plugins"), Dock = DockStyle.Fill, Padding = new Padding(10) };
        var pluginLayout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 3 };
        pluginLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100F));
        pluginLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        pluginLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        plugins.Name = "pluginChoices";
        plugins.AccessibleName = LocalText.Text("Packet parser plugins to load");
        plugins.IntegralHeight = false;
        plugins.Dock = DockStyle.Fill;
        plugins.SelectedIndexChanged += delegate { UpdateControls(); };
        pluginLayout.Controls.Add(plugins, 0, 0);

        pluginPath.ReadOnly = true;
        pluginPath.AccessibleName = LocalText.Text("Selected plugin file path");
        pluginPath.Dock = DockStyle.Fill;
        pluginLayout.Controls.Add(pluginPath, 0, 1);

        var actions = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill };
        SetButton(addPlugin, LocalText.Text("Add DLL…"), ChoosePlugins);
        SetButton(unblockPlugin, LocalText.Text("Unblock DLL…"), UnblockSelectedPlugin);
        SetButton(removePlugin, LocalText.Text("Remove"), RemoveSelectedPlugin);
        unblockPlugin.Name = "unblockPlugin";
        actions.Controls.Add(addPlugin);
        actions.Controls.Add(unblockPlugin);
        actions.Controls.Add(removePlugin);
        pluginLayout.Controls.Add(actions, 0, 2);
        pluginGroup.Controls.Add(pluginLayout);
        body.Controls.Add(pluginGroup, 0, 0);

        output.Name = "outputPreview";
        output.AccessibleName = LocalText.Text("Output preview");
        output.Dock = DockStyle.Fill;
        AddPreviewTab(new TabPage(), packetPreview, "parserOutput", LocalText.Text("Packets"));
        AddPreviewTab(diagnosticTab, diagnosticPreview, "diagnosticOutput", LocalText.Text("Diagnostics"));
        body.Controls.Add(output, 1, 0);
        return body;
    }

    private void AddPreviewTab(TabPage tab, RichTextBox preview, string name, string title)
    {
        tab.Text = title;
        tab.Padding = new Padding(3);
        preview.Name = name;
        preview.AccessibleName = title;
        preview.Dock = DockStyle.Fill;
        preview.ReadOnly = true;
        preview.WordWrap = false;
        preview.DetectUrls = false;
        preview.BackColor = Color.FromArgb(249, 250, 252);
        preview.Font = new Font("Consolas", 10F);
        tab.Controls.Add(preview);
        output.TabPages.Add(tab);
    }

    private static void SetButton(Button button, string text, EventHandler handler)
    {
        button.Text = text;
        button.AutoSize = true;
        button.Anchor = AnchorStyles.Left;
        button.Click += handler;
    }

    private void RemoveSelectedPlugin(object sender, EventArgs args)
    {
        var selected = plugins.SelectedItem as PluginChoice;
        if (selected == null)
            return;
        if (run != null && plugins.GetItemChecked(plugins.SelectedIndex))
        {
            try { run.SetPlugin(selected.Path, false); }
            catch (IOException error) { status.Text = error.Message; return; }
            catch (InvalidOperationException error) { status.Text = error.Message; return; }
        }
        plugins.Items.RemoveAt(plugins.SelectedIndex);
        if (!selected.Installed)
            pluginPreferences.Remove(selected.SettingsKey);
        else
            pluginPreferences[selected.SettingsKey] = PluginLoadState.Removed;
        SavePluginPreferences();
        UpdateControls();
    }

    private void ChoosePlugins(object sender, EventArgs args)
    {
        using (var dialog = new OpenFileDialog { Filter = LocalText.Text("Plugin DLLs (*.dll)") + "|*.dll", Multiselect = true })
            if (dialog.ShowDialog(this) == DialogResult.OK)
                foreach (var file in dialog.FileNames)
                    AddPlugin(file);
    }

    private void AddPlugin(string path)
    {
        path = Path.GetFullPath(path);
        if (!String.Equals(Path.GetExtension(path), ".dll", StringComparison.OrdinalIgnoreCase))
            return;
        if (plugins.Items.Cast<PluginChoice>().Any(item => String.Equals(item.Path, path, StringComparison.OrdinalIgnoreCase)))
            return;
        if (!ConfirmPluginUnblock(path))
            return;
        var choice = new PluginChoice(path,
            String.Equals(Path.GetDirectoryName(path), pluginDirectory, StringComparison.OrdinalIgnoreCase));
        var index = plugins.Items.Add(choice, false);
        pluginPreferences[choice.SettingsKey] = PluginLoadState.Disabled;
        SavePluginPreferences();
        plugins.SelectedIndex = index;
    }

    private void UnblockSelectedPlugin(object sender, EventArgs args)
    {
        var selected = plugins.SelectedItem as PluginChoice;
        if (selected != null)
            ConfirmPluginUnblock(selected.Path, true);
    }

    private bool ConfirmPluginUnblock(string path, bool reportUnmarked = false)
    {
        try
        {
            using (var mark = PluginDownloadMark.Open(path))
            {
                if (mark == null)
                {
                    if (reportUnmarked)
                        status.Text = LocalText.Text("This DLL has no Internet download mark.");
                    return true;
                }
                var text = LocalText.Text("Windows marked this DLL as an Internet download.") + "\n\n" +
                    path + "\n\n" + LocalText.Text("Unblock this DLL only if you trust its source. Do you want to unblock it?");
                if (MessageBox.Show(this, text, LocalText.Text("Unblock DLL…"), MessageBoxButtons.YesNo,
                    MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                    return false;
                mark.Unblock();
            }
            status.Text = LocalText.Format("Unblocked {0}.", Path.GetFileName(path));
            return true;
        }
        catch (Exception error)
        {
            if (!(error is Win32Exception || error is IOException || error is UnauthorizedAccessException))
                throw;
            status.Text = LocalText.Format("Could not unblock the DLL. {0}", error.Message);
            return false;
        }
    }

    private void ChoosePacketLogFolder(object sender, EventArgs args)
    {
        try
        {
            var folder = FolderPicker.Pick(Handle, LocalText.Text("Choose where to save packet logs"), packetLogFolder.Text);
            if (folder != null)
                SetPacketLogFolder(folder);
        }
        catch (COMException error)
        {
            status.Text = error.Message;
        }
    }

    private void SetPacketLogFolder(string folder)
    {
        try
        {
            packetLogFolder.Text = packetLogSettings.Save(folder);
            status.Text = LocalText.Text("Ready");
        }
        catch (Exception error)
        {
            if (!(error is IOException || error is UnauthorizedAccessException || error is Win32Exception))
                throw;
            status.Text = LocalText.Format("Could not save the packet log folder. {0}", error.Message);
        }
        UpdateControls();
    }

    internal void PrepareLiveCapture(string[] args)
    {
        uint pid;
        if (args.Length < 4 || !UInt32.TryParse(args[1], NumberStyles.None, CultureInfo.InvariantCulture, out pid) ||
            (args[2] != "0" && args[2] != "1") || (args[2] == "1" && args[3].Length == 0) ||
            (args[3].Length != 0 && !Path.IsPathRooted(args[3])))
            throw new ArgumentException(LocalText.Text("Invalid live capture settings."));
        var selected = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var path in args.Skip(4))
        {
            if (!Path.IsPathRooted(path) || !String.Equals(Path.GetExtension(path), ".dll", StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException(LocalText.Text("Invalid live capture settings."));
            selected.Add(Path.GetFullPath(path));
        }
        gamePid.Text = pid == 0 ? "" : pid.ToString(CultureInfo.InvariantCulture);
        diagnosticCapture.Checked = args[2] == "1";
        packetLogFolder.Text = args[3];
        // Keep this run's selection, including portable DLLs and UAC credentials for a different account.
        plugins.ItemCheck -= PluginCheckChanged;
        try
        {
            for (int i = 0; i < plugins.Items.Count; ++i)
                plugins.SetItemChecked(i, selected.Remove(((PluginChoice)plugins.Items[i]).Path));
            foreach (var path in selected)
                plugins.Items.Add(new PluginChoice(path), true);
        }
        finally { plugins.ItemCheck += PluginCheckChanged; }
        Shown += delegate { StartRun(start, EventArgs.Empty); };
    }

    private void StartRun(object sender, EventArgs args)
    {
        if (run != null)
            return;

        try
        {
            string replayPath = null;
            uint pid = 0;
            if (sender == openReplay)
            {
                using (var dialog = new OpenFileDialog { Filter = LocalText.Text("Capture files (*.capture)") + "|*.capture|" + LocalText.Text("All files (*.*)") + "|*.*" })
                {
                    if (dialog.ShowDialog(this) != DialogResult.OK)
                        return;
                    replayPath = dialog.FileName;
                }
            }
            else
            {
                var input = gamePid.Text.Trim();
                if (input.Length != 0 &&
                    (!UInt32.TryParse(input, NumberStyles.None, CultureInfo.InvariantCulture, out pid) || pid == 0))
                    throw new ArgumentException(LocalText.Text("Enter a positive AzurPromilia PID, or leave it blank to wait for the next game."));
            }

            var logDirectory = packetLogFolder.TextLength == 0 ? null : packetLogFolder.Text;
            var diagnostics = replayPath == null && diagnosticCapture.Checked;
            if (diagnostics && logDirectory == null)
                throw new ArgumentException(LocalText.Text("Choose a packet log folder for the diagnostic capture."));
            var selected = plugins.CheckedItems.Cast<PluginChoice>().Select(item => item.Path).ToArray();
            if (replayPath == null && !ExecutionLevel.IsAdministrator())
            {
                var request = new[] { "--capture-desktop", pid.ToString(CultureInfo.InvariantCulture),
                    diagnostics ? "1" : "0", logDirectory == null ? "" : Path.GetFullPath(logDirectory) };
                using (Program.RequestCapture(Path.GetDirectoryName(pluginDirectory), request.Concat(selected), Handle)) { }
                Close();
                return;
            }
            run = new ParserRun(parserPath, parserScript, pid, replayPath, logDirectory, selected, diagnostics);
            diagnosticChangePending = diagnostics;
            packetPreview.Clear();
            diagnosticPreview.Clear();
            packetLogFile.Visible = false;
            packetLogFile.ToolTipText = "";
            status.Text = replayPath != null ? LocalText.Text("Reading replay…")
                : pid == 0 ? LocalText.Text("Waiting for AzurPromilia.exe…") : LocalText.Text("Attaching to AzurPromilia…");
            captureStartup = replayPath == null ? CaptureStartup.AwaitingConnection : CaptureStartup.None;
        }
        catch (Exception error)
        {
            if (!(error is ArgumentException || error is IOException || error is Win32Exception ||
                error is InvalidOperationException || error is UnauthorizedAccessException))
                throw;
            status.Text = error.Message;
        }
        UpdateControls();
    }

    private void StopRun(object sender, EventArgs args)
    {
        if (run == null || stopping)
            return;
        stopping = true;
        captureStartup = CaptureStartup.None;
        status.Text = LocalText.Text("Stopping…");
        run.RequestStop();
        UpdateControls();
    }

    private void RefreshOutput()
    {
        if (run == null)
            return;

        var finished = run.HasFinished;
        string packetText, diagnosticText;
        run.DrainOutput(out packetText, out diagnosticText);
        bool diagnosticEnabled;
        if (run.ReadDiagnosticState(out diagnosticEnabled))
        {
            diagnosticChangePending = false;
            SetDiagnosticCheckbox(diagnosticEnabled);
            UpdateControls();
        }
        var logPath = run.PacketLogPath;
        if (logPath != null && logPath != packetLogFile.ToolTipText)
        {
            packetLogFile.Text = Path.GetFileName(logPath);
            packetLogFile.ToolTipText = logPath;
            packetLogFile.Visible = true;
        }
        if (captureStartup != CaptureStartup.None && packetText.Length > 0)
        {
            status.Text = LocalText.Text("Capturing…");
            captureStartup = CaptureStartup.None;
        }
        else if (captureStartup == CaptureStartup.AwaitingConnection && run.PublisherConnected)
        {
            status.Text = LocalText.Text("Connected. Waiting for packets…");
            captureStartup = CaptureStartup.AwaitingPacket;
        }
        if (packetText.Length > 0)
            AppendPreview(packetPreview, packetText);
        if (diagnosticText.Length > 0)
            AppendPreview(diagnosticPreview, diagnosticText);
        if (!finished)
            return;

        var code = run.ExitCode;
        run.Dispose();
        run = null;
        if (code == ParserRun.CaptureFailedExitCode)
        {
            status.Text = LocalText.Text("Capture failed. Please restart the game to try again.");
            AppendPreview(diagnosticPreview, status.Text + Environment.NewLine);
        }
        else if (code == 0)
            status.Text = LocalText.Text(stopping ? "Stopped" : "Input complete");
        else if (code == 2 && stopping)
            status.Text = LocalText.Text("Stopped before the reader finished");
        else
            status.Text = LocalText.Format("Parser exited with code {0}", code);
        if (code != 0 && !(code == 2 && stopping))
            output.SelectedTab = diagnosticTab;
        captureStartup = CaptureStartup.None;
        diagnosticChangePending = false;
        stopping = false;
        UpdateControls();
        if (closeRequested)
            Close();
    }

    private void DiagnosticCaptureChanged(object sender, EventArgs args)
    {
        if (updatingDiagnosticCheckbox || run == null || !run.CanToggleDiagnostic || stopping) return;
        try
        {
            run.SetDiagnosticCapture(diagnosticCapture.Checked);
            diagnosticChangePending = true;
            UpdateControls();
        }
        catch (IOException error)
        {
            SetDiagnosticCheckbox(!diagnosticCapture.Checked);
            status.Text = error.Message;
        }
        catch (InvalidOperationException error)
        {
            SetDiagnosticCheckbox(!diagnosticCapture.Checked);
            status.Text = error.Message;
        }
    }

    private void SetDiagnosticCheckbox(bool enabled)
    {
        updatingDiagnosticCheckbox = true;
        try { diagnosticCapture.Checked = enabled; }
        finally { updatingDiagnosticCheckbox = false; }
    }

    private static void AppendPreview(RichTextBox preview, string text)
    {
        if (text.Length >= PreviewLength)
            preview.Text = text.Substring(text.Length - PreviewLength);
        else if (preview.TextLength > PreviewLength - text.Length)
        {
            // Rich Edit rejects deletion of a selection in a read-only control.
            // Drop a chunk at a time so most updates can still append.
            var previous = preview.Text;
            var discard = Math.Min(previous.Length,
                Math.Max(PreviewLength / 8, previous.Length + text.Length - PreviewLength));
            preview.Text = previous.Substring(discard) + text;
        }
        else
            preview.AppendText(text);

        preview.Select(preview.TextLength, 0);
        preview.ScrollToCaret();
    }

    private void PluginCheckChanged(object sender, ItemCheckEventArgs args)
    {
        if (args.Index < 0 || args.NewValue == args.CurrentValue)
            return;
        var choice = plugins.Items[args.Index] as PluginChoice;
        if (choice == null)
            return;
        var enabled = args.NewValue == CheckState.Checked;
        if (run != null)
        {
            try
            {
                run.SetPlugin(choice.Path, enabled);
                status.Text = LocalText.Format(enabled ? "Loading {0}" : "Unloading {0}", choice);
            }
            catch (IOException error)
            {
                status.Text = error.Message;
                args.NewValue = args.CurrentValue;
                return;
            }
            catch (InvalidOperationException error)
            {
                status.Text = error.Message;
                args.NewValue = args.CurrentValue;
                return;
            }
        }
        pluginPreferences[choice.SettingsKey] = enabled ? PluginLoadState.Enabled : PluginLoadState.Disabled;
        SavePluginPreferences();
    }

    private void UpdateControls()
    {
        var idle = run == null;
        gamePid.Enabled = idle;
        choosePacketLogFolder.Enabled = idle;
        clearPacketLogFolder.Enabled = idle && packetLogFolder.TextLength > 0;
        diagnosticCapture.Enabled = idle || (run.CanToggleDiagnostic && !stopping && !diagnosticChangePending);
        start.Enabled = idle;
        openReplay.Enabled = idle;
        stop.Enabled = !idle && !stopping;
        plugins.Enabled = true;
        addPlugin.Enabled = true;
        var selected = plugins.SelectedItem as PluginChoice;
        pluginPath.Text = selected == null ? "" : selected.Path;
        unblockPlugin.Enabled = selected != null;
        removePlugin.Enabled = selected != null;
    }

    private void OnWindowClosing(object sender, FormClosingEventArgs args)
    {
        if (run == null)
            return;
        args.Cancel = true;
        closeRequested = true;
        StopRun(sender, args);
    }

    private sealed class PluginCheckList : CheckedListBox
    {
        private bool handlingSelectionNotification;
        private int pressedCheckBox = NoMatches;

        public PluginCheckList()
        {
            // The base control also uses this flag when handling Space.
            CheckOnClick = true;
        }

        protected override void WmReflectCommand(ref Message message)
        {
            // WinForms can toggle a check state while processing a list selection.
            var wasHandlingSelection = handlingSelectionNotification;
            handlingSelectionNotification = true;
            try { base.WmReflectCommand(ref message); }
            finally { handlingSelectionNotification = wasHandlingSelection; }
        }

        protected override void OnItemCheck(ItemCheckEventArgs args)
        {
            if (handlingSelectionNotification)
                args.NewValue = args.CurrentValue;
            else
                base.OnItemCheck(args);
        }

        protected override void OnMouseDown(MouseEventArgs args)
        {
            if (args.Button == MouseButtons.Left)
                pressedCheckBox = CheckBoxAt(args.Location);
            base.OnMouseDown(args);
        }

        protected override void OnMouseUp(MouseEventArgs args)
        {
            if (args.Button == MouseButtons.Left)
            {
                var index = pressedCheckBox;
                pressedCheckBox = NoMatches;
                if (index != NoMatches && index == CheckBoxAt(args.Location))
                    SetItemChecked(index, !GetItemChecked(index));
            }
            base.OnMouseUp(args);
        }

        private int CheckBoxAt(Point point)
        {
            var index = IndexFromPoint(point);
            if (index == NoMatches)
                return NoMatches;

            var row = GetItemRectangle(index);
            if (!row.Contains(point))
                return NoMatches;

            // Match CheckedListBox's glyph size, inset and vertical alignment.
            const int inset = 1;
            var size = 13;
            if (Application.RenderWithVisualStyles)
            {
                using (var graphics = CreateGraphics())
                {
                    var state = GetItemChecked(index) ? CheckBoxState.CheckedNormal : CheckBoxState.UncheckedNormal;
                    size = CheckBoxRenderer.GetGlyphSize(graphics, state).Width;
                }
            }
            var x = RightToLeft == RightToLeft.Yes ? row.Right - inset - size : row.Left + inset;
            var y = row.Top + Math.Min(Math.Max((Font.Height + 2 * inset - size) / 2, 0), row.Height - size);
            return new Rectangle(x, y, size, size).Contains(point) ? index : NoMatches;
        }
    }

    private sealed class PluginChoice
    {
        public readonly string Path;
        public readonly bool Installed;
        public string SettingsKey { get { return Installed ? System.IO.Path.GetFileName(Path) : Path; } }

        public PluginChoice(string path, bool installed = false)
        {
            Path = path;
            Installed = installed;
        }

        public override string ToString() { return System.IO.Path.GetFileNameWithoutExtension(Path); }
    }
}
