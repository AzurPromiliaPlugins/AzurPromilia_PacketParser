using System;
using System.IO;

internal sealed class PacketLogFolderSettings
{
    private readonly LocalSettingsFile file;

    public PacketLogFolderSettings() : this(null)
    {
    }

    internal PacketLogFolderSettings(string directory)
    {
        file = new LocalSettingsFile("packet-log-folder.txt", directory);
    }

    public string Load()
    {
        return RuntimeFolder(file.Load());
    }

    public string Save(string folder)
    {
        folder = RuntimeFolder(folder);
        file.Save(folder);
        return folder;
    }

    private static string RuntimeFolder(string folder)
    {
        if (String.IsNullOrWhiteSpace(folder) || !Directory.Exists(folder))
            return folder;
        var chosen = new DirectoryInfo(Path.GetFullPath(folder));
        if (!String.Equals(chosen.Name, "Diagnostics", StringComparison.OrdinalIgnoreCase)
            || chosen.Parent == null || !File.Exists(Path.Combine(chosen.Parent.FullName, "AzurPromilia_PacketParser", "build_analyzer.ps1")))
            return folder;
        return Directory.CreateDirectory(Path.Combine(chosen.Parent.FullName, "LocalArtifacts", "diagnostics", "packets")).FullName;
    }
}
