using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;

internal sealed class LocalSettingsFile
{
    private const int ReplaceExisting = 1;
    private readonly string directory;
    private readonly string path;

    public LocalSettingsFile(string name, string directory = null)
    {
        this.directory = directory ?? Path.Combine(Environment.GetFolderPath(
            Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.DoNotVerify), "AzurPacketParser");
        path = Path.Combine(this.directory, name);
    }

    public string Load()
    {
        try { return File.ReadAllText(path); }
        catch (FileNotFoundException) { return ""; }
        catch (DirectoryNotFoundException) { return ""; }
    }

    public void Save(string contents)
    {
        Directory.CreateDirectory(directory);
        var temporaryPath = Path.Combine(directory, Path.GetRandomFileName());
        try
        {
            File.WriteAllText(temporaryPath, contents);
            if (!MoveFileEx(temporaryPath, path, ReplaceExisting))
                throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        catch
        {
            try { File.Delete(temporaryPath); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            throw;
        }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool MoveFileEx(string source, string destination, int flags);
}
