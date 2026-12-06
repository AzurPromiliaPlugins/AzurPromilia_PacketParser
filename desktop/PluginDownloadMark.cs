using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

internal sealed class PluginDownloadMark : IDisposable
{
    private const uint GenericRead = 0x80000000;
    private const uint DeleteAccess = 0x00010000;
    private const uint OpenExisting = 3;
    private const int FileDispositionInfo = 4;
    private readonly SafeFileHandle handle;

    private PluginDownloadMark(SafeFileHandle handle)
    {
        this.handle = handle;
    }

    internal static PluginDownloadMark Open(string pluginPath)
    {
        var path = Path.GetFullPath(pluginPath);
        if (!String.Equals(Path.GetExtension(path), ".dll", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("Expected a plugin DLL path.", "pluginPath");

        // Keep the specific stream open through confirmation so unblocking does not resolve the path a second time.
        var stream = CreateFile(path + ":Zone.Identifier", GenericRead | DeleteAccess,
            FileShare.Read, IntPtr.Zero, OpenExisting, 0, IntPtr.Zero);
        try
        {
            if (stream.IsInvalid)
            {
                var error = Marshal.GetLastWin32Error();
                // Missing stream or storage that does not support named streams.
                if (error == 1 || error == 2 || error == 50 || error == 123)
                    return null;
                throw new Win32Exception(error);
            }
            var header = new byte[4096];
            int count;
            if (!ReadFile(stream, header, header.Length, out count, IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            using (var reader = new StreamReader(new MemoryStream(header, 0, count, false)))
            {
                if (!Regex.IsMatch(reader.ReadToEnd(), @"^[ \t]*ZoneId[ \t]*=[ \t]*[34][ \t]*\r?$",
                    RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.CultureInvariant))
                    return null;
            }
            var mark = new PluginDownloadMark(stream);
            stream = null;
            return mark;
        }
        finally { if (stream != null) stream.Dispose(); }
    }

    internal void Unblock()
    {
        var disposition = new FileDisposition { Delete = true };
        if (!SetFileInformationByHandle(handle, FileDispositionInfo, ref disposition,
            (uint)Marshal.SizeOf(typeof(FileDisposition))))
            throw new Win32Exception(Marshal.GetLastWin32Error());
    }

    public void Dispose() { handle.Dispose(); }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileDisposition
    {
        [MarshalAs(UnmanagedType.U1)] public bool Delete;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string path, uint access, FileShare share,
        IntPtr attributes, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadFile(SafeFileHandle file, [Out] byte[] buffer, int size, out int read, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle file, int informationClass,
        ref FileDisposition information, uint size);
}
