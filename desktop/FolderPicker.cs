using System;
using System.Runtime.InteropServices;

internal static class FolderPicker
{
    private const uint NoChangeDirectory = 0x00000008;
    private const uint PickFolders = 0x00000020;
    private const uint ForceFileSystem = 0x00000040;
    private const uint FileSystemPath = 0x80058000;
    private const int Cancelled = unchecked((int)0x800704C7);

    public static string Pick(IntPtr owner, string title, string initialFolder)
    {
        var dialog = (IFileDialog)new FileOpenDialog();
        try
        {
            uint options;
            dialog.GetOptions(out options);
            dialog.SetOptions(options | NoChangeDirectory | PickFolders | ForceFileSystem);
            dialog.SetTitle(title);
            var folderPickerId = new Guid("E2884BA3-1B26-4F52-B856-15EEC37C9FEB");
            dialog.SetClientGuid(ref folderPickerId);

            var shellItemId = typeof(IShellItem).GUID;
            var startingPath = !String.IsNullOrEmpty(initialFolder) ? initialFolder :
                Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
            IShellItem folder;
            if (!String.IsNullOrEmpty(startingPath) &&
                SHCreateItemFromParsingName(startingPath, IntPtr.Zero, ref shellItemId, out folder) >= 0)
            {
                try { dialog.SetFolder(folder); }
                finally { Marshal.ReleaseComObject(folder); }
            }

            var result = dialog.Show(owner);
            if (result == Cancelled)
                return null;
            Marshal.ThrowExceptionForHR(result);

            IShellItem selected;
            dialog.GetResult(out selected);
            try
            {
                IntPtr path;
                selected.GetDisplayName(FileSystemPath, out path);
                try { return Marshal.PtrToStringUni(path); }
                finally { Marshal.FreeCoTaskMem(path); }
            }
            finally { Marshal.ReleaseComObject(selected); }
        }
        finally { Marshal.ReleaseComObject(dialog); }
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int SHCreateItemFromParsingName(string path, IntPtr bindContext,
        ref Guid interfaceId, out IShellItem item);

    [ComImport, Guid("DC1C5A9C-E88A-4DDE-A5A1-60F82A20AEF7")]
    private class FileOpenDialog { }

    // Declare the native methods in vtable order through the last one used.
    [ComImport, Guid("42F85136-DB7E-439C-85F1-E4075D135FC8"),
        InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IFileDialog
    {
        [PreserveSig] int Show(IntPtr owner);
        void SetFileTypes(uint count, IntPtr filters);
        void SetFileTypeIndex(uint index);
        void GetFileTypeIndex(out uint index);
        void Advise(IntPtr events, out uint cookie);
        void Unadvise(uint cookie);
        void SetOptions(uint options);
        void GetOptions(out uint options);
        void SetDefaultFolder(IShellItem folder);
        void SetFolder(IShellItem folder);
        void GetFolder(out IShellItem folder);
        void GetCurrentSelection(out IShellItem item);
        void SetFileName([MarshalAs(UnmanagedType.LPWStr)] string name);
        void GetFileName(out IntPtr name);
        void SetTitle([MarshalAs(UnmanagedType.LPWStr)] string title);
        void SetOkButtonLabel([MarshalAs(UnmanagedType.LPWStr)] string label);
        void SetFileNameLabel([MarshalAs(UnmanagedType.LPWStr)] string label);
        void GetResult(out IShellItem item);
        void AddPlace(IShellItem item, uint placement);
        void SetDefaultExtension([MarshalAs(UnmanagedType.LPWStr)] string extension);
        void Close(int result);
        void SetClientGuid(ref Guid clientId);
    }

    [ComImport, Guid("43826D1E-E718-42EE-BC55-A1E261C37BFE"),
        InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellItem
    {
        void BindToHandler(IntPtr bindContext, ref Guid handlerId, ref Guid interfaceId, out IntPtr result);
        void GetParent(out IShellItem parent);
        void GetDisplayName(uint nameType, out IntPtr name);
    }
}
