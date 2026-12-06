using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;

internal static class ExecutionLevel
{
    internal const string Message = "Plugin code requires a standard, non-elevated Windows token.";

    internal static bool IsElevated()
    {
        using (var identity = WindowsIdentity.GetCurrent())
            return IsElevated(identity);
    }

    internal static bool IsAdministrator()
    {
        using (var identity = WindowsIdentity.GetCurrent())
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    private static bool IsElevated(WindowsIdentity identity)
    {
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator) ||
               !HasStandardIntegrity(identity.Token);
    }

    internal static void RequireStandardUser()
    {
        if (IsElevated())
            throw new InvalidOperationException(Message);
    }

    internal static void RequireStandardUser(IntPtr token)
    {
        using (var identity = new WindowsIdentity(token))
            if (IsElevated(identity))
                throw new InvalidOperationException(Message);
    }

    private static bool HasStandardIntegrity(IntPtr token)
    {
        int size;
        GetTokenInformation(token, 25, IntPtr.Zero, 0, out size); // TokenIntegrityLevel
        if (size <= 0 || size > 65536)
            throw new Win32Exception(Marshal.GetLastWin32Error());
        IntPtr buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (!GetTokenInformation(token, 25, buffer, size, out size))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            IntPtr sid = Marshal.ReadIntPtr(buffer);
            int count = Marshal.ReadByte(GetSidSubAuthorityCount(sid));
            return count > 0 && Marshal.ReadInt32(GetSidSubAuthority(sid, count - 1)) <= 0x2000;
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr token, int kind, IntPtr value, int size, out int used);
    [DllImport("advapi32.dll")] private static extern IntPtr GetSidSubAuthorityCount(IntPtr sid);
    [DllImport("advapi32.dll")] private static extern IntPtr GetSidSubAuthority(IntPtr sid, int index);
}
