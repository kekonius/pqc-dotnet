using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32;

namespace PqcDoctor;

/// <summary>Reads the facts about the machine this process runs on. The probes themselves live in Program.cs.</summary>
public static class ThisMachine
{
    public static Host Host()
    {
        if (OperatingSystem.IsWindows())
        {
            return new Host(HostOs.Windows, RuntimeInformation.OSDescription, WindowsBuild(), OpenSsl: null);
        }

        if (OperatingSystem.IsLinux())
        {
            return new Host(HostOs.Linux, RuntimeInformation.OSDescription, OsVersion(),
                OpenSslVersion.FromVersionNumber(SafeEvpPKeyHandle.OpenSslVersion));
        }

        return new Host(OperatingSystem.IsMacOS() ? HostOs.MacOS : HostOs.Other,
            RuntimeInformation.OSDescription, OsVersion(), OpenSsl: null);
    }

    private static string OsVersion() => Environment.OSVersion.Version.ToString();

    // Environment.OSVersion stops at the build number. The update build revision (UBR) is what
    // tells one cumulative update from another, and Windows keeps it only in the registry.
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static string WindowsBuild()
    {
        Version version = Environment.OSVersion.Version;
        object? ubr = Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "UBR", null);
        return ubr is int revision
            ? $"{version.Major}.{version.Minor}.{version.Build}.{revision}"
            : version.ToString();
    }
}
