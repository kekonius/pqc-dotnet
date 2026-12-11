using PqcDoctor;

namespace PqcDoctor.Tests;

/// <summary>Hand-built hosts and the records they give, one per reason a capability can be missing.</summary>
internal static class Records
{
    public static readonly Host Alpine = new(HostOs.Linux, "Alpine Linux v3.24", "6.8.0.1", OpenSslVersion.Parse("OpenSSL 3.5.10"));

    public static readonly Host UbuntuWithOpenSsl30 = new(HostOs.Linux, "Ubuntu 24.04.3 LTS", "6.8.0.85", OpenSslVersion.Parse("OpenSSL 3.0.13"));

    public static readonly Host AlpineWithOpenSsl355 = new(HostOs.Linux, "Alpine Linux v3.23", "6.8.0.1", OpenSslVersion.Parse("OpenSSL 3.5.5"));

    public static readonly Host OldWindows = new(HostOs.Windows, "Microsoft Windows 10.0.22631", "10.0.22631.4317", OpenSsl: null);

    public static readonly Host WindowsServer2025 =
        new(HostOs.Windows, "Microsoft Windows 10.0.26100", "10.0.26100.7171", OpenSsl: null);

    public static readonly Host MacOS = new(HostOs.MacOS, "Darwin 25.1.0", "25.1.0", OpenSsl: null);

    public static CapabilityRecord AlpineWithoutMLDsa() =>
        Alpine.Record(ToolName.Stable, [("MLKem", true), ("MLDsa", false)]);

    public static CapabilityRecord FullySupported() =>
        WindowsServer2025.Record(ToolName.Stable, [("MLKem", true), ("MLDsa", true)]);

    public static CapabilityRecord NothingSupportedOn(Host host) =>
        host.Record(ToolName.Stable, [("MLKem", false), ("MLDsa", false)]);
}
