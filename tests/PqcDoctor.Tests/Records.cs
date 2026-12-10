using PqcDoctor;

namespace PqcDoctor.Tests;

internal static class Records
{
    public static CapabilityRecord AlpineWithoutMLDsa() => new(
        [new Capability("MLKem", IsSupported: true), new Capability("MLDsa", IsSupported: false)],
        CryptoLibrary: "OpenSSL 3.5.10",
        OsDescription: "Alpine Linux v3.24",
        OsBuild: "6.8.0.1");

    public static CapabilityRecord FullySupported() => new(
        [new Capability("MLKem", IsSupported: true), new Capability("MLDsa", IsSupported: true)],
        CryptoLibrary: "Windows CNG",
        OsDescription: "Microsoft Windows 10.0.26100",
        OsBuild: "10.0.26100.0");
}
