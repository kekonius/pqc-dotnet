using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace PqcDoctor;

/// <summary>Runs every capability probe on the machine this process runs on.</summary>
public static class ThisMachine
{
    public static CapabilityRecord Probe() => new(
        [
            new Capability(nameof(MLKem), MLKem.IsSupported),
            new Capability(nameof(MLDsa), MLDsa.IsSupported),
        ],
        CryptoLibrary(),
        RuntimeInformation.OSDescription,
        Environment.OSVersion.Version.ToString());

    private static string CryptoLibrary()
    {
        if (OperatingSystem.IsWindows())
        {
            return "Windows CNG";
        }

        if (OperatingSystem.IsLinux())
        {
            // OPENSSL_VERSION_NUMBER for OpenSSL 3 is 0xMNN00PP0: major, minor, patch.
            long version = SafeEvpPKeyHandle.OpenSslVersion;
            return $"OpenSSL {(version >> 28) & 0xF}.{(version >> 20) & 0xFF}.{(version >> 4) & 0xFF}";
        }

        return "none: .NET 10 has no PQC on this OS";
    }
}
