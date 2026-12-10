using System.Security.Cryptography;

namespace CryptoAgility;

/// <summary>
/// The capability seam: what this host's crypto library supports. The real platform asks the
/// BCL; tests replace it, because <see cref="MLKem.IsSupported"/> cannot be faked.
/// </summary>
internal interface IAgilityPlatform
{
    bool IsMLKemSupported { get; }

    bool IsEcdhP256Supported { get; }
}

internal sealed class SystemAgilityPlatform : IAgilityPlatform
{
    public static readonly SystemAgilityPlatform Instance = new();

    public bool IsMLKemSupported => MLKem.IsSupported;

    // ECDiffieHellman has no IsSupported. It is present on every OS that .NET 10 runs on,
    // except the browser and WASI, where System.Security.Cryptography has no asymmetric keys.
    public bool IsEcdhP256Supported => !OperatingSystem.IsBrowser() && !OperatingSystem.IsWasi();
}
