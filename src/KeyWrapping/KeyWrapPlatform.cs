using System.Security.Cryptography;

namespace KeyWrapping;

/// <summary>
/// The capability seam: what this host's crypto library supports. The real platform asks the
/// BCL; tests replace it, because <see cref="MLKem.IsSupported"/> cannot be faked.
/// </summary>
internal interface IKeyWrapPlatform
{
    bool IsMLKemSupported { get; }

    bool IsEcdhP256Supported { get; }
}

internal sealed class SystemKeyWrapPlatform : IKeyWrapPlatform
{
    public static readonly SystemKeyWrapPlatform Instance = new();

    public bool IsMLKemSupported => MLKem.IsSupported;

    // ECDiffieHellman has no IsSupported. It is present on every OS that .NET 10 runs on,
    // except the browser and WASI, where System.Security.Cryptography has no asymmetric keys.
    public bool IsEcdhP256Supported => !OperatingSystem.IsBrowser() && !OperatingSystem.IsWasi();
}
