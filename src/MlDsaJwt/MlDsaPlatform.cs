using System.Security.Cryptography;

namespace MlDsaJwt;

/// <summary>
/// The capability seam: whether this host's crypto library supports ML-DSA. The real platform
/// asks the BCL; tests replace it, because <see cref="MLDsa.IsSupported"/> cannot be faked.
/// </summary>
internal interface IMlDsaPlatform
{
    bool IsMLDsaSupported { get; }
}

internal sealed class SystemMlDsaPlatform : IMlDsaPlatform
{
    public static readonly SystemMlDsaPlatform Instance = new();

    public bool IsMLDsaSupported => MLDsa.IsSupported;
}
