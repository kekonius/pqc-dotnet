namespace CryptoAgility;

/// <summary>
/// One algorithm id's key exchange. The three members differ only here: each derives an
/// AES-256-GCM key, and the envelope seals the payload the same way for all of them.
/// </summary>
internal abstract class Member
{
    private static readonly Member[] All = [new ClassicalMember(), new HybridMember(), new PqcOnlyMember()];

    public abstract AgilityAlgorithm Id { get; }

    /// <summary>The algorithm set, as the HKDF <c>info</c> and messages name it.</summary>
    public abstract string Name { get; }

    public abstract bool IsSupported(IAgilityPlatform platform);

    public static bool IsImplemented(AgilityAlgorithm id) => Array.Exists(All, member => member.Id == id);

    public static Member For(AgilityAlgorithm id) =>
        Array.Find(All, member => member.Id == id)
        ?? throw new ArgumentOutOfRangeException(nameof(id), AgilityAlgorithmText.Hex(id), "No member implements this algorithm id.");
}

internal sealed class ClassicalMember : Member
{
    public override AgilityAlgorithm Id => AgilityAlgorithm.EcdhP256;

    public override string Name => "ECDH-P256";

    public override bool IsSupported(IAgilityPlatform platform) => platform.IsEcdhP256Supported;
}

internal sealed class HybridMember : Member
{
    public override AgilityAlgorithm Id => AgilityAlgorithm.EcdhP256MLKem768;

    public override string Name => "ECDH-P256 ML-KEM-768";

    public override bool IsSupported(IAgilityPlatform platform) => platform.IsEcdhP256Supported && platform.IsMLKemSupported;
}

internal sealed class PqcOnlyMember : Member
{
    public override AgilityAlgorithm Id => AgilityAlgorithm.MLKem768;

    public override string Name => "ML-KEM-768";

    public override bool IsSupported(IAgilityPlatform platform) => platform.IsMLKemSupported;
}
