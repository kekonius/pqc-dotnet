using System.Security.Cryptography;

namespace CryptoAgility;

/// <summary>
/// One algorithm id's key exchange. The three members differ only here: each derives an
/// AES-256-GCM key through its own combiner, and the envelope seals the payload the same way for
/// all of them.
/// </summary>
internal abstract class Member
{
    private static readonly Member[] All = [new ClassicalMember(), new HybridMember(), new PqcOnlyMember()];

    public abstract AgilityAlgorithm Id { get; }

    /// <summary>The algorithm set, as the HKDF <c>info</c> and messages name it.</summary>
    public abstract string Name { get; }

    /// <summary>The member header's size: fixed by the algorithm id.</summary>
    public abstract int HeaderSize { get; }

    protected static int CiphertextSize => MLKemAlgorithm.MLKem768.CiphertextSizeInBytes;

    protected static int MLKemSecretSize => MLKemAlgorithm.MLKem768.SharedSecretSizeInBytes;

    public abstract bool IsSupported(IAgilityPlatform platform);

    public static bool IsImplemented(AgilityAlgorithm id) => Array.Exists(All, member => member.Id == id);

    public static Member For(AgilityAlgorithm id) =>
        Array.Find(All, member => member.Id == id)
        ?? throw new ArgumentOutOfRangeException(nameof(id), AgilityAlgorithmText.Hex(id), "No member implements this algorithm id.");

    /// <summary>
    /// Threat T7: refuses a record whose material is not exactly this member's: the right curve,
    /// the right ML-KEM parameter set, and nothing missing or extra.
    /// </summary>
    public void CheckKeyMaterial(KeyRecord record)
    {
        if (!MaterialMatches(record))
        {
            throw new EnvelopeRejectedException(
                EnvelopeRejection.KeyMaterialMismatch,
                $"the key record labelled {AgilityAlgorithmText.Hex(Id)} does not hold exactly the {Name} keys that id needs.");
        }
    }

    /// <summary>
    /// Checks the member header on public data, before any key agreement. Its length is already
    /// exact; a member with an ephemeral point validates it here (key-wrapping T4).
    /// </summary>
    public virtual void ValidateHeader(ReadOnlySpan<byte> memberHeader)
    {
    }

    /// <summary>Generates this member's header for one recipient and derives the AES-256 key.</summary>
    public abstract void Seal(KeyRecord recipient, Span<byte> memberHeader, Span<byte> key);

    /// <summary>
    /// Agrees with the recipient's private key on a parsed, validated member header and derives
    /// the AES-256 key. Runs only after every check on public data and on the record.
    /// </summary>
    public abstract void Open(KeyRecord recipient, ReadOnlySpan<byte> memberHeader, Span<byte> key);

    protected abstract bool MaterialMatches(KeyRecord record);

    protected static bool IsP256(ECDiffieHellman? key)
    {
        if (key is null)
        {
            return false;
        }

        ECCurve curve = key.ExportParameters(includePrivateParameters: false).Curve;
        return curve.IsNamed
            && (curve.Oid.Value == "1.2.840.10045.3.1.7"
                || P256Names.Contains(curve.Oid.FriendlyName, StringComparer.OrdinalIgnoreCase));
    }

    protected static bool IsMLKem768(MLKem? key) => key is not null && key.Algorithm == MLKemAlgorithm.MLKem768;

    /// <summary>The recipient's P-256 public key, uncompressed: one of the combiner's inputs.</summary>
    protected static byte[] PublicPoint(ECDiffieHellman key) =>
        P256Point.Encode(key.ExportParameters(includePrivateParameters: false).Q);

    /// <summary>
    /// A fresh ephemeral P-256 key agreed with the recipient's: writes the ephemeral point and
    /// returns the raw secret, which the caller clears.
    /// </summary>
    protected static byte[] AgreeEphemeral(ECDiffieHellman recipient, Span<byte> ephemeralPoint)
    {
        using ECDiffieHellmanPublicKey recipientPublicKey = recipient.PublicKey;
        using var ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        P256Point.Encode(ephemeral.ExportParameters(includePrivateParameters: false).Q).CopyTo(ephemeralPoint);
        return ephemeral.DeriveRawSecretAgreement(recipientPublicKey);
    }

    protected static void CheckEphemeralPoint(ReadOnlySpan<byte> point)
    {
        // Key-wrapping T4: the point is attacker-controlled and meets the static private key in ECDH.
        if (!P256Point.IsValidUncompressed(point))
        {
            throw new EnvelopeRejectedException(
                EnvelopeRejection.InvalidEphemeralPoint,
                "the ephemeral P-256 public key is not an uncompressed point on the curve.");
        }
    }

    /// <summary>ECDH of the recipient's private key with a validated ephemeral point; the caller clears the secret.</summary>
    protected static byte[] AgreeStatic(ECDiffieHellman recipient, ReadOnlySpan<byte> ephemeralPoint)
    {
        using var ephemeral = ECDiffieHellman.Create(P256Point.Decode(ephemeralPoint));
        using ECDiffieHellmanPublicKey ephemeralPublicKey = ephemeral.PublicKey;
        return recipient.DeriveRawSecretAgreement(ephemeralPublicKey);
    }

    private static readonly string[] P256Names = ["nistP256", "ECDSA_P256", "ECDH_P256", "secp256r1", "prime256v1"];
}

/// <summary>Classical: ephemeral-static ECDH P-256. Member header: the ephemeral point (65).</summary>
internal sealed class ClassicalMember : Member
{
    public override AgilityAlgorithm Id => AgilityAlgorithm.EcdhP256;

    public override string Name => "ECDH-P256";

    public override int HeaderSize => P256Point.Size;

    public override bool IsSupported(IAgilityPlatform platform) => platform.IsEcdhP256Supported;

    public override void ValidateHeader(ReadOnlySpan<byte> memberHeader) => CheckEphemeralPoint(memberHeader);

    public override void Seal(KeyRecord recipient, Span<byte> memberHeader, Span<byte> key)
    {
        ECDiffieHellman p256 = recipient.P256!;
        byte[]? ecdhSecret = null;
        try
        {
            ecdhSecret = AgreeEphemeral(p256, memberHeader);
            Combiner.DeriveClassical(ecdhSecret, memberHeader, PublicPoint(p256), key);
        }
        finally
        {
            if (ecdhSecret is not null)
            {
                CryptographicOperations.ZeroMemory(ecdhSecret);
            }
        }
    }

    public override void Open(KeyRecord recipient, ReadOnlySpan<byte> memberHeader, Span<byte> key)
    {
        ECDiffieHellman p256 = recipient.P256!;
        byte[]? ecdhSecret = null;
        try
        {
            ecdhSecret = AgreeStatic(p256, memberHeader);
            Combiner.DeriveClassical(ecdhSecret, memberHeader, PublicPoint(p256), key);
        }
        finally
        {
            if (ecdhSecret is not null)
            {
                CryptographicOperations.ZeroMemory(ecdhSecret);
            }
        }
    }

    protected override bool MaterialMatches(KeyRecord record) => IsP256(record.P256) && record.MLKem is null;
}

/// <summary>
/// Hybrid: ECDH P-256 and ML-KEM-768. Member header: the ephemeral point (65) ‖ the ML-KEM
/// ciphertext (1088).
/// </summary>
internal sealed class HybridMember : Member
{
    public override AgilityAlgorithm Id => AgilityAlgorithm.EcdhP256MLKem768;

    public override string Name => "ECDH-P256 ML-KEM-768";

    public override int HeaderSize => P256Point.Size + CiphertextSize;

    public override bool IsSupported(IAgilityPlatform platform) => platform.IsEcdhP256Supported && platform.IsMLKemSupported;

    public override void ValidateHeader(ReadOnlySpan<byte> memberHeader) => CheckEphemeralPoint(memberHeader[..P256Point.Size]);

    public override void Seal(KeyRecord recipient, Span<byte> memberHeader, Span<byte> key)
    {
        ECDiffieHellman p256 = recipient.P256!;
        Span<byte> ephemeralPoint = memberHeader[..P256Point.Size];
        Span<byte> kemCiphertext = memberHeader[P256Point.Size..];
        byte[]? ecdhSecret = null;
        Span<byte> mlKemSecret = stackalloc byte[MLKemSecretSize];
        try
        {
            ecdhSecret = AgreeEphemeral(p256, ephemeralPoint);
            recipient.MLKem!.Encapsulate(kemCiphertext, mlKemSecret);
            Combiner.DeriveHybrid(ecdhSecret, mlKemSecret, ephemeralPoint, PublicPoint(p256), kemCiphertext, key);
        }
        finally
        {
            if (ecdhSecret is not null)
            {
                CryptographicOperations.ZeroMemory(ecdhSecret);
            }

            CryptographicOperations.ZeroMemory(mlKemSecret);
        }
    }

    public override void Open(KeyRecord recipient, ReadOnlySpan<byte> memberHeader, Span<byte> key)
    {
        ECDiffieHellman p256 = recipient.P256!;
        ReadOnlySpan<byte> ephemeralPoint = memberHeader[..P256Point.Size];
        ReadOnlySpan<byte> kemCiphertext = memberHeader[P256Point.Size..];
        byte[]? ecdhSecret = null;
        Span<byte> mlKemSecret = stackalloc byte[MLKemSecretSize];
        try
        {
            ecdhSecret = AgreeStatic(p256, ephemeralPoint);
            recipient.MLKem!.Decapsulate(kemCiphertext, mlKemSecret);
            Combiner.DeriveHybrid(ecdhSecret, mlKemSecret, ephemeralPoint, PublicPoint(p256), kemCiphertext, key);
        }
        finally
        {
            if (ecdhSecret is not null)
            {
                CryptographicOperations.ZeroMemory(ecdhSecret);
            }

            CryptographicOperations.ZeroMemory(mlKemSecret);
        }
    }

    protected override bool MaterialMatches(KeyRecord record) => IsP256(record.P256) && IsMLKem768(record.MLKem);
}

/// <summary>PQC-only: ML-KEM-768, a separately named option. Member header: the ML-KEM ciphertext (1088).</summary>
internal sealed class PqcOnlyMember : Member
{
    public override AgilityAlgorithm Id => AgilityAlgorithm.MLKem768;

    public override string Name => "ML-KEM-768";

    public override int HeaderSize => CiphertextSize;

    public override bool IsSupported(IAgilityPlatform platform) => platform.IsMLKemSupported;

    public override void Seal(KeyRecord recipient, Span<byte> memberHeader, Span<byte> key)
    {
        Span<byte> mlKemSecret = stackalloc byte[MLKemSecretSize];
        try
        {
            recipient.MLKem!.Encapsulate(memberHeader, mlKemSecret);
            Combiner.DerivePqcOnly(mlKemSecret, memberHeader, key);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(mlKemSecret);
        }
    }

    public override void Open(KeyRecord recipient, ReadOnlySpan<byte> memberHeader, Span<byte> key)
    {
        Span<byte> mlKemSecret = stackalloc byte[MLKemSecretSize];
        try
        {
            recipient.MLKem!.Decapsulate(memberHeader, mlKemSecret);
            Combiner.DerivePqcOnly(mlKemSecret, memberHeader, key);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(mlKemSecret);
        }
    }

    protected override bool MaterialMatches(KeyRecord record) => IsMLKem768(record.MLKem) && record.P256 is null;
}
