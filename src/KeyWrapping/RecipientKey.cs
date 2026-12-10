using System.Security.Cryptography;

namespace KeyWrapping;

/// <summary>
/// The recipient's side: its P-256 and ML-KEM-768 private keys and the key id they go by.
/// </summary>
/// <remarks>
/// This object does not own the keys: it never disposes them. The caller keeps them in a
/// <c>using</c> for as long as this object is in use. The key id is a label, never proof: pick
/// the recipient key from the authenticated requester's scope, never from a wrapped key's header.
/// </remarks>
public sealed class RecipientKey
{
    private static readonly string[] P256Names = ["nistP256", "ECDSA_P256", "ECDH_P256", "secp256r1", "prime256v1"];
    private const string P256Oid = "1.2.840.10045.3.1.7";

    private readonly byte[] keyId;
    private readonly byte[] p256PublicKey;

    /// <param name="keyId">The key id these keys go by: raw bytes, at most 255, no personal data.</param>
    /// <param name="p256">The recipient's P-256 key pair. Not disposed by this object.</param>
    /// <param name="mlKem">The recipient's ML-KEM-768 key pair. Not disposed by this object.</param>
    public RecipientKey(ReadOnlySpan<byte> keyId, ECDiffieHellman p256, MLKem mlKem)
    {
        ArgumentNullException.ThrowIfNull(p256);
        ArgumentNullException.ThrowIfNull(mlKem);
        if (keyId.Length > WrappedKey.MaxKeyIdLength)
        {
            throw new ArgumentException(
                $"A key id is at most {WrappedKey.MaxKeyIdLength} bytes; this one is {keyId.Length}.", nameof(keyId));
        }

        ECParameters parameters = p256.ExportParameters(includePrivateParameters: false);
        if (!IsP256(parameters.Curve))
        {
            throw new ArgumentException("The ECDH key is not on P-256.", nameof(p256));
        }

        if (mlKem.Algorithm != MLKemAlgorithm.MLKem768)
        {
            throw new ArgumentException($"The ML-KEM key is {mlKem.Algorithm.Name}, not ML-KEM-768.", nameof(mlKem));
        }

        this.keyId = keyId.ToArray();
        p256PublicKey = Uncompressed(parameters.Q);
        P256 = p256;
        MLKem = mlKem;
    }

    /// <summary>The key id these keys go by.</summary>
    public ReadOnlySpan<byte> KeyId => keyId;

    internal ECDiffieHellman P256 { get; }

    internal MLKem MLKem { get; }

    /// <summary>The recipient's P-256 public key, uncompressed: one of the combiner's inputs.</summary>
    internal ReadOnlySpan<byte> P256PublicKey => p256PublicKey;

    /// <summary>The public half, to hand to senders over an authenticated channel.</summary>
    public RecipientPublicKey ExportPublicKey() =>
        new(keyId, p256PublicKey, MLKem.ExportEncapsulationKey());

    internal static byte[] Uncompressed(ECPoint q)
    {
        byte[] point = new byte[P256Point.Size];
        point[0] = 0x04;
        q.X.AsSpan().CopyTo(point.AsSpan(1 + 32 - q.X!.Length, q.X.Length));
        q.Y.AsSpan().CopyTo(point.AsSpan(33 + 32 - q.Y!.Length, q.Y.Length));
        return point;
    }

    private static bool IsP256(ECCurve curve) =>
        curve.IsNamed
        && (curve.Oid.Value == P256Oid || P256Names.Contains(curve.Oid.FriendlyName, StringComparer.OrdinalIgnoreCase));
}
