namespace KeyWrapping;

/// <summary>
/// What a sender needs to wrap for one recipient: the key id and the recipient's P-256 and
/// ML-KEM-768 public keys. The keys are checked when <see cref="KeyWrap.Wrap"/> uses them.
/// </summary>
/// <remarks>
/// The recipe cannot tell whose keys these are. They must come from an authenticated source
/// (threat S2): whoever swaps them receives the data key, and nothing fails.
/// </remarks>
public sealed class RecipientPublicKey
{
    /// <param name="keyId">
    /// Which recipient key the wrapped key is for: raw bytes, at most 255. It is stored in clear
    /// in every wrapped key, so it must hold no personal data.
    /// </param>
    /// <param name="p256PublicKey">The recipient's P-256 public key, uncompressed (0x04 ‖ X ‖ Y, 65 bytes).</param>
    /// <param name="mlKemEncapsulationKey">The recipient's ML-KEM-768 encapsulation key (1184 bytes).</param>
    public RecipientPublicKey(
        ReadOnlySpan<byte> keyId,
        ReadOnlySpan<byte> p256PublicKey,
        ReadOnlySpan<byte> mlKemEncapsulationKey)
    {
        if (keyId.Length > WrappedKey.MaxKeyIdLength)
        {
            throw new ArgumentException(
                $"A key id is at most {WrappedKey.MaxKeyIdLength} bytes; this one is {keyId.Length}.", nameof(keyId));
        }

        KeyId = keyId.ToArray();
        P256PublicKey = p256PublicKey.ToArray();
        MLKemEncapsulationKey = mlKemEncapsulationKey.ToArray();
    }

    public ReadOnlyMemory<byte> KeyId { get; }

    public ReadOnlyMemory<byte> P256PublicKey { get; }

    public ReadOnlyMemory<byte> MLKemEncapsulationKey { get; }
}
