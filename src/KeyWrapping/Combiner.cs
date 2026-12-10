using System.Security.Cryptography;

namespace KeyWrapping;

/// <summary>
/// The combiner: turns the two shared secrets of the hybrid into one AES-256 key.
/// </summary>
/// <remarks>
/// <para>
/// One HKDF-SHA-256 call (RFC 5869 extract-then-expand, from the BCL), with no salt. The input
/// key material is, in this fixed order and with nothing between them:
/// </para>
/// <list type="number">
/// <item>the ECDH P-256 shared secret (32 bytes, the X coordinate of the shared point),</item>
/// <item>the ML-KEM-768 shared secret (32 bytes),</item>
/// <item>the sender's ephemeral P-256 public key (65 bytes, uncompressed),</item>
/// <item>the recipient's P-256 public key (65 bytes, uncompressed),</item>
/// <item>the ML-KEM-768 ciphertext (1088 bytes).</item>
/// </list>
/// <para>
/// Every input has a fixed size for algorithm id 1, so the concatenation is unambiguous. The
/// <c>info</c> names the recipe and both algorithms. Binding the public
/// values matters (threat I4a): a negated ephemeral point gives the same raw ECDH secret, so a
/// combiner that took the secrets alone would not tell the two points apart.
/// </para>
/// <para>
/// The crypto-agility recipe (#15, planned) is to copy this layout inline under its own recipe
/// name rather than reference this recipe, so that each recipe can be lifted on its own.
/// </para>
/// </remarks>
internal static class Combiner
{
    /// <summary>The raw P-256 ECDH secret: the shared point's X coordinate, the size of the field.</summary>
    public const int EcdhSecretSize = 32;
    public const int KeySize = 32;

    /// <summary>The HKDF <c>info</c>: the recipe and both algorithms.</summary>
    /// <remarks>
    /// It carries no version of its own: the algorithm id versions the whole construction, so a
    /// change to this layout, the salt or any input is a new algorithm id.
    /// </remarks>
    public static ReadOnlySpan<byte> Info => "pqc-dotnet/kem-wrap ECDH-P256 ML-KEM-768"u8;

    public static void Derive(
        ReadOnlySpan<byte> ecdhSecret,
        ReadOnlySpan<byte> mlKemSecret,
        ReadOnlySpan<byte> ephemeralPublicKey,
        ReadOnlySpan<byte> recipientPublicKey,
        ReadOnlySpan<byte> kemCiphertext,
        Span<byte> destination)
    {
        int ciphertextSize = MLKemAlgorithm.MLKem768.CiphertextSizeInBytes;
        int mlKemSecretSize = MLKemAlgorithm.MLKem768.SharedSecretSizeInBytes;
        if (ecdhSecret.Length != EcdhSecretSize || mlKemSecret.Length != mlKemSecretSize
            || ephemeralPublicKey.Length != P256Point.Size || recipientPublicKey.Length != P256Point.Size
            || kemCiphertext.Length != ciphertextSize || destination.Length != KeySize)
        {
            throw new ArgumentException("A combiner input has the wrong size for algorithm id 1.");
        }

        int length = EcdhSecretSize + mlKemSecretSize + (2 * P256Point.Size) + ciphertextSize;
        Span<byte> inputKeyMaterial = stackalloc byte[length];
        try
        {
            int offset = 0;
            ecdhSecret.CopyTo(inputKeyMaterial);
            mlKemSecret.CopyTo(inputKeyMaterial[(offset += EcdhSecretSize)..]);
            ephemeralPublicKey.CopyTo(inputKeyMaterial[(offset += mlKemSecretSize)..]);
            recipientPublicKey.CopyTo(inputKeyMaterial[(offset += P256Point.Size)..]);
            kemCiphertext.CopyTo(inputKeyMaterial[(offset + P256Point.Size)..]);

            HKDF.DeriveKey(HashAlgorithmName.SHA256, inputKeyMaterial, destination, salt: [], Info);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(inputKeyMaterial);
        }
    }
}
