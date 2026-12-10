using System.Security.Cryptography;

namespace CryptoAgility;

/// <summary>
/// The combiners: one per member, each turning that member's shared secrets and public values
/// into one AES-256 key with a single HKDF-SHA-256 call.
/// </summary>
/// <remarks>
/// <para>
/// One HKDF-SHA-256 call (extract-then-expand, from the BCL), with no salt. Every member binds
/// its public values in the hybrid order, minus what it does not have (decision 16):
/// </para>
/// <list type="table">
/// <listheader><term>Member</term><description>Input key material, in this order, with nothing between</description></listheader>
/// <item><term>Classical</term><description>ECDH secret (32) ‖ ephemeral P-256 point (65) ‖ recipient P-256 point (65)</description></item>
/// <item><term>Hybrid</term><description>ECDH secret (32) ‖ ML-KEM secret (32) ‖ ephemeral point (65) ‖ recipient point (65) ‖ ML-KEM ciphertext (1088)</description></item>
/// <item><term>PQC-only</term><description>ML-KEM secret (32) ‖ ML-KEM ciphertext (1088)</description></item>
/// </list>
/// <para>
/// Every input has a fixed size for its algorithm id, so each concatenation is unambiguous. The
/// <c>info</c> names this recipe and the member's own algorithm set, so the members are domain
/// separated (threat T1) and a new parameter set gets a new name and a new id.
/// </para>
/// <para>
/// <b>Deliberate duplication.</b> The hybrid combiner is the key-wrapping recipe's (#14),
/// composed inline with the same input order and <c>info</c> layout under this recipe's name,
/// rather than referenced, so that each recipe can be lifted on its own. The shared fixed-input
/// vector in both recipes' tests keeps the two from drifting apart.
/// </para>
/// </remarks>
internal static class Combiner
{
    /// <summary>The raw P-256 ECDH secret: the shared point's X coordinate, the size of the field.</summary>
    public const int EcdhSecretSize = 32;
    public const int KeySize = 32;

    // Each carries no version of its own: the algorithm id versions the whole construction, so a
    // change to a layout, the salt or any input is a new algorithm id.
    public static ReadOnlySpan<byte> ClassicalInfo => "pqc-dotnet/agility ECDH-P256"u8;

    public static ReadOnlySpan<byte> HybridInfo => "pqc-dotnet/agility ECDH-P256 ML-KEM-768"u8;

    public static ReadOnlySpan<byte> PqcOnlyInfo => "pqc-dotnet/agility ML-KEM-768"u8;

    private static int MLKemSecretSize => MLKemAlgorithm.MLKem768.SharedSecretSizeInBytes;

    private static int CiphertextSize => MLKemAlgorithm.MLKem768.CiphertextSizeInBytes;

    public static void DeriveClassical(
        ReadOnlySpan<byte> ecdhSecret,
        ReadOnlySpan<byte> ephemeralPublicKey,
        ReadOnlySpan<byte> recipientPublicKey,
        Span<byte> destination)
    {
        if (ecdhSecret.Length != EcdhSecretSize || ephemeralPublicKey.Length != P256Point.Size
            || recipientPublicKey.Length != P256Point.Size || destination.Length != KeySize)
        {
            throw new ArgumentException("A classical combiner input has the wrong size.");
        }

        Span<byte> inputKeyMaterial = stackalloc byte[EcdhSecretSize + (2 * P256Point.Size)];
        try
        {
            ecdhSecret.CopyTo(inputKeyMaterial);
            ephemeralPublicKey.CopyTo(inputKeyMaterial[EcdhSecretSize..]);
            recipientPublicKey.CopyTo(inputKeyMaterial[(EcdhSecretSize + P256Point.Size)..]);
            HKDF.DeriveKey(HashAlgorithmName.SHA256, inputKeyMaterial, destination, salt: [], ClassicalInfo);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(inputKeyMaterial);
        }
    }

    public static void DeriveHybrid(
        ReadOnlySpan<byte> ecdhSecret,
        ReadOnlySpan<byte> mlKemSecret,
        ReadOnlySpan<byte> ephemeralPublicKey,
        ReadOnlySpan<byte> recipientPublicKey,
        ReadOnlySpan<byte> kemCiphertext,
        Span<byte> destination)
    {
        if (ecdhSecret.Length != EcdhSecretSize || mlKemSecret.Length != MLKemSecretSize
            || ephemeralPublicKey.Length != P256Point.Size || recipientPublicKey.Length != P256Point.Size
            || kemCiphertext.Length != CiphertextSize || destination.Length != KeySize)
        {
            throw new ArgumentException("A hybrid combiner input has the wrong size.");
        }

        Span<byte> inputKeyMaterial = stackalloc byte[EcdhSecretSize + MLKemSecretSize + (2 * P256Point.Size) + CiphertextSize];
        try
        {
            int offset = 0;
            ecdhSecret.CopyTo(inputKeyMaterial);
            mlKemSecret.CopyTo(inputKeyMaterial[(offset += EcdhSecretSize)..]);
            ephemeralPublicKey.CopyTo(inputKeyMaterial[(offset += MLKemSecretSize)..]);
            recipientPublicKey.CopyTo(inputKeyMaterial[(offset += P256Point.Size)..]);
            kemCiphertext.CopyTo(inputKeyMaterial[(offset + P256Point.Size)..]);
            HKDF.DeriveKey(HashAlgorithmName.SHA256, inputKeyMaterial, destination, salt: [], HybridInfo);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(inputKeyMaterial);
        }
    }

    public static void DerivePqcOnly(ReadOnlySpan<byte> mlKemSecret, ReadOnlySpan<byte> kemCiphertext, Span<byte> destination)
    {
        if (mlKemSecret.Length != MLKemSecretSize || kemCiphertext.Length != CiphertextSize || destination.Length != KeySize)
        {
            throw new ArgumentException("A PQC-only combiner input has the wrong size.");
        }

        Span<byte> inputKeyMaterial = stackalloc byte[MLKemSecretSize + CiphertextSize];
        try
        {
            mlKemSecret.CopyTo(inputKeyMaterial);
            kemCiphertext.CopyTo(inputKeyMaterial[MLKemSecretSize..]);
            HKDF.DeriveKey(HashAlgorithmName.SHA256, inputKeyMaterial, destination, salt: [], PqcOnlyInfo);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(inputKeyMaterial);
        }
    }
}
