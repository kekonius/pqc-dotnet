using System.Security.Cryptography;

namespace KeyWrapping;

/// <summary>
/// Hybrid key wrapping: protects a 32-byte data key for one recipient with ephemeral-static
/// ECDH on P-256 and ML-KEM-768, both shared secrets through one combiner, and AES-256-GCM
/// with the header and an optional caller context as associated data.
/// </summary>
/// <remarks>
/// <para>
/// An instance is a configured reader: its allow-list of algorithm ids is fixed at construction.
/// It holds no keys and no other state. The recipe logs nothing.
/// </para>
/// <para>
/// Wrapping is not authentication: anyone with the recipient's public keys can wrap, so a
/// successful unwrap means "wrapped for this key", never "trusted".
/// </para>
/// </remarks>
public sealed class KeyWrap
{
    /// <summary>The one message every failure after key agreement starts carries (threat I1).</summary>
    public const string UnwrapFailedMessage = "The wrapped key could not be unwrapped.";

    private const string PlatformRequirement =
        "Hybrid key wrapping needs ML-KEM-768 and ECDH P-256 from the operating system's crypto library: " +
        "OpenSSL 3.5 or newer on Linux, or Windows 11 24H2 or later / Windows Server 2025, patched to " +
        "November 2025 or later. macOS is unsupported in .NET 10. Run pqc-doctor to see what this host supports.";

    private static readonly KeyWrapAlgorithm[] Implemented = [KeyWrapAlgorithm.EcdhP256MLKem768];

    private readonly KeyWrapAlgorithm[] allowed;
    private readonly IKeyWrapPlatform platform;

    /// <summary>A reader that accepts the current hybrid algorithm id only.</summary>
    public KeyWrap()
        : this(Implemented)
    {
    }

    /// <summary>A reader that accepts the algorithm ids given, and no other.</summary>
    /// <param name="allowedAlgorithms">
    /// Copied once, here; later changes to the source have no effect. Never empty, and every id
    /// must be one this recipe implements. Keep it in code or protected configuration, never in
    /// request input.
    /// </param>
    public KeyWrap(IEnumerable<KeyWrapAlgorithm> allowedAlgorithms)
        : this(allowedAlgorithms, SystemKeyWrapPlatform.Instance)
    {
    }

    internal KeyWrap(IEnumerable<KeyWrapAlgorithm> allowedAlgorithms, IKeyWrapPlatform platform)
    {
        ArgumentNullException.ThrowIfNull(allowedAlgorithms);
        KeyWrapAlgorithm[] copy = allowedAlgorithms.Distinct().ToArray();
        if (copy.Length == 0)
        {
            throw new ArgumentException("The allow-list is empty: it must name at least one algorithm id.", nameof(allowedAlgorithms));
        }

        KeyWrapAlgorithm[] unknown = copy.Except(Implemented).ToArray();
        if (unknown.Length > 0)
        {
            throw new ArgumentException(
                $"The allow-list names algorithm ids this recipe does not implement: {string.Join(", ", unknown.Select(id => (byte)id))}.",
                nameof(allowedAlgorithms));
        }

        allowed = copy;
        this.platform = platform;
    }

    /// <summary>The algorithm ids this reader accepts.</summary>
    public IReadOnlyList<KeyWrapAlgorithm> AllowedAlgorithms => Array.AsReadOnly(allowed);

    /// <summary>Wraps a data key for one recipient, under the current hybrid algorithm id.</summary>
    /// <param name="recipient">The recipient's public keys, from an authenticated source.</param>
    /// <param name="dataKey">Exactly 32 bytes.</param>
    /// <param name="context">
    /// Optional; bound into the associated data, never stored. The same context must be given
    /// to unwrap. No context and an empty context are the same.
    /// </param>
    public WrappedKey Wrap(RecipientPublicKey recipient, ReadOnlySpan<byte> dataKey, ReadOnlySpan<byte> context = default)
    {
        ArgumentNullException.ThrowIfNull(recipient);
        RequireSupportedPlatform();
        if (dataKey.Length != WrappedKey.DataKeySize)
        {
            throw new ArgumentException(
                $"The data key must be exactly {WrappedKey.DataKeySize} bytes; it is {dataKey.Length}.", nameof(dataKey));
        }

        // T0: refuse malformed recipient keys before any work.
        ReadOnlySpan<byte> recipientPoint = recipient.P256PublicKey.Span;
        if (!P256Point.IsValidUncompressed(recipientPoint))
        {
            throw new KeyWrapRejectedException(
                KeyWrapRejection.InvalidRecipientPublicKey,
                "the recipient's P-256 public key is not an uncompressed point on the curve.");
        }

        using MLKem recipientMLKem = ImportEncapsulationKey(recipient.MLKemEncapsulationKey.Span);
        using ECDiffieHellman recipientP256 = ECDiffieHellman.Create(P256Point.Decode(recipientPoint));
        using ECDiffieHellmanPublicKey recipientP256PublicKey = recipientP256.PublicKey;

        KeyWrapAlgorithm algorithm = KeyWrapAlgorithm.EcdhP256MLKem768;
        ReadOnlySpan<byte> keyId = recipient.KeyId.Span;
        int ciphertextSize = MLKemAlgorithm.MLKem768.CiphertextSizeInBytes;
        byte[] kemCiphertext = new byte[ciphertextSize];
        byte[]? ecdhSecret = null;
        Span<byte> mlKemSecret = stackalloc byte[MLKemAlgorithm.MLKem768.SharedSecretSizeInBytes];
        Span<byte> wrappingKey = stackalloc byte[Combiner.KeySize];
        try
        {
            using ECDiffieHellman ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            byte[] ephemeralPoint = P256Point.Encode(ephemeral.ExportParameters(includePrivateParameters: false).Q);
            ecdhSecret = ephemeral.DeriveRawSecretAgreement(recipientP256PublicKey);
            recipientMLKem.Encapsulate(kemCiphertext, mlKemSecret);

            Combiner.Derive(ecdhSecret, mlKemSecret, ephemeralPoint, recipientPoint, kemCiphertext, wrappingKey);
            CryptographicOperations.ZeroMemory(ecdhSecret);
            CryptographicOperations.ZeroMemory(mlKemSecret);

            // A fresh random nonce for this single encryption; the wrapping key is fresh too.
            byte[] nonce = RandomNumberGenerator.GetBytes(WrappedKey.NonceSize);
            byte[] encryptedDataKey = new byte[WrappedKey.DataKeySize];
            byte[] tag = new byte[WrappedKey.TagSize];
            byte[] associatedData = WrappedKey.AssociatedData(
                WrappedKey.CurrentFormatVersion, algorithm, keyId, ephemeralPoint, kemCiphertext, context);
            using (var aes = new AesGcm(wrappingKey, WrappedKey.TagSize))
            {
                aes.Encrypt(nonce, dataKey, encryptedDataKey, tag, associatedData);
            }

            return new WrappedKey(
                WrappedKey.CurrentFormatVersion, algorithm, keyId, ephemeralPoint, kemCiphertext, nonce, encryptedDataKey, tag);
        }
        finally
        {
            if (ecdhSecret is not null)
            {
                CryptographicOperations.ZeroMemory(ecdhSecret);
            }

            CryptographicOperations.ZeroMemory(mlKemSecret);
            CryptographicOperations.ZeroMemory(wrappingKey);
        }
    }

    /// <summary>
    /// Unwraps a data key and returns it in a new array. The caller owns the array and must
    /// clear it with <see cref="CryptographicOperations.ZeroMemory"/> when done; prefer the
    /// overload that writes into a caller-provided buffer.
    /// </summary>
    public byte[] Unwrap(RecipientKey recipient, WrappedKey wrapped, ReadOnlySpan<byte> context = default)
    {
        byte[] dataKey = new byte[WrappedKey.DataKeySize];
        Unwrap(recipient, wrapped, dataKey, context);
        return dataKey;
    }

    /// <summary>
    /// Unwraps a data key into <paramref name="destination"/>, which must be exactly 32 bytes.
    /// On any failure the destination is left zeroed.
    /// </summary>
    /// <param name="context">
    /// The context given to wrap; pass an empty span for none. It has no default here so that a
    /// call with a byte array is never ambiguous with the array-returning overload.
    /// </param>
    /// <exception cref="KeyWrapRejectedException">Refused on public data, before any key agreement.</exception>
    /// <exception cref="CryptographicException">
    /// Any failure after key agreement starts (wrong key, wrong context, tampered bytes), always
    /// with <see cref="UnwrapFailedMessage"/>.
    /// </exception>
    /// <exception cref="PlatformNotSupportedException">This host lacks ML-KEM-768 or ECDH P-256.</exception>
    public void Unwrap(RecipientKey recipient, WrappedKey wrapped, Span<byte> destination, ReadOnlySpan<byte> context)
    {
        try
        {
            ArgumentNullException.ThrowIfNull(recipient);
            ArgumentNullException.ThrowIfNull(wrapped);
            RequireSupportedPlatform();
            if (destination.Length != WrappedKey.DataKeySize)
            {
                throw new ArgumentException(
                    $"The destination must be exactly {WrappedKey.DataKeySize} bytes; it is {destination.Length}.", nameof(destination));
            }

            CheckBeforeKeyAgreement(recipient, wrapped);
            UnwrapAfterChecks(recipient, wrapped, destination, context);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(destination);
            throw;
        }
    }

    /// <summary>
    /// Reads a wrapped key's byte form. All checks run on public data, before any crypto: the
    /// format version first, then the algorithm id against the allow-list, then exact lengths
    /// for that id, then the ephemeral point.
    /// </summary>
    /// <exception cref="KeyWrapRejectedException">The bytes are not a wrapped key this reader accepts.</exception>
    public WrappedKey Parse(ReadOnlySpan<byte> bytes)
    {
        // T2: no field is read before its length is known to be present, no size comes from
        // the input except the key id's (at most 255), and nothing may follow the tag.
        if (bytes.IsEmpty)
        {
            throw Malformed("the input is empty.");
        }

        byte formatVersion = bytes[0];
        CheckFormatVersion(formatVersion);

        if (bytes.Length < 2)
        {
            throw Malformed("the input ends before the algorithm id.");
        }

        var algorithm = (KeyWrapAlgorithm)bytes[1];
        CheckAlgorithm(algorithm);

        if (bytes.Length < 3)
        {
            throw Malformed("the input ends before the key id length.");
        }

        // Sizes for algorithm id 1, the only one on any allow-list today.
        int keyIdLength = bytes[2];
        int pointSize = P256Point.Size;
        int ciphertextSize = MLKemAlgorithm.MLKem768.CiphertextSizeInBytes;
        int expected = WrappedKey.HeaderLengthFor(keyIdLength)
            + WrappedKey.NonceSize + WrappedKey.DataKeySize + WrappedKey.TagSize;
        if (bytes.Length != expected)
        {
            throw Malformed($"the input is {bytes.Length} bytes; a key id of {keyIdLength} bytes makes it {expected}.");
        }

        int offset = 3;
        ReadOnlySpan<byte> keyId = bytes.Slice(offset, keyIdLength);
        ReadOnlySpan<byte> ephemeralPoint = bytes.Slice(offset += keyIdLength, pointSize);
        ReadOnlySpan<byte> kemCiphertext = bytes.Slice(offset += pointSize, ciphertextSize);
        ReadOnlySpan<byte> nonce = bytes.Slice(offset += ciphertextSize, WrappedKey.NonceSize);
        ReadOnlySpan<byte> encryptedDataKey = bytes.Slice(offset += WrappedKey.NonceSize, WrappedKey.DataKeySize);
        ReadOnlySpan<byte> tag = bytes.Slice(offset + WrappedKey.DataKeySize, WrappedKey.TagSize);

        CheckEphemeralPoint(ephemeralPoint);

        return new WrappedKey(formatVersion, algorithm, keyId, ephemeralPoint, kemCiphertext, nonce, encryptedDataKey, tag);
    }

    private static KeyWrapRejectedException Malformed(string detail) =>
        new(KeyWrapRejection.Malformed, detail);

    // Public data only: every refusal here is distinct, and none of it touches a private key.
    private void CheckBeforeKeyAgreement(RecipientKey recipient, WrappedKey wrapped)
    {
        CheckFormatVersion(wrapped.FormatVersion);
        CheckAlgorithm(wrapped.Algorithm);

        // The key id is public header data, so an ordinary comparison is fine (threat S3b).
        if (!wrapped.KeyId.Span.SequenceEqual(recipient.KeyId))
        {
            throw new KeyWrapRejectedException(
                KeyWrapRejection.KeyIdMismatch,
                $"the wrapped key names key id {Convert.ToHexString(wrapped.KeyId.Span)}, " +
                $"but the recipient key is {Convert.ToHexString(recipient.KeyId)}.");
        }

        CheckEphemeralPoint(wrapped.EphemeralPublicKey.Span);
    }

    private static void UnwrapAfterChecks(RecipientKey recipient, WrappedKey wrapped, Span<byte> destination, ReadOnlySpan<byte> context)
    {
        // From here on, every failure is the same failure (threat I1): one type, one message,
        // no inner exception, and no check that tells a wrong key from a tampered byte.
        byte[]? ecdhSecret = null;
        Span<byte> mlKemSecret = stackalloc byte[MLKemAlgorithm.MLKem768.SharedSecretSizeInBytes];
        Span<byte> wrappingKey = stackalloc byte[Combiner.KeySize];
        try
        {
            using ECDiffieHellman ephemeral = ECDiffieHellman.Create(P256Point.Decode(wrapped.EphemeralPublicKey.Span));
            using ECDiffieHellmanPublicKey ephemeralPublicKey = ephemeral.PublicKey;
            ecdhSecret = recipient.P256.DeriveRawSecretAgreement(ephemeralPublicKey);
            recipient.MLKem.Decapsulate(wrapped.KemCiphertext.Span, mlKemSecret);

            Combiner.Derive(
                ecdhSecret,
                mlKemSecret,
                wrapped.EphemeralPublicKey.Span,
                recipient.P256PublicKey,
                wrapped.KemCiphertext.Span,
                wrappingKey);
            CryptographicOperations.ZeroMemory(ecdhSecret);
            CryptographicOperations.ZeroMemory(mlKemSecret);

            using var aes = new AesGcm(wrappingKey, WrappedKey.TagSize);
            aes.Decrypt(wrapped.Nonce.Span, wrapped.EncryptedDataKey.Span, wrapped.Tag.Span, destination, wrapped.AssociatedData(context));
        }
#pragma warning disable CA1031 // Every failure after key agreement must look the same (I1).
        catch (Exception)
#pragma warning restore CA1031
        {
            CryptographicOperations.ZeroMemory(destination);
            throw new CryptographicException(UnwrapFailedMessage);
        }
        finally
        {
            if (ecdhSecret is not null)
            {
                CryptographicOperations.ZeroMemory(ecdhSecret);
            }

            CryptographicOperations.ZeroMemory(mlKemSecret);
            CryptographicOperations.ZeroMemory(wrappingKey);
        }
    }

    private static void CheckFormatVersion(byte formatVersion)
    {
        if (formatVersion != WrappedKey.CurrentFormatVersion)
        {
            throw new KeyWrapRejectedException(
                KeyWrapRejection.UnknownFormatVersion, $"format version {formatVersion} is not one this recipe reads.");
        }
    }

    private void CheckAlgorithm(KeyWrapAlgorithm algorithm)
    {
        if (Array.IndexOf(allowed, algorithm) < 0)
        {
            throw new KeyWrapRejectedException(
                KeyWrapRejection.AlgorithmNotAllowed, $"algorithm id {(byte)algorithm} is not on this reader's allow-list.");
        }
    }

    private static void CheckEphemeralPoint(ReadOnlySpan<byte> point)
    {
        // T4: the point is attacker-controlled and meets the static private key in ECDH.
        if (!P256Point.IsValidUncompressed(point))
        {
            throw new KeyWrapRejectedException(
                KeyWrapRejection.InvalidEphemeralPoint,
                "the ephemeral P-256 public key is not an uncompressed point on the curve.");
        }
    }

    private void RequireSupportedPlatform()
    {
        // Never a classical-only fallback: without ML-KEM there is no wrap and no unwrap.
        if (!platform.IsMLKemSupported || !platform.IsEcdhP256Supported)
        {
            throw new PlatformNotSupportedException(PlatformRequirement);
        }
    }

    private static MLKem ImportEncapsulationKey(ReadOnlySpan<byte> encapsulationKey)
    {
        if (encapsulationKey.Length != MLKemAlgorithm.MLKem768.EncapsulationKeySizeInBytes)
        {
            throw new KeyWrapRejectedException(
                KeyWrapRejection.InvalidRecipientPublicKey,
                $"the recipient's ML-KEM-768 encapsulation key is {encapsulationKey.Length} bytes, " +
                $"not {MLKemAlgorithm.MLKem768.EncapsulationKeySizeInBytes}.");
        }

        try
        {
            return MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem768, encapsulationKey);
        }
        catch (CryptographicException)
        {
            throw new KeyWrapRejectedException(
                KeyWrapRejection.InvalidRecipientPublicKey,
                "the recipient's ML-KEM-768 encapsulation key failed import.");
        }
    }
}
