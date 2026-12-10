using System.Buffers.Binary;

namespace KeyWrapping;

/// <summary>
/// A data key encrypted for one recipient, with the header that says how. Immutable: made only
/// by <see cref="KeyWrap.Wrap"/> or <see cref="KeyWrap.Parse"/>, which check every field.
/// </summary>
/// <remarks>
/// Byte form, format version 1 (every size fixed by the algorithm id except the key id):
/// <code>
/// header:  version (1) ‖ algorithm id (1) ‖ key id length (1) ‖ key id (0..255)
///          ‖ ephemeral P-256 public key (65) ‖ ML-KEM-768 ciphertext (1088)
/// body:    nonce (12) ‖ encrypted data key (32) ‖ tag (16)
/// </code>
/// The whole header is AES-GCM associated data, followed by a 4-byte big-endian length of the
/// caller's context and the context itself. The context is never stored here.
/// </remarks>
public sealed class WrappedKey
{
    /// <summary>The longest key id the one-byte length prefix can describe.</summary>
    public const int MaxKeyIdLength = byte.MaxValue;

    internal const byte CurrentFormatVersion = 1;
    internal const int NonceSize = 12;
    internal const int DataKeySize = 32;
    internal const int TagSize = 16;

    private readonly byte[] keyId;
    private readonly byte[] ephemeralPublicKey;
    private readonly byte[] kemCiphertext;
    private readonly byte[] nonce;
    private readonly byte[] ciphertext;
    private readonly byte[] tag;

    internal WrappedKey(
        byte formatVersion,
        KeyWrapAlgorithm algorithm,
        ReadOnlySpan<byte> keyId,
        ReadOnlySpan<byte> ephemeralPublicKey,
        ReadOnlySpan<byte> kemCiphertext,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag)
    {
        FormatVersion = formatVersion;
        Algorithm = algorithm;
        this.keyId = keyId.ToArray();
        this.ephemeralPublicKey = ephemeralPublicKey.ToArray();
        this.kemCiphertext = kemCiphertext.ToArray();
        this.nonce = nonce.ToArray();
        this.ciphertext = ciphertext.ToArray();
        this.tag = tag.ToArray();
    }

    public byte FormatVersion { get; }

    public KeyWrapAlgorithm Algorithm { get; }

    /// <summary>Which recipient key to try. A label, never proof of who wrapped the key.</summary>
    public ReadOnlyMemory<byte> KeyId => keyId;

    public ReadOnlyMemory<byte> EphemeralPublicKey => ephemeralPublicKey;

    public ReadOnlyMemory<byte> KemCiphertext => kemCiphertext;

    public ReadOnlyMemory<byte> Nonce => nonce;

    /// <summary>The encrypted data key.</summary>
    public ReadOnlyMemory<byte> Ciphertext => ciphertext;

    public ReadOnlyMemory<byte> Tag => tag;

    /// <summary>The length of the byte form.</summary>
    public int Length => HeaderLength + NonceSize + DataKeySize + TagSize;

    private int HeaderLength => 3 + keyId.Length + ephemeralPublicKey.Length + kemCiphertext.Length;

    /// <summary>The byte form, for storage. <see cref="KeyWrap.Parse"/> reads it back.</summary>
    public byte[] ToBytes()
    {
        byte[] bytes = new byte[Length];
        WriteHeader(bytes, FormatVersion, Algorithm, keyId, ephemeralPublicKey, kemCiphertext);
        int offset = HeaderLength;
        nonce.CopyTo(bytes, offset);
        ciphertext.CopyTo(bytes, offset += NonceSize);
        tag.CopyTo(bytes, offset + DataKeySize);
        return bytes;
    }

    /// <summary>The AES-GCM associated data for this wrapped key and a caller's context.</summary>
    internal byte[] AssociatedData(ReadOnlySpan<byte> context) =>
        AssociatedData(FormatVersion, Algorithm, keyId, ephemeralPublicKey, kemCiphertext, context);

    /// <summary>
    /// The AES-GCM associated data: header ‖ 4-byte big-endian context length ‖ context. The
    /// header delimits itself (the key id has a length prefix) and the context carries its own
    /// length, so two different (header, context) pairs never give the same bytes (T1b).
    /// </summary>
    internal static byte[] AssociatedData(
        byte formatVersion,
        KeyWrapAlgorithm algorithm,
        ReadOnlySpan<byte> keyId,
        ReadOnlySpan<byte> ephemeralPublicKey,
        ReadOnlySpan<byte> kemCiphertext,
        ReadOnlySpan<byte> context)
    {
        int headerLength = 3 + keyId.Length + ephemeralPublicKey.Length + kemCiphertext.Length;
        byte[] associatedData = new byte[headerLength + sizeof(int) + context.Length];
        WriteHeader(associatedData, formatVersion, algorithm, keyId, ephemeralPublicKey, kemCiphertext);
        BinaryPrimitives.WriteInt32BigEndian(associatedData.AsSpan(headerLength), context.Length);
        context.CopyTo(associatedData.AsSpan(headerLength + sizeof(int)));
        return associatedData;
    }

    private static void WriteHeader(
        Span<byte> destination,
        byte formatVersion,
        KeyWrapAlgorithm algorithm,
        ReadOnlySpan<byte> keyId,
        ReadOnlySpan<byte> ephemeralPublicKey,
        ReadOnlySpan<byte> kemCiphertext)
    {
        destination[0] = formatVersion;
        destination[1] = (byte)algorithm;
        destination[2] = (byte)keyId.Length;
        int offset = 3;
        keyId.CopyTo(destination[offset..]);
        ephemeralPublicKey.CopyTo(destination[(offset += keyId.Length)..]);
        kemCiphertext.CopyTo(destination[(offset + ephemeralPublicKey.Length)..]);
    }
}
