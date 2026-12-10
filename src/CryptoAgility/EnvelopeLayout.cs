using System.Buffers.Binary;

namespace CryptoAgility;

/// <summary>
/// The envelope's byte form, format version 1. Every size is fixed by the algorithm id except the
/// key id's and the payload's, and both of those are written in the header.
/// </summary>
/// <remarks>
/// <code>
/// header:  version (1) ‖ algorithm id (2, big-endian) ‖ key id length (1) ‖ key id (0..255)
///          ‖ payload length (4, big-endian) ‖ member header (fixed by the algorithm id)
/// body:    nonce (12) ‖ ciphertext (payload length) ‖ tag (16)
/// </code>
/// The AES-GCM associated data is the header, then a 4-byte big-endian length of the caller's
/// context, then the context. The context is never stored.
/// </remarks>
internal static class EnvelopeLayout
{
    public const int NonceSize = 12;
    public const int TagSize = 16;

    /// <summary>The leading fields before the key id: version, algorithm id and key id length.</summary>
    public const int LeadingFieldsSize = 1 + 2 + 1;
    public const int PayloadLengthSize = 4;

    /// <summary>Everything but the key id and the payload: the member's fixed overhead.</summary>
    public static int FixedOverhead(Member member) => LeadingFieldsSize + PayloadLengthSize + member.HeaderSize + NonceSize + TagSize;

    /// <summary>The header up to the member header: leading fields, key id, payload length.</summary>
    public static int CommonHeaderLength(int keyIdLength) => LeadingFieldsSize + keyIdLength + PayloadLengthSize;

    public static int HeaderLength(Member member, int keyIdLength) => CommonHeaderLength(keyIdLength) + member.HeaderSize;

    public static int EnvelopeLength(Member member, int keyIdLength, int payloadLength) =>
        FixedOverhead(member) + keyIdLength + payloadLength;

    public static void WriteCommonHeader(Span<byte> destination, AgilityAlgorithm algorithm, ReadOnlySpan<byte> keyId, int payloadLength)
    {
        destination[0] = AgilityRegistry.FormatVersion;
        BinaryPrimitives.WriteUInt16BigEndian(destination[1..], (ushort)algorithm);
        destination[3] = (byte)keyId.Length;
        keyId.CopyTo(destination[LeadingFieldsSize..]);
        BinaryPrimitives.WriteInt32BigEndian(destination[(LeadingFieldsSize + keyId.Length)..], payloadLength);
    }

    /// <summary>
    /// header ‖ 4-byte big-endian context length ‖ context. The header delimits itself (the key
    /// id has a length prefix and the member header's size is fixed by the algorithm id) and the
    /// context carries its own length, so two different (header, context) pairs never give the
    /// same bytes (key-wrapping T1b).
    /// </summary>
    public static byte[] AssociatedData(ReadOnlySpan<byte> header, ReadOnlySpan<byte> context)
    {
        byte[] associatedData = new byte[header.Length + sizeof(int) + context.Length];
        header.CopyTo(associatedData);
        BinaryPrimitives.WriteInt32BigEndian(associatedData.AsSpan(header.Length), context.Length);
        context.CopyTo(associatedData.AsSpan(header.Length + sizeof(int)));
        return associatedData;
    }
}
