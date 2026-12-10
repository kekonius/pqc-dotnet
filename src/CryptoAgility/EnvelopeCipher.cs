using System.Buffers.Binary;
using System.Security.Cryptography;

namespace CryptoAgility;

/// <summary>
/// Writes and reads envelopes under one registry and one key store. Immutable: to rotate, build a
/// new registry and a new cipher, and swap the host's reference (threat T4).
/// </summary>
/// <remarks>
/// <para>
/// A write seals the payload under the registry default, to the key store's current key for that
/// id and the caller's context. A read accepts only an id on the allow-list, asks the key store
/// for the envelope's key id, checks the record, and opens. Every operation uses the one
/// registry this instance holds, from start to finish.
/// </para>
/// <para>
/// Writing is not authentication: anyone with a recipient's public key can write an envelope that
/// reads fine. The recipe logs nothing and caches no keys.
/// </para>
/// </remarks>
public sealed class EnvelopeCipher
{
    /// <summary>The one message every failure after key agreement starts carries (key-wrapping I1).</summary>
    public const string ReadFailedMessage = "The envelope could not be read.";

    private readonly AgilityRegistry registry;
    private readonly IKeyStore keyStore;

    /// <param name="registry">Built from configuration only, never from request or tenant input.</param>
    /// <param name="keyStore">The host's adapter.</param>
    public EnvelopeCipher(AgilityRegistry registry, IKeyStore keyStore)
    {
        ArgumentNullException.ThrowIfNull(registry);
        ArgumentNullException.ThrowIfNull(keyStore);
        this.registry = registry;
        this.keyStore = keyStore;
    }

    /// <summary>The registry this cipher uses for every operation.</summary>
    public AgilityRegistry Registry => registry;

    /// <summary>
    /// Seals a payload under the registry's default algorithm id, to the key store's current key.
    /// There is no algorithm parameter: the default is the only way in.
    /// </summary>
    /// <param name="plaintext">At most the registry's maximum payload size.</param>
    /// <param name="context">
    /// Optional; bound into the associated data and passed to the key store, never stored. The
    /// same context must be given to read. No context and an empty context are the same. Build
    /// its scope part from the authenticated principal, never from request input.
    /// </param>
    /// <exception cref="EnvelopeRejectedException">The payload is too large, or the key store's record does not match the default.</exception>
    /// <exception cref="KeyNotAvailableException">The key store has no current key for this request.</exception>
    public async Task<byte[]> WriteAsync(
        ReadOnlyMemory<byte> plaintext,
        ReadOnlyMemory<byte> context = default,
        CancellationToken cancellationToken = default)
    {
        // D5: refused before the key store is asked or anything is allocated.
        if (plaintext.Length > registry.MaxPayloadSize)
        {
            throw new EnvelopeRejectedException(
                EnvelopeRejection.PayloadTooLarge,
                $"the payload is {plaintext.Length} bytes; this registry's maximum is {registry.MaxPayloadSize}.");
        }

        Member member = Member.For(registry.DefaultAlgorithm);
        using KeyRecord record = await LookUpAsync(
            () => keyStore.GetCurrentAsync(member.Id, context, cancellationToken), cancellationToken).ConfigureAwait(false);

        // T8: the record must be the default's, and its material must match (T7).
        if (record.Algorithm != member.Id)
        {
            throw new EnvelopeRejectedException(
                EnvelopeRejection.KeyAlgorithmMismatch,
                $"the key store's current key is labelled {AgilityAlgorithmText.Hex(record.Algorithm)}, " +
                $"not the default {AgilityAlgorithmText.Hex(member.Id)}.");
        }

        member.CheckKeyMaterial(record);
        return Seal(member, record, plaintext.Span, context.Span);
    }

    /// <summary>
    /// Reads an envelope into <paramref name="destination"/>, which must be exactly the payload
    /// length (<see cref="GetPayloadLength"/>). On any failure the destination is left zeroed.
    /// </summary>
    /// <param name="envelope">Untrusted bytes. Must not change while the read runs.</param>
    /// <param name="destination">Exactly the payload length.</param>
    /// <param name="context">
    /// The context given to write; pass an empty one for none. Passed to the key store, read-only.
    /// It has no default here so that a call is never ambiguous with <see cref="ReadToArrayAsync"/>.
    /// </param>
    /// <returns>The envelope's algorithm id and key id (threat R2).</returns>
    /// <exception cref="AlgorithmNotAllowedException">The envelope's id is not on the allow-list.</exception>
    /// <exception cref="EnvelopeRejectedException">Refused on public data or on the key store's record, before any key agreement.</exception>
    /// <exception cref="KeyNotAvailableException">The key store has no key for this key id and context.</exception>
    /// <exception cref="CryptographicException">
    /// Any failure after key agreement starts (wrong key, wrong context, tampered bytes), always
    /// with <see cref="ReadFailedMessage"/>.
    /// </exception>
    public async Task<EnvelopeInfo> ReadAsync(
        ReadOnlyMemory<byte> envelope,
        Memory<byte> destination,
        ReadOnlyMemory<byte> context,
        CancellationToken cancellationToken = default)
    {
        try
        {
            // Decision 9, in this order: parse → allow-list (inside the parse) → key store →
            // key id (S3) → the record's id against the envelope's (S2) → material (T7) → open.
            ParsedEnvelope parsed = Parse(envelope.Span);
            if (destination.Length != parsed.PayloadLength)
            {
                throw new ArgumentException(
                    $"The destination must be exactly the payload length, {parsed.PayloadLength} bytes; it is {destination.Length}.",
                    nameof(destination));
            }

            byte[] keyId = envelope.Span[parsed.KeyId].ToArray();
            using KeyRecord record = await LookUpAsync(
                () => keyStore.FindAsync(keyId, context, cancellationToken), cancellationToken).ConfigureAwait(false);

            // The envelope is the caller's buffer and the lookup yielded: parse it again so that
            // what is opened is exactly what was checked.
            if (Parse(envelope.Span) != parsed || !envelope.Span[parsed.KeyId].SequenceEqual(keyId))
            {
                throw Malformed("the envelope changed while it was being read.");
            }

            CheckRecord(parsed.Member, keyId, record);
            Open(parsed, record, envelope.Span, destination.Span, context.Span);
            return new EnvelopeInfo(parsed.Member.Id, keyId);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(destination.Span);
            throw;
        }
    }

    /// <summary>
    /// Reads an envelope and returns the plaintext in a new array. The caller owns the array and
    /// must clear it with <see cref="CryptographicOperations.ZeroMemory"/> when done; prefer the
    /// overload that writes into a caller-provided buffer.
    /// </summary>
    public async Task<EnvelopePlaintext> ReadToArrayAsync(
        ReadOnlyMemory<byte> envelope,
        ReadOnlyMemory<byte> context = default,
        CancellationToken cancellationToken = default)
    {
        // The parse, and with it the maximum (D5), comes before the array is allocated.
        byte[] plaintext = new byte[GetPayloadLength(envelope)];
        EnvelopeInfo info = await ReadAsync(envelope, plaintext, context, cancellationToken).ConfigureAwait(false);
        return new EnvelopePlaintext(plaintext, info);
    }

    /// <summary>
    /// The payload length of an envelope, for sizing the destination of a read. Runs the same
    /// parse as a read (format version, algorithm id on the allow-list, key id, payload length
    /// within the maximum, exact total length, member header), so the two never disagree. No key
    /// lookup, no crypto.
    /// </summary>
    /// <exception cref="EnvelopeRejectedException">The bytes are not an envelope this registry reads.</exception>
    /// <exception cref="AlgorithmNotAllowedException">The envelope's algorithm id is not on the allow-list.</exception>
    public int GetPayloadLength(ReadOnlyMemory<byte> envelope) => Parse(envelope.Span).PayloadLength;

    /// <summary>
    /// Reads the envelope's byte form on public data, in this order, allocating nothing: the
    /// format version, the algorithm id against the allow-list, the key id, the length against
    /// the maximum, the payload length, the exact total length, then the member header.
    /// </summary>
    private ParsedEnvelope Parse(ReadOnlySpan<byte> bytes)
    {
        // Key-wrapping T2: no field is read before its length is known to be present, and no size
        // comes from the input except the key id's (at most 255) and the payload's (at most the
        // maximum, and only once the total length is known to be within it).
        if (bytes.IsEmpty)
        {
            throw Malformed("the input is empty.");
        }

        if (bytes[0] != AgilityRegistry.FormatVersion)
        {
            throw new EnvelopeRejectedException(
                EnvelopeRejection.UnknownFormatVersion, $"format version {bytes[0]} is not one this recipe reads.");
        }

        if (bytes.Length < 3)
        {
            throw Malformed("the input ends before the algorithm id.");
        }

        // R4: checked on public bytes before anything else about the member, and before the key
        // store, so a not-allowed id never reaches it (S2).
        var algorithm = (AgilityAlgorithm)BinaryPrimitives.ReadUInt16BigEndian(bytes[1..]);
        if (!registry.IsAllowed(algorithm))
        {
            throw new AlgorithmNotAllowedException(algorithm);
        }

        if (bytes.Length < EnvelopeLayout.LabelSize)
        {
            throw Malformed("the input ends before the key id length.");
        }

        Member member = Member.For(algorithm);
        int keyIdLength = bytes[3];
        int minimum = EnvelopeLayout.EnvelopeLength(member, keyIdLength, payloadLength: 0);

        // D5: an envelope longer than the maximum plus this member's overhead is refused here,
        // before anything is allocated for it.
        if (bytes.Length - minimum > registry.MaxPayloadSize)
        {
            throw new EnvelopeRejectedException(
                EnvelopeRejection.PayloadTooLarge,
                $"the envelope is {bytes.Length} bytes; this registry reads at most {(long)minimum + registry.MaxPayloadSize}.");
        }

        if (bytes.Length < minimum)
        {
            throw Malformed($"the input is {bytes.Length} bytes; a key id of {keyIdLength} bytes needs at least {minimum}.");
        }

        int payloadLength = BinaryPrimitives.ReadInt32BigEndian(bytes[(EnvelopeLayout.LabelSize + keyIdLength)..]);
        if (payloadLength > registry.MaxPayloadSize)
        {
            throw new EnvelopeRejectedException(
                EnvelopeRejection.PayloadTooLarge,
                $"the payload length is {payloadLength} bytes; this registry's maximum is {registry.MaxPayloadSize}.");
        }

        if (payloadLength < 0 || bytes.Length != minimum + payloadLength)
        {
            throw Malformed($"the input is {bytes.Length} bytes, which does not match its key id and payload lengths.");
        }

        int prefixLength = EnvelopeLayout.PrefixLength(keyIdLength);
        member.ValidateHeader(bytes.Slice(prefixLength, member.HeaderSize));
        return new ParsedEnvelope(member, keyIdLength, payloadLength, prefixLength + member.HeaderSize);
    }

    /// <summary>The checks on the key store's answer, on read: S3, then S2, then T7.</summary>
    private static void CheckRecord(Member member, ReadOnlySpan<byte> keyId, KeyRecord record)
    {
        // S3. The key id is public header data, so an ordinary comparison is fine.
        if (!record.KeyId.Span.SequenceEqual(keyId))
        {
            throw new EnvelopeRejectedException(
                EnvelopeRejection.KeyIdMismatch, "the key store returned a record for a different key id from the envelope's.");
        }

        // S2: against the envelope's id, never the registry default.
        if (record.Algorithm != member.Id)
        {
            throw new EnvelopeRejectedException(
                EnvelopeRejection.KeyAlgorithmMismatch,
                $"the envelope is {AgilityAlgorithmText.Hex(member.Id)}, but the key store's record for its key id " +
                $"is labelled {AgilityAlgorithmText.Hex(record.Algorithm)}.");
        }

        member.CheckKeyMaterial(record);
    }

    private static void Open(ParsedEnvelope parsed, KeyRecord record, ReadOnlySpan<byte> envelope, Span<byte> destination, ReadOnlySpan<byte> context)
    {
        // From here on, every failure is the same failure (key-wrapping I1): one type, one
        // message, no inner exception, and no check that tells a wrong key from a tampered byte.
        Span<byte> key = stackalloc byte[Combiner.KeySize];
        try
        {
            parsed.Member.Open(record, envelope[parsed.MemberHeader], key);
            byte[] associatedData = EnvelopeLayout.AssociatedData(envelope[..parsed.HeaderLength], context);
            using var aes = new AesGcm(key, EnvelopeLayout.TagSize);
            aes.Decrypt(envelope[parsed.Nonce], envelope[parsed.Ciphertext], envelope[parsed.Tag], destination, associatedData);
        }
#pragma warning disable CA1031 // Every failure after key agreement must look the same (key-wrapping I1).
        catch (Exception)
#pragma warning restore CA1031
        {
            CryptographicOperations.ZeroMemory(destination);
            throw new CryptographicException(ReadFailedMessage);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static EnvelopeRejectedException Malformed(string detail) => new(EnvelopeRejection.Malformed, detail);

    private static byte[] Seal(Member member, KeyRecord record, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> context)
    {
        ReadOnlySpan<byte> keyId = record.KeyId.Span;
        int headerLength = EnvelopeLayout.HeaderLength(member, keyId.Length);
        byte[] envelope = new byte[EnvelopeLayout.EnvelopeLength(member, keyId.Length, plaintext.Length)];
        EnvelopeLayout.WritePrefix(envelope, member.Id, keyId, plaintext.Length);

        Span<byte> key = stackalloc byte[Combiner.KeySize];
        try
        {
            member.Seal(record, envelope.AsSpan(EnvelopeLayout.PrefixLength(keyId.Length), member.HeaderSize), key);

            // A fresh random nonce for this single encryption; the key is fresh too.
            Span<byte> nonce = envelope.AsSpan(headerLength, EnvelopeLayout.NonceSize);
            RandomNumberGenerator.Fill(nonce);
            byte[] associatedData = EnvelopeLayout.AssociatedData(envelope.AsSpan(0, headerLength), context);
            using var aes = new AesGcm(key, EnvelopeLayout.TagSize);
            aes.Encrypt(
                nonce,
                plaintext,
                envelope.AsSpan(headerLength + EnvelopeLayout.NonceSize, plaintext.Length),
                envelope.AsSpan(envelope.Length - EnvelopeLayout.TagSize),
                associatedData);
            return envelope;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>
    /// Calls the key store. Null, and any adapter failure, synchronous or not, become one
    /// <see cref="KeyNotAvailableException"/> (threat I3); cancellation stays cancellation.
    /// </summary>
    private static async Task<KeyRecord> LookUpAsync(Func<Task<KeyRecord?>> lookup, CancellationToken cancellationToken)
    {
        KeyRecord? record;
        try
        {
            record = await lookup().ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
#pragma warning disable CA1031 // Every adapter failure must look the same as "not available" (I3).
        catch (Exception adapterFailure)
#pragma warning restore CA1031
        {
            throw new KeyNotAvailableException(adapterFailure);
        }

        return record ?? throw new KeyNotAvailableException();
    }
}

/// <summary>Where the fields of a parsed envelope are: every length checked, nothing copied.</summary>
internal readonly record struct ParsedEnvelope(Member Member, int KeyIdLength, int PayloadLength, int HeaderLength)
{
    public Range KeyId => EnvelopeLayout.LabelSize..(EnvelopeLayout.LabelSize + KeyIdLength);

    public Range MemberHeader => (HeaderLength - Member.HeaderSize)..HeaderLength;

    public Range Nonce => HeaderLength..(HeaderLength + EnvelopeLayout.NonceSize);

    public Range Ciphertext => (HeaderLength + EnvelopeLayout.NonceSize)..(HeaderLength + EnvelopeLayout.NonceSize + PayloadLength);

    public Range Tag => (HeaderLength + EnvelopeLayout.NonceSize + PayloadLength)..;
}
