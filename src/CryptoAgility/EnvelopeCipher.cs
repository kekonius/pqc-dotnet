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
