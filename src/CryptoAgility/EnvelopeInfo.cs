namespace CryptoAgility;

/// <summary>
/// What a successful read reports about the envelope: the algorithm id and key id it was written
/// under (threat R2). Hosts use these to track rotation progress, and to spot an older envelope
/// put back after a record was migrated (threat T5).
/// </summary>
public sealed class EnvelopeInfo
{
    private readonly byte[] keyId;

    internal EnvelopeInfo(AgilityAlgorithm algorithmId, byte[] keyId)
    {
        AlgorithmId = algorithmId;
        this.keyId = keyId;
    }

    public AgilityAlgorithm AlgorithmId { get; }

    public ReadOnlyMemory<byte> KeyId => keyId;
}

/// <summary>
/// The result of <see cref="EnvelopeCipher.ReadToArrayAsync"/>: a new array holding the
/// plaintext, and the envelope's algorithm id and key id. The caller owns the array and must clear it with
/// <c>CryptographicOperations.ZeroMemory</c> when done; prefer the overload that writes into a
/// caller-provided buffer.
/// </summary>
public sealed class EnvelopePlaintext
{
    internal EnvelopePlaintext(byte[] plaintext, EnvelopeInfo info)
    {
        Plaintext = plaintext;
        Info = info;
    }

#pragma warning disable CA1819 // The array is the point: the caller zeroes it in place.
    public byte[] Plaintext { get; }
#pragma warning restore CA1819

    public EnvelopeInfo Info { get; }
}
