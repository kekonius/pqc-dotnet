namespace CryptoAgility;

/// <summary>
/// Public data about one registry, safe to log at startup and on every swap (threat R1). It is
/// built from configuration alone: no key ids, no key material (threat I4).
/// </summary>
public sealed class RegistryDescription
{
    internal RegistryDescription(
        byte formatVersion,
        AgilityAlgorithm defaultAlgorithm,
        IReadOnlyList<AgilityAlgorithm> allowedAlgorithms,
        int maxPayloadSize,
        string digest)
    {
        FormatVersion = formatVersion;
        DefaultAlgorithm = defaultAlgorithm;
        AllowedAlgorithms = allowedAlgorithms;
        MaxPayloadSize = maxPayloadSize;
        Digest = digest;
    }

    /// <summary>The envelope format version this registry writes and reads.</summary>
    public byte FormatVersion { get; }

    public AgilityAlgorithm DefaultAlgorithm { get; }

    /// <summary>The allow-list, in ascending order of id.</summary>
    public IReadOnlyList<AgilityAlgorithm> AllowedAlgorithms { get; }

    public int MaxPayloadSize { get; }

    /// <summary>
    /// SHA-256 over the four values above in a fixed encoding, as lowercase hex. Equal digests
    /// mean equal configurations, whatever order the allow-list was given in: compare them
    /// across every instance before the next rotation phase (threat D6).
    /// </summary>
    public string Digest { get; }

    /// <summary>One line, for a log.</summary>
    public override string ToString() =>
        $"crypto-agility registry: format {FormatVersion}, default {AgilityAlgorithmText.Hex(DefaultAlgorithm)}, " +
        $"allow-list [{string.Join(", ", AllowedAlgorithms.Select(AgilityAlgorithmText.Hex))}], " +
        $"max payload {MaxPayloadSize} bytes, digest {Digest}";
}
