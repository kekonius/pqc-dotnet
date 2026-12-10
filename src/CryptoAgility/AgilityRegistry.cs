using System.Buffers.Binary;
using System.Collections.Frozen;
using System.Security.Cryptography;
using System.Text;

namespace CryptoAgility;

/// <summary>
/// Which algorithm ids a write uses and a read accepts, and how large a payload may be. Built
/// once from configuration and immutable afterwards.
/// </summary>
/// <remarks>
/// <para>
/// Rotation builds a new registry: restart, or swap the host's own reference atomically. The
/// recipe has no mutable holder, and every read or write uses the one instance it was given
/// throughout (threat T4).
/// </para>
/// <para>
/// Construction fails unless the allow-list is non-empty, the default is on it, and this host
/// supports every id on it. There is no degraded classical-only mode: a host without ML-KEM
/// cannot build a registry that allows a member which needs it (threats S4, D2).
/// </para>
/// </remarks>
public sealed class AgilityRegistry
{
    /// <summary>The envelope format version this recipe writes and reads.</summary>
    public const byte FormatVersion = 1;

    /// <summary>The largest <see cref="AgilityRegistryOptions.MaxPayloadSize"/> accepted: 1 GiB.</summary>
    public const int MaxPayloadSizeLimit = 1 << 30;

    private const string PlatformRequirement =
        "ML-KEM-768 and ECDH P-256 come from the operating system's crypto library: OpenSSL 3.5 or " +
        "newer on Linux, or Windows 11 24H2 or later / Windows Server 2025, patched to November 2025 " +
        "or later. macOS is unsupported in .NET 10. Run pqc-doctor to see what this host supports.";

    private readonly FrozenSet<AgilityAlgorithm> allowed;
    private readonly AgilityAlgorithm defaultAlgorithm;
    private readonly int maxPayloadSize;

    /// <summary>Builds a registry from configuration, checking it against this host.</summary>
    /// <exception cref="ArgumentException">The configuration is inconsistent.</exception>
    /// <exception cref="PlatformNotSupportedException">This host lacks an algorithm the allow-list names.</exception>
    public AgilityRegistry(AgilityRegistryOptions options)
        : this(options, SystemAgilityPlatform.Instance)
    {
    }

    internal AgilityRegistry(AgilityRegistryOptions options, IAgilityPlatform platform)
    {
        ArgumentNullException.ThrowIfNull(options);

        // T6: copy every value once, here, into a frozen set.
        FrozenSet<AgilityAlgorithm> allowList = options.AllowedAlgorithms.ToFrozenSet();
        AgilityAlgorithm configuredDefault = options.DefaultAlgorithm;
        int configuredMaximum = options.MaxPayloadSize;

        if (allowList.Count == 0)
        {
            throw new ArgumentException("The allow-list is empty: it must name at least one algorithm id.", nameof(options));
        }

        AgilityAlgorithm[] unknown = allowList.Where(id => !Member.IsImplemented(id)).Order().ToArray();
        if (unknown.Length > 0)
        {
            throw new ArgumentException(
                $"The allow-list names algorithm ids this recipe does not implement: {string.Join(", ", unknown.Select(AgilityAlgorithmText.Hex))}.",
                nameof(options));
        }

        if (!allowList.Contains(configuredDefault))
        {
            throw new ArgumentException(
                $"The default algorithm id {AgilityAlgorithmText.Hex(configuredDefault)} is not on the allow-list.", nameof(options));
        }

        if (configuredMaximum is <= 0 or > MaxPayloadSizeLimit)
        {
            throw new ArgumentOutOfRangeException(
                nameof(options), configuredMaximum, $"The maximum payload size must be between 1 and {MaxPayloadSizeLimit} bytes.");
        }

        foreach (AgilityAlgorithm id in allowList.Order())
        {
            if (!Member.For(id).IsSupported(platform))
            {
                throw new PlatformNotSupportedException(
                    $"The allow-list names algorithm id {AgilityAlgorithmText.Hex(id)} ({Member.For(id).Name}), " +
                    $"which this host does not support. {PlatformRequirement}");
            }
        }

        allowed = allowList;
        defaultAlgorithm = configuredDefault;
        maxPayloadSize = configuredMaximum;
    }

    /// <summary>The algorithm id every write uses.</summary>
    public AgilityAlgorithm DefaultAlgorithm => defaultAlgorithm;

    /// <summary>The algorithm ids a read accepts.</summary>
    public IReadOnlySet<AgilityAlgorithm> AllowedAlgorithms => allowed;

    /// <summary>The largest plaintext a write seals and a read opens, in bytes.</summary>
    public int MaxPayloadSize => maxPayloadSize;

    /// <summary>Whether a read accepts this algorithm id.</summary>
    public bool IsAllowed(AgilityAlgorithm id) => allowed.Contains(id);

    /// <summary>Public data about this registry, with a digest that is independent of allow-list order.</summary>
    public RegistryDescription Describe()
    {
        AgilityAlgorithm[] sorted = allowed.Order().ToArray();
        return new RegistryDescription(FormatVersion, defaultAlgorithm, Array.AsReadOnly(sorted), maxPayloadSize, Digest(sorted));
    }

    // A fixed, length-delimited encoding: label ‖ version ‖ default ‖ count ‖ sorted ids ‖ maximum.
    private string Digest(AgilityAlgorithm[] sorted)
    {
        byte[] label = Encoding.UTF8.GetBytes("pqc-dotnet/agility registry");
        byte[] canonical = new byte[label.Length + 1 + 2 + 2 + (2 * sorted.Length) + 4];
        label.CopyTo(canonical, 0);
        Span<byte> rest = canonical.AsSpan(label.Length);
        rest[0] = FormatVersion;
        BinaryPrimitives.WriteUInt16BigEndian(rest[1..], (ushort)defaultAlgorithm);
        BinaryPrimitives.WriteUInt16BigEndian(rest[3..], (ushort)sorted.Length);
        for (int i = 0; i < sorted.Length; i++)
        {
            BinaryPrimitives.WriteUInt16BigEndian(rest[(5 + (2 * i))..], (ushort)sorted[i]);
        }

        BinaryPrimitives.WriteInt32BigEndian(rest[(5 + (2 * sorted.Length))..], maxPayloadSize);
        return Convert.ToHexStringLower(SHA256.HashData(canonical));
    }
}
