namespace PqcDoctor;

/// <summary>The executables that write a capability record, by the name each report carries.</summary>
public static class ToolName
{
    /// <summary>pqc-doctor: the stable probes.</summary>
    public const string Stable = "pqc-doctor";

    /// <summary>The experimental-probes executable, which opts in to SYSLIB5006.</summary>
    public const string Experimental = "pqc-doctor-experimental";
}

/// <summary>
/// The capabilities probed, by the .NET type each one asks. Plain strings, so that pqc-doctor can
/// name the experimental types without compiling against them.
/// </summary>
public static class CapabilityName
{
    public const string MLKem = "MLKem";
    public const string MLDsa = "MLDsa";
    public const string SlhDsa = "SlhDsa";
    public const string CompositeMLDsa = "CompositeMLDsa";
}

/// <summary>The result of one capability probe.</summary>
/// <param name="Name">The .NET type the probe asks about, such as MLKem.</param>
/// <param name="IsSupported">The type's own <c>IsSupported</c> answer on this machine.</param>
/// <param name="Reason">Why the capability is missing. Required when it is unsupported; dropped when it is supported.</param>
public sealed record Capability(string Name, bool IsSupported, string? Reason = null)
{
    public string? Reason { get; } = IsSupported ? null
        : !string.IsNullOrWhiteSpace(Reason) ? Reason
        : throw new ArgumentException($"The unsupported capability {Name} needs a reason.", nameof(Reason));
}

/// <summary>Every capability probe result for one machine, with its crypto library and OS.</summary>
/// <param name="Tool">The executable that ran the probes.</param>
/// <param name="OpenSslAffectedByCve2026_2673">
/// Whether the OpenSSL version is one CVE-2026-2673 affects; null where the crypto library is not OpenSSL.
/// </param>
public sealed record CapabilityRecord(
    string Tool,
    IReadOnlyList<Capability> Capabilities,
    string CryptoLibrary,
    string OsDescription,
    string OsBuild,
    bool? OpenSslAffectedByCve2026_2673);
