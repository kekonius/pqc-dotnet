namespace PqcDoctor;

/// <summary>The result of one capability probe.</summary>
/// <param name="Name">The .NET type the probe asks about, such as MLKem.</param>
public sealed record Capability(string Name, bool IsSupported);

/// <summary>Every capability probe result for one machine, with its crypto library and OS.</summary>
public sealed record CapabilityRecord(
    IReadOnlyList<Capability> Capabilities,
    string CryptoLibrary,
    string OsDescription,
    string OsBuild);
