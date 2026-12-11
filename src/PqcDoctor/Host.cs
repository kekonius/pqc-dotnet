namespace PqcDoctor;

/// <summary>The operating systems whose answer to <c>IsSupported</c> differs in kind.</summary>
public enum HostOs
{
    Linux,
    Windows,
    MacOS,
    Other,
}

/// <summary>
/// What a capability record needs to know about a machine besides the probe answers: its OS, build
/// and OpenSSL version. Pure: <see cref="Record"/> turns probe answers into a record with a reason
/// for every missing capability, and never probes anything itself.
/// </summary>
/// <param name="OpenSsl">The OpenSSL .NET loaded; null off Linux.</param>
public sealed record Host(HostOs Os, string OsDescription, string OsBuild, OpenSslVersion? OpenSsl)
{
    public CapabilityRecord Record(string tool, IEnumerable<(string Name, bool IsSupported)> probes)
    {
        ArgumentNullException.ThrowIfNull(probes);

        return new CapabilityRecord(
            tool,
            [.. probes.Select(p => new Capability(p.Name, p.IsSupported, p.IsSupported ? null : WhyUnsupported(p.Name)))],
            CryptoLibrary(),
            OsDescription,
            OsBuild,
            OpenSsl?.IsAffectedByCve2026_2673);
    }

    private string CryptoLibrary() => Os switch
    {
        HostOs.Windows => "Windows CNG",
        HostOs.Linux when OpenSsl is { } openSsl => openSsl.ToString(),
        HostOs.Linux => "OpenSSL, version unknown",
        _ => "none: .NET 10 has no PQC on this OS",
    };

    // Every claim below is sourced in docs/research/pqc-doctor-reasons.md.
    private string WhyUnsupported(string capability) => Os switch
    {
        HostOs.Linux when OpenSsl is { HasPqc: false } openSsl =>
            $"{openSsl} is older than 3.5, the first OpenSSL release with post-quantum algorithms; " +
            "upgrade OpenSSL, or run in an image that carries 3.5 such as mcr.microsoft.com/dotnet/sdk:10.0-alpine",
        HostOs.Linux when OpenSsl is { } openSsl => $"{openSsl} does not provide it",
        HostOs.Linux => "the OpenSSL version could not be read",
        HostOs.Windows when capability == CapabilityName.SlhDsa =>
            "the default Windows CNG provider does not implement SLH-DSA",
        // No source read for this repo says which Windows builds support composite ML-DSA, so
        // the reason says only that: the ML-KEM and ML-DSA update notes do not cover it.
        HostOs.Windows when capability == CapabilityName.CompositeMLDsa =>
            $"Windows build {OsBuild} does not provide composite ML-DSA, an experimental type in .NET 10; " +
            "no source this tool relies on says which Windows builds do",
        HostOs.Windows =>
            $"Windows build {OsBuild} does not provide it; ML-KEM and ML-DSA need Windows 11 24H2 or 25H2, " +
            "or Windows Server 2025, with the November 2025 update (KB5068861) or later",
        HostOs.MacOS =>
            ".NET 10 has no PQC on macOS; run in a Linux container with OpenSSL 3.5 or later, " +
            "such as mcr.microsoft.com/dotnet/sdk:10.0-alpine",
        _ => $".NET 10 has no PQC on {OsDescription}",
    };
}
