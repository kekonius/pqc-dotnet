namespace CryptoAgility;

/// <summary>
/// The configuration a registry is built from, shaped so a host can bind it from its own
/// configuration source. Privileged: never fill it from request or tenant input (threat S4).
/// </summary>
/// <remarks>
/// <see cref="AgilityRegistry"/> copies every value at construction; changing this object
/// afterwards changes no registry (threat T6).
/// </remarks>
public sealed class AgilityRegistryOptions
{
    /// <summary>The algorithm id every write uses. Must be on <see cref="AllowedAlgorithms"/>.</summary>
    public AgilityAlgorithm DefaultAlgorithm { get; set; } = AgilityAlgorithm.EcdhP256MLKem768;

    /// <summary>The algorithm ids a read accepts. Removing an id retires it.</summary>
    public IList<AgilityAlgorithm> AllowedAlgorithms { get; } = [];

    /// <summary>
    /// The largest plaintext a write seals and a read opens, in bytes. Set it explicitly: it
    /// is part of <see cref="AgilityRegistry.Describe"/>, and no default fits every host.
    /// </summary>
    public int MaxPayloadSize { get; set; }
}
