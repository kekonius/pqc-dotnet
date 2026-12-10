namespace CryptoAgility.Tests;

internal static class Registries
{
    public const AgilityAlgorithm Classical = AgilityAlgorithm.EcdhP256;
    public const AgilityAlgorithm Hybrid = AgilityAlgorithm.EcdhP256MLKem768;
    public const AgilityAlgorithm PqcOnly = AgilityAlgorithm.MLKem768;

    public static readonly AgilityAlgorithm[] Every = [Classical, Hybrid, PqcOnly];

    /// <summary>Every member, as theory data.</summary>
    public static TheoryData<AgilityAlgorithm> Members => new(Every);

    /// <summary>A registry whose default is the given id and whose allow-list is every implemented id unless given.</summary>
    public static AgilityRegistry Registry(AgilityAlgorithm defaultAlgorithm, AgilityAlgorithm[]? allowed = null, int maxPayloadSize = 4096) =>
        new(RegistryTests.Options(defaultAlgorithm, allowed ?? Every, maxPayloadSize));
}
