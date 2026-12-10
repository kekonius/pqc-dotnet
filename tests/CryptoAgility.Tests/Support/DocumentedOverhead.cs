namespace CryptoAgility.Tests;

/// <summary>Each member's fixed envelope overhead, as the README's table documents it.</summary>
internal static class DocumentedOverhead
{
    public static int For(AgilityAlgorithm id) => id switch
    {
        AgilityAlgorithm.EcdhP256 => 101,
        AgilityAlgorithm.EcdhP256MLKem768 => 1189,
        AgilityAlgorithm.MLKem768 => 1124,
        _ => throw new ArgumentOutOfRangeException(nameof(id)),
    };
}
