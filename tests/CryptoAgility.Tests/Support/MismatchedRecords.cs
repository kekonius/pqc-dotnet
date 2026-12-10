using System.Security.Cryptography;
using System.Text;

namespace CryptoAgility.Tests;

/// <summary>Key records whose label is right and whose material is not (threat T7).</summary>
internal static class MismatchedRecords
{
    public static AgilityAlgorithm Label(string mismatch) => mismatch[..mismatch.IndexOf(':', StringComparison.Ordinal)] switch
    {
        "classical" => AgilityAlgorithm.EcdhP256,
        "hybrid" => AgilityAlgorithm.EcdhP256MLKem768,
        "PQC-only" => AgilityAlgorithm.MLKem768,
        _ => throw new ArgumentOutOfRangeException(nameof(mismatch)),
    };

    public static KeyRecord Build(string mismatch, string keyId)
    {
        byte[] id = Encoding.UTF8.GetBytes(keyId);
        return mismatch switch
        {
            "hybrid: ML-KEM-512" => new KeyRecord(id, AgilityAlgorithm.EcdhP256MLKem768, P256(), MLKem.GenerateKey(MLKemAlgorithm.MLKem512)),
            "hybrid: P-384" => new KeyRecord(id, AgilityAlgorithm.EcdhP256MLKem768, P384(), MLKem768()),
            "hybrid: no ML-KEM key" => new KeyRecord(id, AgilityAlgorithm.EcdhP256MLKem768, P256(), null),
            "classical: P-384" => new KeyRecord(id, AgilityAlgorithm.EcdhP256, P384(), null),
            "classical: an extra ML-KEM key" => new KeyRecord(id, AgilityAlgorithm.EcdhP256, P256(), MLKem768()),
            "PQC-only: ML-KEM-1024" => new KeyRecord(id, AgilityAlgorithm.MLKem768, null, MLKem.GenerateKey(MLKemAlgorithm.MLKem1024)),
            "PQC-only: an extra P-256 key" => new KeyRecord(id, AgilityAlgorithm.MLKem768, P256(), MLKem768()),
            _ => throw new ArgumentOutOfRangeException(nameof(mismatch)),
        };
    }

    private static ECDiffieHellman P256() => ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);

    private static ECDiffieHellman P384() => ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);

    private static MLKem MLKem768() => MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
}
