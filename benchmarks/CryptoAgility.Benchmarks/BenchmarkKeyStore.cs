using System.Security.Cryptography;

namespace CryptoAgility.Benchmarks;

/// <summary>
/// One key per member, imported fresh on every call as an adapter would (the recipe disposes
/// each record), so the figures include the import.
/// </summary>
internal sealed class BenchmarkKeyStore : IKeyStore
{
    public static readonly byte[] KeyId = "benchmark-key-01"u8.ToArray();

    private readonly ECParameters p256;
    private readonly byte[] mlKemSeed;
    private AgilityAlgorithm algorithm;

    public BenchmarkKeyStore()
    {
        using var p256Key = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        using var mlKemKey = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        p256 = p256Key.ExportParameters(includePrivateParameters: true);
        mlKemSeed = mlKemKey.ExportPrivateSeed();
    }

    /// <summary>The member whose key this store hands out.</summary>
    public void Use(AgilityAlgorithm member) => algorithm = member;

    public Task<KeyRecord?> GetCurrentAsync(AgilityAlgorithm algorithm, ReadOnlyMemory<byte> context, CancellationToken cancellationToken) =>
        Task.FromResult<KeyRecord?>(Record());

    public Task<KeyRecord?> FindAsync(ReadOnlyMemory<byte> keyId, ReadOnlyMemory<byte> context, CancellationToken cancellationToken) =>
        Task.FromResult<KeyRecord?>(Record());

    private KeyRecord Record() => new(
        KeyId,
        algorithm,
        algorithm == AgilityAlgorithm.MLKem768 ? null : ECDiffieHellman.Create(p256),
        algorithm == AgilityAlgorithm.EcdhP256 ? null : MLKem.ImportPrivateSeed(MLKemAlgorithm.MLKem768, mlKemSeed));
}
