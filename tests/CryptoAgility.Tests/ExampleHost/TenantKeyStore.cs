using System.Security.Cryptography;

namespace CryptoAgility.Tests.ExampleHost;

/// <summary>
/// An example multi-tenant adapter: one hybrid key per tenant, and a scope check on every lookup
/// (threat S5). In memory for the example; a real adapter keeps private keys in a key vault or an
/// HSM and imports them per call.
/// </summary>
public sealed class TenantKeyStore : IKeyStore, IDisposable
{
    private readonly Dictionary<string, TenantKey> byKeyId = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> currentByTenant = new(StringComparer.Ordinal);

    /// <summary>The scope the last lookup was made for: test-side instrumentation only.</summary>
    public string? LastScopeAsked { get; private set; }

    public void AddTenant(string tenantId)
    {
        using var p256 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        using var mlKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);

        // A random key id: it is stored in clear in every envelope, so it carries no tenant name.
        string keyId = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8));
        byKeyId[keyId] = new TenantKey(tenantId, p256.ExportParameters(includePrivateParameters: true), mlKem.ExportPrivateSeed());
        currentByTenant[tenantId] = keyId;
    }

    public Task<KeyRecord?> GetCurrentAsync(AgilityAlgorithm algorithm, ReadOnlyMemory<byte> context, CancellationToken cancellationToken)
    {
        string scope = LastScopeAsked = RecordContext.ScopeOf(context.Span);
        KeyRecord? record = algorithm == AgilityAlgorithm.EcdhP256MLKem768 && currentByTenant.TryGetValue(scope, out string? keyId)
            ? byKeyId[keyId].ToRecord(keyId)
            : null;
        return Task.FromResult(record);
    }

    public Task<KeyRecord?> FindAsync(ReadOnlyMemory<byte> keyId, ReadOnlyMemory<byte> context, CancellationToken cancellationToken)
    {
        string scope = LastScopeAsked = RecordContext.ScopeOf(context.Span);
        string id = Convert.ToHexStringLower(keyId.Span);

        // The scope check: another tenant's key id is "not available", exactly like an unknown one.
        KeyRecord? record = byKeyId.TryGetValue(id, out TenantKey? key) && key.TenantId == scope ? key.ToRecord(id) : null;
        return Task.FromResult(record);
    }

    public void Dispose()
    {
        foreach (TenantKey key in byKeyId.Values)
        {
            CryptographicOperations.ZeroMemory(key.P256.D);
            CryptographicOperations.ZeroMemory(key.MLKemSeed);
        }
    }

    private sealed record TenantKey(string TenantId, ECParameters P256, byte[] MLKemSeed)
    {
        // A fresh record with fresh key objects on every call: the recipe disposes it.
        public KeyRecord ToRecord(string keyId) => new(
            Convert.FromHexString(keyId),
            AgilityAlgorithm.EcdhP256MLKem768,
            ECDiffieHellman.Create(P256),
            MLKem.ImportPrivateSeed(MLKemAlgorithm.MLKem768, MLKemSeed));
    }
}
