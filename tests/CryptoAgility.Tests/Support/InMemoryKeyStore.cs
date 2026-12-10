using System.Security.Cryptography;
using System.Text;

namespace CryptoAgility.Tests;

/// <summary>
/// The one hand-written fake: an in-memory key store that generates its keys, hands out a fresh
/// <see cref="KeyRecord"/> on every call (the recipe disposes each one), and counts what it was
/// asked.
/// </summary>
internal sealed class InMemoryKeyStore : IKeyStore, IDisposable
{
    private readonly Dictionary<string, Func<KeyRecord>> byKeyId = new(StringComparer.Ordinal);
    private readonly Dictionary<AgilityAlgorithm, string> current = [];
    private readonly List<IDisposable> owned = [];

    /// <summary>Every private value this store generated, so tests can look for them in exception text.</summary>
    public List<(string Name, byte[] Value)> Secrets { get; } = [];

    public int GetCurrentCalls { get; private set; }

    public int FindCalls { get; private set; }

    public AgilityAlgorithm? LastAlgorithmAsked { get; private set; }

    public byte[]? LastContext { get; private set; }

    public CancellationToken LastToken { get; private set; }

    /// <summary>When set, both lookups throw this instead of answering.</summary>
    public Exception? Failure { get; set; }

    /// <summary>When set, <see cref="FindAsync"/> returns null for a key id and context it rejects, as a scoped adapter does.</summary>
    public Func<string, byte[], bool>? ScopeCheck { get; set; }

    /// <summary>When set, <see cref="FindAsync"/> answers every key id with the record for this one.</summary>
    public string? FindAlwaysAnswers { get; set; }

    /// <summary>Generates keys for an algorithm and, by default, makes them its current key.</summary>
    public string Add(AgilityAlgorithm algorithm, string keyId, bool makeCurrent = true)
    {
        ECParameters? p256 = null;
        byte[]? seed = null;
        if (algorithm is AgilityAlgorithm.EcdhP256 or AgilityAlgorithm.EcdhP256MLKem768)
        {
            using var key = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            p256 = key.ExportParameters(includePrivateParameters: true);
            Secrets.Add(($"P-256 private key of {keyId}", p256.Value.D!));
        }

        if (algorithm is AgilityAlgorithm.EcdhP256MLKem768 or AgilityAlgorithm.MLKem768)
        {
            using var key = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
            seed = key.ExportPrivateSeed();
            Secrets.Add(($"ML-KEM seed of {keyId}", seed));
            Secrets.Add(($"ML-KEM decapsulation key of {keyId}", key.ExportDecapsulationKey()));
        }

        return AddRecord(keyId, algorithm, makeCurrent, () => new KeyRecord(
            Encoding.UTF8.GetBytes(keyId),
            algorithm,
            p256 is { } parameters ? ECDiffieHellman.Create(parameters) : null,
            seed is null ? null : MLKem.ImportPrivateSeed(MLKemAlgorithm.MLKem768, seed)));
    }

    /// <summary>Stores a record built by the test, for labels or material that do not match.</summary>
    public string AddRecord(string keyId, AgilityAlgorithm currentFor, bool makeCurrent, Func<KeyRecord> record)
    {
        byKeyId[keyId] = record;
        if (makeCurrent)
        {
            current[currentFor] = keyId;
        }

        return keyId;
    }

    public void MakeCurrent(AgilityAlgorithm algorithm, string keyId) => current[algorithm] = keyId;

    public Task<KeyRecord?> GetCurrentAsync(AgilityAlgorithm algorithm, ReadOnlyMemory<byte> context, CancellationToken cancellationToken)
    {
        GetCurrentCalls++;
        LastAlgorithmAsked = algorithm;
        LastContext = context.ToArray();
        LastToken = cancellationToken;
        if (Failure is not null)
        {
            throw Failure;
        }

        return Task.FromResult(current.TryGetValue(algorithm, out string? keyId) ? byKeyId[keyId]() : null);
    }

    public async Task<KeyRecord?> FindAsync(ReadOnlyMemory<byte> keyId, ReadOnlyMemory<byte> context, CancellationToken cancellationToken)
    {
        FindCalls++;
        LastContext = context.ToArray();
        LastToken = cancellationToken;
        await Task.Yield();
        if (Failure is not null)
        {
            throw Failure;
        }

        string id = FindAlwaysAnswers ?? Encoding.UTF8.GetString(keyId.Span);
        if (ScopeCheck is not null && !ScopeCheck(id, context.ToArray()))
        {
            return null;
        }

        return byKeyId.TryGetValue(id, out Func<KeyRecord>? record) ? record() : null;
    }

    /// <summary>Keeps a key object alive for the test and disposes it with the store.</summary>
    public T Own<T>(T disposable)
        where T : IDisposable
    {
        owned.Add(disposable);
        return disposable;
    }

    public void Dispose()
    {
        foreach (IDisposable disposable in owned)
        {
            disposable.Dispose();
        }
    }
}
