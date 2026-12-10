using System.Text;

namespace CryptoAgility.Tests;

/// <summary>
/// A key store holding a current key for every member, and a cipher for each default. Tests
/// write through the recipe and then tamper with, parse or read the result.
/// </summary>
internal sealed class TestBed : IDisposable
{
    public const string KeyIdPrefix = "key-";

    public TestBed(int maxPayloadSize = 4096)
    {
        foreach (AgilityAlgorithm id in Registries.Every)
        {
            Store.Add(id, KeyId(id));
        }

        MaxPayloadSize = maxPayloadSize;
    }

    public InMemoryKeyStore Store { get; } = new();

    public int MaxPayloadSize { get; }

    /// <summary>The key id of the member's current key: "key-0x0002" and so on.</summary>
    public static string KeyId(AgilityAlgorithm id) => KeyIdPrefix + $"0x{(ushort)id:X4}";

    public static byte[] KeyIdBytes(AgilityAlgorithm id) => Encoding.UTF8.GetBytes(KeyId(id));

    /// <summary>A cipher whose default is the given id and whose allow-list is every member unless given.</summary>
    public EnvelopeCipher Cipher(AgilityAlgorithm defaultAlgorithm, AgilityAlgorithm[]? allowed = null, int? maxPayloadSize = null) =>
        new(Registries.Registry(defaultAlgorithm, allowed, maxPayloadSize ?? MaxPayloadSize), Store);

    public Task<byte[]> WriteAsync(AgilityAlgorithm algorithm, ReadOnlyMemory<byte> payload, ReadOnlyMemory<byte> context = default) =>
        Cipher(algorithm).WriteAsync(payload, context, TestContext.Current.CancellationToken);

    public void Dispose() => Store.Dispose();
}
