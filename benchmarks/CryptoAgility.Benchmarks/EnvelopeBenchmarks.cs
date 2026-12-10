using BenchmarkDotNet.Attributes;

namespace CryptoAgility.Benchmarks;

/// <summary>Write, read and GetPayloadLength for each member: a 1 KiB payload, a 16-byte key id, an 18-byte context.</summary>
[MemoryDiagnoser]
public class EnvelopeBenchmarks
{
    private readonly BenchmarkKeyStore keyStore = new();
    private readonly byte[] payload = new byte[1024];
    private readonly byte[] context = "tenant-42/record-7"u8.ToArray();
    private readonly byte[] destination = new byte[1024];
    private EnvelopeCipher? cipher;
    private byte[]? envelope;

    [Params(AgilityAlgorithm.EcdhP256, AgilityAlgorithm.EcdhP256MLKem768, AgilityAlgorithm.MLKem768)]
    public AgilityAlgorithm Member { get; set; }

    [GlobalSetup]
    public void Setup()
    {
        keyStore.Use(Member);
        var options = new AgilityRegistryOptions { DefaultAlgorithm = Member, MaxPayloadSize = 64 * 1024 };
        options.AllowedAlgorithms.Add(Member);
        cipher = new EnvelopeCipher(new AgilityRegistry(options), keyStore);
        envelope = cipher.WriteAsync(payload, context).GetAwaiter().GetResult();
    }

    [Benchmark]
    public Task<byte[]> Write() => cipher!.WriteAsync(payload, context);

    [Benchmark]
    public Task<EnvelopeInfo> Read() => cipher!.ReadAsync(envelope, destination, context);

    [Benchmark]
    public int GetPayloadLength() => cipher!.GetPayloadLength(envelope);
}
