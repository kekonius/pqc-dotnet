using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;

namespace KeyWrapping.Benchmarks;

/// <summary>Wrap, unwrap and parse, each for one 32-byte data key and a 16-byte key id.</summary>
[MemoryDiagnoser]
public class KeyWrapBenchmarks : IDisposable
{
    private readonly KeyWrap keyWrap = new();
    private readonly byte[] dataKey = RandomNumberGenerator.GetBytes(32);
    private readonly byte[] context = "tenant-42/record-7"u8.ToArray();
    private readonly byte[] destination = new byte[32];
    private ECDiffieHellman? p256;
    private MLKem? mlKem;
    private RecipientKey? recipient;
    private RecipientPublicKey? recipientPublicKey;
    private WrappedKey? wrapped;
    private byte[]? wrappedBytes;

    [GlobalSetup]
    public void Setup()
    {
        p256 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        mlKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        recipient = new RecipientKey("benchmark-key-01"u8, p256, mlKem);
        recipientPublicKey = recipient.ExportPublicKey();
        wrapped = keyWrap.Wrap(recipientPublicKey, dataKey, context);
        wrappedBytes = wrapped.ToBytes();
    }

    [Benchmark]
    public WrappedKey Wrap() => keyWrap.Wrap(recipientPublicKey!, dataKey, context);

    [Benchmark]
    public void Unwrap() => keyWrap.Unwrap(recipient!, wrapped!, destination, context);

    [Benchmark]
    public WrappedKey Parse() => keyWrap.Parse(wrappedBytes);

    [GlobalCleanup]
    public void Dispose()
    {
        p256?.Dispose();
        mlKem?.Dispose();
        GC.SuppressFinalize(this);
    }
}
