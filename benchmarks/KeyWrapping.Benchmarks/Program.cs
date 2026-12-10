using System.Runtime.InteropServices;
using System.Security.Cryptography;
using BenchmarkDotNet.Running;
using KeyWrapping;
using KeyWrapping.Benchmarks;

if (!MLKem.IsSupported)
{
    Console.Error.WriteLine($"ML-KEM is not supported on this host ({RuntimeInformation.OSDescription}); nothing to measure.");
    return 1;
}

// The wrapped-key size is fixed by the algorithm id: 1216 bytes plus the key id.
using (var p256 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256))
using (var mlKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768))
{
    var recipient = new RecipientKey("benchmark-key-01"u8, p256, mlKem);
    WrappedKey wrapped = new KeyWrap().Wrap(recipient.ExportPublicKey(), new byte[32]);
    Console.WriteLine($"Wrapped-key size: {wrapped.Length} bytes with a {wrapped.KeyId.Length}-byte key id.");
}

BenchmarkSwitcher.FromAssembly(typeof(KeyWrapBenchmarks).Assembly).Run(args);
return 0;
