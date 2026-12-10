using System.Runtime.InteropServices;
using System.Security.Cryptography;
using BenchmarkDotNet.Running;
using CryptoAgility;
using CryptoAgility.Benchmarks;

if (!MLKem.IsSupported)
{
    Console.Error.WriteLine($"ML-KEM is not supported on this host ({RuntimeInformation.OSDescription}); nothing to measure.");
    return 1;
}

// Envelope sizes are fixed by the algorithm id: the member's overhead, plus the key id, plus the payload.
var keyStore = new BenchmarkKeyStore();
foreach (AgilityAlgorithm member in new[] { AgilityAlgorithm.EcdhP256, AgilityAlgorithm.EcdhP256MLKem768, AgilityAlgorithm.MLKem768 })
{
    keyStore.Use(member);
    var options = new AgilityRegistryOptions { DefaultAlgorithm = member, MaxPayloadSize = 64 * 1024 };
    options.AllowedAlgorithms.Add(member);
    var cipher = new EnvelopeCipher(new AgilityRegistry(options), keyStore);
    foreach (int payload in new[] { 0, 1024 })
    {
        byte[] envelope = await cipher.WriteAsync(new byte[payload]);
        Console.WriteLine(
            $"Envelope size, {member} (0x{(ushort)member:X4}): {envelope.Length} bytes " +
            $"for a {payload}-byte payload and a {BenchmarkKeyStore.KeyId.Length}-byte key id.");
    }
}

BenchmarkSwitcher.FromAssembly(typeof(EnvelopeBenchmarks).Assembly).Run(args);
return 0;
