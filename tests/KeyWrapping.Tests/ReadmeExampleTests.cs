using System.Security.Cryptography;
using PlatformGate;

namespace KeyWrapping.Tests;

/// <summary>The example at the top of src/KeyWrapping/README.md, kept compiling and correct.</summary>
public class ReadmeExampleTests
{
    [Fact]
    public void The_README_example_wraps_and_unwraps()
    {
        Pqc.RequireMLKem();

        // Recipient, once: generate keys, keep the private halves, publish the public halves.
        using var p256 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        using var mlKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        var recipient = new RecipientKey("orders-2026-12"u8, p256, mlKem);
        RecipientPublicKey publicKey = recipient.ExportPublicKey();

        // Sender: wrap a data key, bound to the record it protects.
        byte[] dataKey = RandomNumberGenerator.GetBytes(32);
        var keyWrap = new KeyWrap();
        byte[] context = "tenant-42/order-7"u8.ToArray();
        byte[] stored = keyWrap.Wrap(publicKey, dataKey, context).ToBytes();

        // Recipient: parse, unwrap into a buffer the caller clears.
        Span<byte> unwrapped = stackalloc byte[32];
        try
        {
            keyWrap.Unwrap(recipient, keyWrap.Parse(stored), unwrapped, context);
            unwrapped.ToArray().Should().Equal(dataKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(unwrapped);
        }
    }
}
