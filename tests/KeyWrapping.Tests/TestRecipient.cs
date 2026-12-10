using System.Security.Cryptography;
using System.Text;

namespace KeyWrapping.Tests;

/// <summary>A recipient whose keys the test generates: the P-256 and ML-KEM-768 keys and the recipe's key object.</summary>
internal sealed class TestRecipient : IDisposable
{
    private TestRecipient(string keyId)
    {
        P256 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        MLKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        Key = new RecipientKey(Encoding.UTF8.GetBytes(keyId), P256, MLKem);
        PublicKey = Key.ExportPublicKey();
    }

    public ECDiffieHellman P256 { get; }

    public MLKem MLKem { get; }

    public RecipientKey Key { get; }

    public RecipientPublicKey PublicKey { get; }

    public static TestRecipient Create(string keyId = "recipient-1") => new(keyId);

    /// <summary>The same keys under a different key id.</summary>
    public RecipientKey WithKeyId(string keyId) => new(Encoding.UTF8.GetBytes(keyId), P256, MLKem);

    public void Dispose()
    {
        P256.Dispose();
        MLKem.Dispose();
    }
}
