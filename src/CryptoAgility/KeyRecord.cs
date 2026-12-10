using System.Security.Cryptography;

namespace CryptoAgility;

/// <summary>
/// One key as the key store hands it over: its key id, the algorithm id it is labelled with, and
/// its key material. The recipe checks the label and the material against the envelope before
/// using it (threats S2, S3, T7, T8), and disposes the record afterwards.
/// </summary>
/// <remarks>
/// <para>
/// Material by algorithm id: <see cref="AgilityAlgorithm.EcdhP256"/> holds a P-256 key only;
/// <see cref="AgilityAlgorithm.EcdhP256MLKem768"/> holds a P-256 key and an ML-KEM-768 key;
/// <see cref="AgilityAlgorithm.MLKem768"/> holds an ML-KEM-768 key only. A write needs the
/// public halves; a read needs the private halves.
/// </para>
/// <para>
/// This type does not check its own material, so that a mislabelled record reaches the recipe's
/// check, which refuses it.
/// </para>
/// </remarks>
public sealed class KeyRecord : IDisposable
{
    /// <summary>The longest key id the one-byte length prefix can describe.</summary>
    public const int MaxKeyIdLength = byte.MaxValue;

    private readonly byte[] keyId;

    /// <param name="keyId">Raw bytes, at most 255. Stored in clear in every envelope: no personal data.</param>
    /// <param name="algorithm">The algorithm id this key is for.</param>
    /// <param name="p256">The P-256 key, for the classical and hybrid ids. Disposed with this record.</param>
    /// <param name="mlKem">The ML-KEM-768 key, for the hybrid and PQC-only ids. Disposed with this record.</param>
    public KeyRecord(ReadOnlySpan<byte> keyId, AgilityAlgorithm algorithm, ECDiffieHellman? p256, MLKem? mlKem)
    {
        if (keyId.Length > MaxKeyIdLength)
        {
            throw new ArgumentException($"A key id is at most {MaxKeyIdLength} bytes; this one is {keyId.Length}.", nameof(keyId));
        }

        this.keyId = keyId.ToArray();
        Algorithm = algorithm;
        P256 = p256;
        MLKem = mlKem;
    }

    public ReadOnlyMemory<byte> KeyId => keyId;

    public AgilityAlgorithm Algorithm { get; }

    internal ECDiffieHellman? P256 { get; }

    internal MLKem? MLKem { get; }

    /// <summary>Disposes the key objects this record holds.</summary>
    public void Dispose()
    {
        P256?.Dispose();
        MLKem?.Dispose();
    }
}
