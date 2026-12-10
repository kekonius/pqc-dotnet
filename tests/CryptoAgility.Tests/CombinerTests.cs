using System.Security.Cryptography;
using System.Text;

namespace CryptoAgility.Tests;

/// <summary>
/// The three members' combiners, checked against BCL <see cref="HKDF"/> called directly on the
/// shared fixed-input vector (decision 16, T1).
/// </summary>
public class CombinerTests
{
    [Fact]
    public void The_hybrid_combiner_matches_HKDF_in_the_key_wrapping_order_and_info_layout()
    {
        // The same five inputs, in the same order, as #14's combiner test; the info has the same
        // layout ("pqc-dotnet/<recipe> <algorithms>") with this recipe's name.
        byte[] inputKeyMaterial =
        [
            .. CombinerVector.EcdhSecret,
            .. CombinerVector.MLKemSecret,
            .. CombinerVector.EphemeralPublicKey,
            .. CombinerVector.RecipientPublicKey,
            .. CombinerVector.KemCiphertext,
        ];
        byte[] expected = Hkdf(inputKeyMaterial, "pqc-dotnet/agility ECDH-P256 ML-KEM-768");

        Hybrid(CombinerVector.EphemeralPublicKey).Should().Equal(expected);
    }

    [Fact]
    public void The_classical_combiner_matches_HKDF_over_the_hybrid_order_minus_ML_KEM()
    {
        byte[] inputKeyMaterial =
        [
            .. CombinerVector.EcdhSecret,
            .. CombinerVector.EphemeralPublicKey,
            .. CombinerVector.RecipientPublicKey,
        ];
        byte[] expected = Hkdf(inputKeyMaterial, "pqc-dotnet/agility ECDH-P256");

        Classical(CombinerVector.EphemeralPublicKey).Should().Equal(expected);
    }

    [Fact]
    public void The_PQC_only_combiner_matches_HKDF_over_the_hybrid_order_minus_ECDH()
    {
        byte[] inputKeyMaterial = [.. CombinerVector.MLKemSecret, .. CombinerVector.KemCiphertext];
        byte[] expected = Hkdf(inputKeyMaterial, "pqc-dotnet/agility ML-KEM-768");

        PqcOnly().Should().Equal(expected);
    }

    [Fact]
    public void Combiner_ClassicalEphemeralPointNegated_YieldsDifferentKey()
    {
        // Decision 16 (★): a negated point has the same X, so the raw P-256 ECDH secret is
        // identical, and the classical member has no ML-KEM secret to fall back on. With no AEAD
        // involved, only the combiner binding the point tells the two apart.
        byte[] original = Classical(CombinerVector.EphemeralPublicKey);
        byte[] negated = Classical(P256TestPoints.Negate(CombinerVector.EphemeralPublicKey));

        negated.Should().NotEqual(original);
    }

    [Fact]
    public void The_hybrid_combiner_binds_the_negated_ephemeral_point_too()
    {
        Hybrid(P256TestPoints.Negate(CombinerVector.EphemeralPublicKey))
            .Should().NotEqual(Hybrid(CombinerVector.EphemeralPublicKey));
    }

    [Fact]
    public void Each_combiner_binds_the_recipient_point_and_the_KEM_ciphertext_it_takes()
    {
        byte[] recipient = CombinerVector.RecipientPublicKey;
        recipient[^1] ^= 1;
        byte[] ciphertext = CombinerVector.KemCiphertext;
        ciphertext[0] ^= 1;

        Classical(CombinerVector.EphemeralPublicKey, recipient).Should().NotEqual(Classical(CombinerVector.EphemeralPublicKey));
        Hybrid(CombinerVector.EphemeralPublicKey, recipient).Should().NotEqual(Hybrid(CombinerVector.EphemeralPublicKey));
        Hybrid(CombinerVector.EphemeralPublicKey, ciphertext: ciphertext).Should().NotEqual(Hybrid(CombinerVector.EphemeralPublicKey));
        PqcOnly(ciphertext).Should().NotEqual(PqcOnly());
    }

    [Fact]
    public void Members_SameSharedSecrets_DeriveDifferentKeys()
    {
        // T1: each member's info names its own algorithm set. Even when the input key material
        // is byte-identical, two members derive two different keys, so an envelope relabelled
        // with another member's id cannot open under the key the writer used.
        byte[] inputKeyMaterial = [.. CombinerVector.EcdhSecret, .. CombinerVector.MLKemSecret];
        string[] infos =
        [
            Encoding.UTF8.GetString(Combiner.ClassicalInfo),
            Encoding.UTF8.GetString(Combiner.HybridInfo),
            Encoding.UTF8.GetString(Combiner.PqcOnlyInfo),
        ];

        infos.Select(info => Convert.ToHexString(Hkdf(inputKeyMaterial, info))).Should().OnlyHaveUniqueItems();
        new[] { Classical(CombinerVector.EphemeralPublicKey), Hybrid(CombinerVector.EphemeralPublicKey), PqcOnly() }
            .Select(Convert.ToHexString).Should().OnlyHaveUniqueItems();
    }

    private static byte[] Hkdf(byte[] inputKeyMaterial, string info) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, inputKeyMaterial, 32, salt: [], Encoding.UTF8.GetBytes(info));

    private static byte[] Classical(byte[] ephemeral, byte[]? recipient = null)
    {
        byte[] key = new byte[32];
        Combiner.DeriveClassical(CombinerVector.EcdhSecret, ephemeral, recipient ?? CombinerVector.RecipientPublicKey, key);
        return key;
    }

    private static byte[] Hybrid(byte[] ephemeral, byte[]? recipient = null, byte[]? ciphertext = null)
    {
        byte[] key = new byte[32];
        Combiner.DeriveHybrid(
            CombinerVector.EcdhSecret,
            CombinerVector.MLKemSecret,
            ephemeral,
            recipient ?? CombinerVector.RecipientPublicKey,
            ciphertext ?? CombinerVector.KemCiphertext,
            key);
        return key;
    }

    private static byte[] PqcOnly(byte[]? ciphertext = null)
    {
        byte[] key = new byte[32];
        Combiner.DerivePqcOnly(CombinerVector.MLKemSecret, ciphertext ?? CombinerVector.KemCiphertext, key);
        return key;
    }
}
