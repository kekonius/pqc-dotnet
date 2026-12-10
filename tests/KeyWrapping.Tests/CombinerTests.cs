using System.Security.Cryptography;
using System.Text;

namespace KeyWrapping.Tests;

public class CombinerTests
{
    [Fact]
    public void The_combiner_matches_HKDF_called_directly_in_the_documented_order()
    {
        // The documented layout, written out independently of the recipe: the five inputs
        // concatenated in this order, no salt, and info naming the recipe and both algorithms.
        byte[] inputKeyMaterial =
        [
            .. CombinerVector.EcdhSecret,
            .. CombinerVector.MLKemSecret,
            .. CombinerVector.EphemeralPublicKey,
            .. CombinerVector.RecipientPublicKey,
            .. CombinerVector.KemCiphertext,
        ];
        byte[] info = Encoding.UTF8.GetBytes("pqc-dotnet/kem-wrap ECDH-P256 ML-KEM-768");
        byte[] expected = HKDF.DeriveKey(HashAlgorithmName.SHA256, inputKeyMaterial, 32, salt: [], info);

        byte[] actual = new byte[32];
        Combiner.Derive(
            CombinerVector.EcdhSecret,
            CombinerVector.MLKemSecret,
            CombinerVector.EphemeralPublicKey,
            CombinerVector.RecipientPublicKey,
            CombinerVector.KemCiphertext,
            actual);

        actual.Should().Equal(expected);
    }

    [Fact]
    public void Combiner_EphemeralPointNegated_YieldsDifferentKey()
    {
        // I4a: a negated point has the same X, so the raw P-256 ECDH secret is identical.
        // With no AEAD involved, only the combiner binding the point tells the two apart.
        byte[] original = Derive(CombinerVector.EphemeralPublicKey);
        byte[] negated = Derive(P256TestPoints.Negate(CombinerVector.EphemeralPublicKey));

        negated.Should().NotEqual(original);
    }

    [Fact]
    public void Changing_the_recipient_point_or_the_KEM_ciphertext_changes_the_combined_key()
    {
        byte[] original = Derive(CombinerVector.EphemeralPublicKey);

        byte[] recipient = CombinerVector.RecipientPublicKey;
        recipient[^1] ^= 1;
        byte[] ciphertext = CombinerVector.KemCiphertext;
        ciphertext[0] ^= 1;

        Derive(CombinerVector.EphemeralPublicKey, recipient: recipient).Should().NotEqual(original);
        Derive(CombinerVector.EphemeralPublicKey, ciphertext: ciphertext).Should().NotEqual(original);
    }

    private static byte[] Derive(byte[] ephemeral, byte[]? recipient = null, byte[]? ciphertext = null)
    {
        byte[] key = new byte[32];
        Combiner.Derive(
            CombinerVector.EcdhSecret,
            CombinerVector.MLKemSecret,
            ephemeral,
            recipient ?? CombinerVector.RecipientPublicKey,
            ciphertext ?? CombinerVector.KemCiphertext,
            key);
        return key;
    }

    [Fact]
    public void Negating_a_point_whose_p_minus_Y_has_a_leading_zero_byte_keeps_it_right_aligned()
    {
        // Guards the test helper itself: Y = p − 1 negates to 1, which must land in the last byte.
        byte[] point = new byte[65];
        point[0] = 0x04;
        Convert.FromHexString("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFE").CopyTo(point, 33);

        byte[] negated = P256TestPoints.Negate(point);

        negated.AsSpan(33, 31).ToArray().Should().OnlyContain(b => b == 0);
        negated[64].Should().Be(1);
    }
}
