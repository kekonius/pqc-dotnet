using System.Security.Cryptography;
using PlatformGate;

namespace KeyWrapping.Tests;

/// <summary>S3, S3b, T4, I4a and E3: every header field is bound, and public data is checked first.</summary>
public class HeaderControlTests
{
    // Offsets in the byte form for the three-byte key id "kid".
    private const int KeyIdOffset = 3;
    private const int EphemeralOffset = KeyIdOffset + 3;
    private const int KemCiphertextOffset = EphemeralOffset + 65;
    private const int NonceOffset = KemCiphertextOffset + 1088;
    private const int CiphertextOffset = NonceOffset + 12;
    private const int TagOffset = CiphertextOffset + 32;

    private readonly KeyWrap keyWrap = new();

    public static TheoryData<string, int> Fields => new()
    {
        { "format version", 0 },
        { "algorithm id", 1 },
        { "key id length", 2 },
        { "key id", KeyIdOffset },
        { "ephemeral public key", EphemeralOffset + 20 },
        { "KEM ciphertext", KemCiphertextOffset + 500 },
        { "nonce", NonceOffset + 5 },
        { "ciphertext", CiphertextOffset + 7 },
        { "tag", TagOffset + 15 },
    };

    [Theory]
    [MemberData(nameof(Fields))]
    public void Unwrap_FlippedByteInEachField_Fails(string field, int offset)
    {
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create("kid");
        byte[] bytes = keyWrap.Wrap(recipient.PublicKey, RandomNumberGenerator.GetBytes(32)).ToBytes();
        bytes[offset] ^= 0x01;

        var act = () => keyWrap.Unwrap(recipient.Key, keyWrap.Parse(bytes));

        act.Should().Throw<CryptographicException>($"a flipped bit in the {field} must not go unnoticed");
    }

    [Fact]
    public void Unwrap_AlgorithmIdNotOnAllowList_IsRefusedBeforeKeyAgreement()
    {
        // The reason, AlgorithmNotAllowed, is raised only before key agreement: without the
        // allow-list check, the id would reach the size table or the crypto and fail otherwise.
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create("kid");
        byte[] bytes = keyWrap.Wrap(recipient.PublicKey, RandomNumberGenerator.GetBytes(32)).ToBytes();
        bytes[1] = 2;

        var act = () => keyWrap.Unwrap(recipient.Key, keyWrap.Parse(bytes));

        act.Should().Throw<KeyWrapRejectedException>().Which.Reason.Should().Be(KeyWrapRejection.AlgorithmNotAllowed);
    }

    [Fact]
    public void Unwrap_KeyIdMismatch_IsRefusedBeforeKeyAgreement()
    {
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create("kid-a");
        WrappedKey wrapped = keyWrap.Wrap(recipient.PublicKey, RandomNumberGenerator.GetBytes(32));

        // The same private keys under another key id: only the key id check can refuse this
        // before key agreement; without it, the AEAD tag would fail afterwards instead.
        var act = () => keyWrap.Unwrap(recipient.WithKeyId("kid-b"), wrapped);

        act.Should().Throw<KeyWrapRejectedException>().Which.Reason.Should().Be(KeyWrapRejection.KeyIdMismatch);
    }

    public static TheoryData<string> InvalidEphemeralPoints => new()
    {
        "off curve",
        "X not below p",
        "compressed prefix",
        "all zeros",
    };

    [Theory]
    [MemberData(nameof(InvalidEphemeralPoints))]
    public void Unwrap_EphemeralPointNotOnCurve_IsRefusedBeforeKeyAgreement(string kind)
    {
        // T4, the invalid-curve attack: the point meets the static private key in ECDH, so it
        // is refused at parse, by the recipe's own check, whatever the platform would do.
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create("kid");
        byte[] bytes = keyWrap.Wrap(recipient.PublicKey, RandomNumberGenerator.GetBytes(32)).ToBytes();
        Invalidate(bytes.AsSpan(EphemeralOffset, 65), kind);

        var act = () => keyWrap.Unwrap(recipient.Key, keyWrap.Parse(bytes));

        act.Should().Throw<KeyWrapRejectedException>().Which.Reason.Should().Be(KeyWrapRejection.InvalidEphemeralPoint);
    }

    [Theory]
    [MemberData(nameof(InvalidEphemeralPoints))]
    public void Unwrap_WrappedKeyWithEphemeralPointNotOnCurve_IsRefusedEvenWithoutParse(string kind)
    {
        // Unwrap checks the point again: a wrapped key reaching it by another route than Parse
        // is held to the same rule.
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create("kid");
        WrappedKey good = keyWrap.Wrap(recipient.PublicKey, RandomNumberGenerator.GetBytes(32));
        byte[] point = good.EphemeralPublicKey.ToArray();
        Invalidate(point, kind);
        var bad = new WrappedKey(
            good.FormatVersion, good.Algorithm, good.KeyId.Span, point,
            good.KemCiphertext.Span, good.Nonce.Span, good.Ciphertext.Span, good.Tag.Span);

        var act = () => keyWrap.Unwrap(recipient.Key, bad);

        act.Should().Throw<KeyWrapRejectedException>().Which.Reason.Should().Be(KeyWrapRejection.InvalidEphemeralPoint);
    }

    [Fact]
    public void Unwrap_EphemeralPointNegated_Fails()
    {
        // I4a: the negated point is on the curve and gives the same raw ECDH secret.
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create("kid");
        byte[] bytes = keyWrap.Wrap(recipient.PublicKey, RandomNumberGenerator.GetBytes(32)).ToBytes();
        P256TestPoints.Negate(bytes.AsSpan(EphemeralOffset, 65)).CopyTo(bytes, EphemeralOffset);

        WrappedKey parsed = keyWrap.Parse(bytes);
        var act = () => keyWrap.Unwrap(recipient.Key, parsed);

        act.Should().Throw<CryptographicException>().WithMessage(KeyWrap.UnwrapFailedMessage);
    }

    [Fact]
    public void Construct_EmptyAllowList_IsRefused()
    {
        var act = () => new KeyWrap([]);

        act.Should().Throw<ArgumentException>().WithParameterName("allowedAlgorithms");
    }

    [Fact]
    public void Construct_AllowListWithAnIdThisRecipeDoesNotImplement_IsRefused()
    {
        var act = () => new KeyWrap([KeyWrapAlgorithm.EcdhP256MLKem768, (KeyWrapAlgorithm)2]);

        act.Should().Throw<ArgumentException>().WithParameterName("allowedAlgorithms");
    }

    [Fact]
    public void Construct_DefaultAllowList_IsTheCurrentHybridOnly()
    {
        new KeyWrap().AllowedAlgorithms.Should().Equal(KeyWrapAlgorithm.EcdhP256MLKem768);
    }

    [Fact]
    public void Construct_CallerMutatesAllowListSourceAfterwards_AcceptanceUnchanged()
    {
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create("kid");
        byte[] dataKey = RandomNumberGenerator.GetBytes(32);
        var source = new List<KeyWrapAlgorithm> { KeyWrapAlgorithm.EcdhP256MLKem768 };
        var reader = new KeyWrap(source);

        source.Clear();
        source.Add((KeyWrapAlgorithm)2);

        reader.AllowedAlgorithms.Should().Equal(KeyWrapAlgorithm.EcdhP256MLKem768);
        WrappedKey wrapped = reader.Parse(reader.Wrap(recipient.PublicKey, dataKey).ToBytes());
        reader.Unwrap(recipient.Key, wrapped).Should().Equal(dataKey);
    }

    private static void Invalidate(Span<byte> point, string kind)
    {
        switch (kind)
        {
            case "off curve":
                P256TestPoints.OffCurve(point).CopyTo(point);
                break;
            case "X not below p":
                point[1..33].Fill(0xFF);
                break;
            case "compressed prefix":
                point[0] = 0x02;
                break;
            case "all zeros":
                point.Clear();
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(kind));
        }
    }
}
