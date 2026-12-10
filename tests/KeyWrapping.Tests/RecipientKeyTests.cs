using System.Security.Cryptography;
using PlatformGate;

namespace KeyWrapping.Tests;

/// <summary>T0: malformed recipient public keys are refused at wrap, before any work.</summary>
public class RecipientKeyTests
{
    private readonly KeyWrap keyWrap = new();

    [Fact]
    public void Wrap_P256PointNotOnCurve_IsRefused()
    {
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create();
        var tampered = new RecipientPublicKey(
            recipient.PublicKey.KeyId.Span,
            P256TestPoints.OffCurve(recipient.PublicKey.P256PublicKey.Span),
            recipient.PublicKey.MLKemEncapsulationKey.Span);

        var act = () => keyWrap.Wrap(tampered, RandomNumberGenerator.GetBytes(32));

        act.Should().Throw<KeyWrapRejectedException>()
            .Which.Reason.Should().Be(KeyWrapRejection.InvalidRecipientPublicKey);
    }

    [Theory]
    [InlineData(0x02)] // compressed form
    [InlineData(0x00)] // point at infinity
    public void A_recipient_P256_point_not_in_uncompressed_form_is_refused(byte prefix)
    {
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create();
        byte[] point = recipient.PublicKey.P256PublicKey.ToArray();
        point[0] = prefix;
        var tampered = new RecipientPublicKey(
            recipient.PublicKey.KeyId.Span, point, recipient.PublicKey.MLKemEncapsulationKey.Span);

        var act = () => keyWrap.Wrap(tampered, RandomNumberGenerator.GetBytes(32));

        act.Should().Throw<KeyWrapRejectedException>()
            .Which.Reason.Should().Be(KeyWrapRejection.InvalidRecipientPublicKey);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1183)]
    [InlineData(1185)]
    [InlineData(800)] // an ML-KEM-512 encapsulation key's size
    public void Wrap_MalformedMlKemEncapsulationKey_IsRefused(int length)
    {
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create();
        byte[] encapsulationKey = new byte[length];
        recipient.PublicKey.MLKemEncapsulationKey.Span[..Math.Min(length, 1184)].CopyTo(encapsulationKey);
        var tampered = new RecipientPublicKey(
            recipient.PublicKey.KeyId.Span, recipient.PublicKey.P256PublicKey.Span, encapsulationKey);

        var act = () => keyWrap.Wrap(tampered, RandomNumberGenerator.GetBytes(32));

        act.Should().Throw<KeyWrapRejectedException>()
            .Which.Reason.Should().Be(KeyWrapRejection.InvalidRecipientPublicKey);
    }

    [Fact]
    public void An_encapsulation_key_with_out_of_range_coefficients_is_refused()
    {
        // FIPS 203 section 7.2: the encapsulation-key modulus check. All 0xFF bytes encode
        // coefficients of 4095, above q = 3329, so the key fails import.
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create();
        byte[] encapsulationKey = recipient.PublicKey.MLKemEncapsulationKey.ToArray();
        encapsulationKey.AsSpan(0, 384).Fill(0xFF);
        var tampered = new RecipientPublicKey(
            recipient.PublicKey.KeyId.Span, recipient.PublicKey.P256PublicKey.Span, encapsulationKey);

        var act = () => keyWrap.Wrap(tampered, RandomNumberGenerator.GetBytes(32));

        act.Should().Throw<KeyWrapRejectedException>()
            .Which.Reason.Should().Be(KeyWrapRejection.InvalidRecipientPublicKey);
    }

    [Fact]
    public void A_key_id_longer_than_255_bytes_is_refused()
    {
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create();

        var act = () => new RecipientPublicKey(
            new byte[256], recipient.PublicKey.P256PublicKey.Span, recipient.PublicKey.MLKemEncapsulationKey.Span);

        act.Should().Throw<ArgumentException>().WithParameterName("keyId");
    }

    [Fact]
    public void A_recipient_key_on_another_curve_is_refused()
    {
        Pqc.RequireMLKem();
        using var p384 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
        using var mlKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);

        var act = () => new RecipientKey("kid"u8, p384, mlKem);

        act.Should().Throw<ArgumentException>().WithParameterName("p256");
    }

    [Fact]
    public void A_recipient_key_with_another_ML_KEM_parameter_set_is_refused()
    {
        Pqc.RequireMLKem();
        using var p256 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        using var mlKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);

        var act = () => new RecipientKey("kid"u8, p256, mlKem);

        act.Should().Throw<ArgumentException>().WithParameterName("mlKem");
    }
}
