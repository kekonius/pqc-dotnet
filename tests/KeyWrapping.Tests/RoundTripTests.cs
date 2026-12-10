using System.Security.Cryptography;
using PlatformGate;

namespace KeyWrapping.Tests;

public class RoundTripTests
{
    private readonly KeyWrap keyWrap = new();

    [Fact]
    public void A_wrapped_key_unwraps_to_the_same_data_key()
    {
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create();
        byte[] dataKey = RandomNumberGenerator.GetBytes(32);

        WrappedKey wrapped = keyWrap.Wrap(recipient.PublicKey, dataKey);

        keyWrap.Unwrap(recipient.Key, wrapped).Should().Equal(dataKey);
    }

    [Fact]
    public void A_wrapped_key_with_a_context_unwraps_with_the_same_context()
    {
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create();
        byte[] dataKey = RandomNumberGenerator.GetBytes(32);
        byte[] context = "tenant-42/record-7"u8.ToArray();

        WrappedKey wrapped = keyWrap.Wrap(recipient.PublicKey, dataKey, context);

        keyWrap.Unwrap(recipient.Key, wrapped, context).Should().Equal(dataKey);
    }

    [Fact]
    public void Unwrap_into_a_caller_buffer_writes_the_data_key()
    {
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create();
        byte[] dataKey = RandomNumberGenerator.GetBytes(32);
        WrappedKey wrapped = keyWrap.Wrap(recipient.PublicKey, dataKey);

        byte[] destination = new byte[32];
        keyWrap.Unwrap(recipient.Key, wrapped, destination, context: []);

        destination.Should().Equal(dataKey);
    }

    [Fact]
    public void No_context_and_an_empty_context_are_the_same()
    {
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create();
        byte[] dataKey = RandomNumberGenerator.GetBytes(32);

        WrappedKey wrapped = keyWrap.Wrap(recipient.PublicKey, dataKey);

        keyWrap.Unwrap(recipient.Key, wrapped, context: []).Should().Equal(dataKey);
    }

    [Fact]
    public void A_wrapped_key_carries_the_algorithm_id_and_the_key_id()
    {
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create("kid-7");

        WrappedKey wrapped = keyWrap.Wrap(recipient.PublicKey, RandomNumberGenerator.GetBytes(32));

        wrapped.FormatVersion.Should().Be(1);
        wrapped.Algorithm.Should().Be(KeyWrapAlgorithm.EcdhP256MLKem768);
        wrapped.KeyId.ToArray().Should().Equal("kid-7"u8.ToArray());
        wrapped.EphemeralPublicKey.Length.Should().Be(65);
        wrapped.KemCiphertext.Length.Should().Be(1088);
        wrapped.Nonce.Length.Should().Be(12);
        wrapped.EncryptedDataKey.Length.Should().Be(32);
        wrapped.Tag.Length.Should().Be(16);
    }

    [Fact]
    public void Two_wraps_of_the_same_data_key_use_different_nonces()
    {
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create();
        byte[] dataKey = RandomNumberGenerator.GetBytes(32);

        WrappedKey first = keyWrap.Wrap(recipient.PublicKey, dataKey);
        WrappedKey second = keyWrap.Wrap(recipient.PublicKey, dataKey);

        second.Nonce.ToArray().Should().NotEqual(first.Nonce.ToArray());
    }

    [Fact]
    public void The_wrong_recipient_cannot_unwrap()
    {
        Pqc.RequireMLKem();
        using var intended = TestRecipient.Create("same-kid");
        using var other = TestRecipient.Create("same-kid");
        WrappedKey wrapped = keyWrap.Wrap(intended.PublicKey, RandomNumberGenerator.GetBytes(32));

        var act = () => keyWrap.Unwrap(other.Key, wrapped);

        act.Should().Throw<CryptographicException>().WithMessage(KeyWrap.UnwrapFailedMessage);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(16)]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(64)]
    public void Wrap_DataKeyNotExactly32Bytes_IsRefused(int length)
    {
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create();

        var act = () => keyWrap.Wrap(recipient.PublicKey, new byte[length]);

        act.Should().Throw<ArgumentException>().WithParameterName("dataKey");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    public void Unwrap_DestinationNot32Bytes_IsRefused(int length)
    {
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create();
        WrappedKey wrapped = keyWrap.Wrap(recipient.PublicKey, RandomNumberGenerator.GetBytes(32));

        var act = () => keyWrap.Unwrap(recipient.Key, wrapped, new byte[length], context: []);

        act.Should().Throw<ArgumentException>().WithParameterName("destination");
    }
}
