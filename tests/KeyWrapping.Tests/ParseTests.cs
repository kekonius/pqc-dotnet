using System.Security.Cryptography;
using PlatformGate;

namespace KeyWrapping.Tests;

/// <summary>T2: the byte form is read with exact lengths, before any crypto runs.</summary>
public class ParseTests
{
    // Byte-form offsets for a key id of length n: version 0, algorithm id 1, key id length 2,
    // key id 3, then ephemeral point (65), KEM ciphertext (1088), nonce (12), ciphertext (32), tag (16).
    private const int FixedLength = 3 + 65 + 1088 + 12 + 32 + 16;

    private readonly KeyWrap keyWrap = new();

    [Fact]
    public void A_wrapped_key_round_trips_through_its_byte_form()
    {
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create();
        byte[] dataKey = RandomNumberGenerator.GetBytes(32);
        byte[] context = "record-9"u8.ToArray();
        WrappedKey wrapped = keyWrap.Wrap(recipient.PublicKey, dataKey, context);

        WrappedKey parsed = keyWrap.Parse(wrapped.ToBytes());

        parsed.ToBytes().Should().Equal(wrapped.ToBytes());
        keyWrap.Unwrap(recipient.Key, parsed, context).Should().Equal(dataKey);
    }

    [Fact]
    public void The_byte_form_is_1216_bytes_plus_the_key_id()
    {
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create("kid-12345");

        WrappedKey wrapped = keyWrap.Wrap(recipient.PublicKey, RandomNumberGenerator.GetBytes(32));

        wrapped.ToBytes().Should().HaveCount(1216 + 9);
        wrapped.Length.Should().Be(1216 + 9);
    }

    [Fact]
    public void An_empty_key_id_round_trips()
    {
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create("");
        byte[] dataKey = RandomNumberGenerator.GetBytes(32);

        WrappedKey parsed = keyWrap.Parse(keyWrap.Wrap(recipient.PublicKey, dataKey).ToBytes());

        keyWrap.Unwrap(recipient.Key, parsed).Should().Equal(dataKey);
    }

    [Theory]
    [InlineData(0)] // nothing
    [InlineData(1)] // version only
    [InlineData(2)] // no key id length
    [InlineData(5)] // inside the key id
    [InlineData(40)] // inside the ephemeral point
    [InlineData(500)] // inside the KEM ciphertext
    [InlineData(1160)] // inside the nonce
    [InlineData(1190)] // inside the encrypted data key
    [InlineData(1206)] // a short tag: one byte missing
    public void Parse_Truncated_Fails(int keep)
    {
        Pqc.RequireMLKem();
        byte[] bytes = WrappedBytes("kid");
        bytes.Should().HaveCount(FixedLength + 3);

        var act = () => keyWrap.Parse(bytes.AsSpan(0, keep));

        act.Should().Throw<KeyWrapRejectedException>().Which.Reason.Should().Be(KeyWrapRejection.Malformed);
    }

    [Fact]
    public void Parse_ShortTag_Fails()
    {
        Pqc.RequireMLKem();
        byte[] bytes = WrappedBytes("kid");

        var act = () => keyWrap.Parse(bytes.AsSpan(0, bytes.Length - 4));

        act.Should().Throw<KeyWrapRejectedException>().Which.Reason.Should().Be(KeyWrapRejection.Malformed);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(16)]
    public void Parse_TrailingBytes_Fails(int extra)
    {
        Pqc.RequireMLKem();
        byte[] bytes = [.. WrappedBytes("kid"), .. new byte[extra]];

        var act = () => keyWrap.Parse(bytes);

        act.Should().Throw<KeyWrapRejectedException>().Which.Reason.Should().Be(KeyWrapRejection.Malformed);
    }

    [Theory]
    [InlineData(4)] // claims one byte more than the key id has
    [InlineData(255)] // claims the maximum
    public void Parse_OversizedKeyId_Fails(byte claimedLength)
    {
        // The length prefix lies: the total length no longer matches the fixed fields, so the
        // parse refuses rather than reading the key id into the next field.
        Pqc.RequireMLKem();
        byte[] bytes = WrappedBytes("kid");
        bytes[2] = claimedLength;

        var act = () => keyWrap.Parse(bytes);

        act.Should().Throw<KeyWrapRejectedException>().Which.Reason.Should().Be(KeyWrapRejection.Malformed);
    }

    [Fact]
    public void Parse_UndersizedKeyId_Fails()
    {
        Pqc.RequireMLKem();
        byte[] bytes = WrappedBytes("kid");
        bytes[2] = 2;

        var act = () => keyWrap.Parse(bytes);

        act.Should().Throw<KeyWrapRejectedException>().Which.Reason.Should().Be(KeyWrapRejection.Malformed);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(2)]
    [InlineData(255)]
    public void Parse_UnknownFormatVersion_Fails(byte version)
    {
        Pqc.RequireMLKem();
        byte[] bytes = WrappedBytes("kid");
        bytes[0] = version;

        var act = () => keyWrap.Parse(bytes);

        act.Should().Throw<KeyWrapRejectedException>().Which.Reason.Should().Be(KeyWrapRejection.UnknownFormatVersion);
    }

    [Fact]
    public void Parse_UnknownFormatVersion_IsRefusedBeforeAnythingElseIsRead()
    {
        // A one-byte input with an unknown version: the version is the first and only thing read.
        var act = () => keyWrap.Parse([7]);

        act.Should().Throw<KeyWrapRejectedException>().Which.Reason.Should().Be(KeyWrapRejection.UnknownFormatVersion);
    }

    private byte[] WrappedBytes(string keyId)
    {
        using var recipient = TestRecipient.Create(keyId);
        return keyWrap.Wrap(recipient.PublicKey, RandomNumberGenerator.GetBytes(32)).ToBytes();
    }
}
