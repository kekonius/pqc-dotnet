using System.Buffers.Binary;
using PlatformGate;
using static CryptoAgility.Tests.Registries;

namespace CryptoAgility.Tests;

/// <summary>
/// The parse path <see cref="EnvelopeCipher.GetPayloadLength"/> shares with reads: every check on
/// public bytes, before any key lookup or key agreement (T2, D5; key-wrapping S3, T2, T4).
/// </summary>
public class ParseTests : IDisposable
{
    private static readonly byte[] Payload = "twenty-two bytes long."u8.ToArray();
    private readonly TestBed bed = new();

    public void Dispose()
    {
        bed.Dispose();
        GC.SuppressFinalize(this);
    }

    [Theory]
    [MemberData(nameof(Members), MemberType = typeof(Registries))]
    public async Task GetPayloadLength_MatchesWrittenPayloadLength_ForEveryMember(AgilityAlgorithm id)
    {
        Pqc.RequireMLKem();
        EnvelopeCipher cipher = bed.Cipher(id);

        foreach (int length in new[] { 0, 1, 22, 4096 })
        {
            byte[] envelope = await cipher.WriteAsync(new byte[length], cancellationToken: TestContext.Current.CancellationToken);

            cipher.GetPayloadLength(envelope).Should().Be(length);
        }

        bed.Store.FindCalls.Should().Be(0, "GetPayloadLength does no key lookup");
    }

    [Theory]
    [MemberData(nameof(Members), MemberType = typeof(Registries))]
    public async Task Members_EnvelopeOverhead_MatchesDocumentedTable(AgilityAlgorithm id)
    {
        // D4: hosts size their columns from the README's table: fixed overhead + key id + payload.
        Pqc.RequireMLKem();
        int documentedOverhead = DocumentedOverhead.For(id);

        byte[] envelope = await bed.WriteAsync(id, Payload);

        envelope.Length.Should().Be(documentedOverhead + TestBed.KeyIdBytes(id).Length + Payload.Length);
    }

    [Theory]
    [MemberData(nameof(Members), MemberType = typeof(Registries))]
    public async Task Parse_Truncated_Fails(AgilityAlgorithm id)
    {
        Pqc.RequireMLKem();
        byte[] envelope = await bed.WriteAsync(id, Payload);
        EnvelopeCipher cipher = bed.Cipher(id);

        // Every proper prefix, including the empty one, is refused on public data.
        for (int length = 0; length < envelope.Length; length++)
        {
            ReadOnlyMemory<byte> truncated = envelope.AsMemory(0, length);
            var act = () => cipher.GetPayloadLength(truncated);
            act.Should().Throw<EnvelopeRejectedException>($"a {length}-byte prefix is not an envelope")
                .Which.Reason.Should().Be(EnvelopeRejection.Malformed);
        }
    }

    [Theory]
    [MemberData(nameof(Members), MemberType = typeof(Registries))]
    public async Task Parse_TrailingBytes_Fails(AgilityAlgorithm id)
    {
        Pqc.RequireMLKem();
        byte[] envelope = [.. await bed.WriteAsync(id, Payload), 0x00];

        var act = () => bed.Cipher(id).GetPayloadLength(envelope);

        act.Should().Throw<EnvelopeRejectedException>().Which.Reason.Should().Be(EnvelopeRejection.Malformed);
    }

    [Theory]
    [MemberData(nameof(Members), MemberType = typeof(Registries))]
    public async Task Parse_OversizedKeyId_Fails(AgilityAlgorithm id)
    {
        // The key id length lies: the total no longer matches the fixed fields and the payload
        // length, so the parse refuses rather than reading the key id into the next field.
        Pqc.RequireMLKem();
        byte[] envelope = await bed.WriteAsync(id, Payload);
        EnvelopeCipher cipher = bed.Cipher(id);

        foreach (byte claimed in new byte[] { (byte)(envelope[Layout.KeyIdLength] + 1), 255, (byte)(envelope[Layout.KeyIdLength] - 1) })
        {
            byte[] lying = envelope.ToArray();
            lying[Layout.KeyIdLength] = claimed;
            var act = () => cipher.GetPayloadLength(lying);
            act.Should().Throw<EnvelopeRejectedException>($"a key id length of {claimed} lies");
        }
    }

    [Theory]
    [MemberData(nameof(Members), MemberType = typeof(Registries))]
    public async Task A_lying_payload_length_does_not_parse(AgilityAlgorithm id)
    {
        Pqc.RequireMLKem();
        byte[] envelope = await bed.WriteAsync(id, Payload);
        int at = Layout.PayloadLength(TestBed.KeyIdBytes(id).Length);

        foreach (int claimed in new[] { Payload.Length - 1, Payload.Length + 1, -1 })
        {
            byte[] lying = envelope.ToArray();
            BinaryPrimitives.WriteInt32BigEndian(lying.AsSpan(at), claimed);
            var act = () => bed.Cipher(id).GetPayloadLength(lying);
            act.Should().Throw<EnvelopeRejectedException>($"a payload length of {claimed} lies");
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(2)]
    [InlineData(255)]
    public async Task Parse_UnknownFormatVersion_Fails(byte version)
    {
        Pqc.RequireMLKem();
        foreach (AgilityAlgorithm id in Every)
        {
            byte[] envelope = await bed.WriteAsync(id, Payload);
            envelope[Layout.Version] = version;

            var act = () => bed.Cipher(id).GetPayloadLength(envelope);

            act.Should().Throw<EnvelopeRejectedException>().Which.Reason.Should().Be(EnvelopeRejection.UnknownFormatVersion);
        }
    }

    [Fact]
    public void An_unknown_format_version_is_refused_before_anything_else_is_read()
    {
        Pqc.RequireMLKem();

        var act = () => bed.Cipher(Hybrid).GetPayloadLength(new byte[] { 2 });

        act.Should().Throw<EnvelopeRejectedException>().Which.Reason.Should().Be(EnvelopeRejection.UnknownFormatVersion);
    }

    [Theory]
    [InlineData(AgilityAlgorithm.EcdhP256, AgilityAlgorithm.EcdhP256MLKem768)]
    [InlineData(AgilityAlgorithm.EcdhP256, AgilityAlgorithm.MLKem768)]
    [InlineData(AgilityAlgorithm.EcdhP256MLKem768, AgilityAlgorithm.EcdhP256)]
    [InlineData(AgilityAlgorithm.EcdhP256MLKem768, AgilityAlgorithm.MLKem768)]
    [InlineData(AgilityAlgorithm.MLKem768, AgilityAlgorithm.EcdhP256)]
    [InlineData(AgilityAlgorithm.MLKem768, AgilityAlgorithm.EcdhP256MLKem768)]
    public async Task Parse_MemberHeaderOfOtherAlgorithm_Fails(AgilityAlgorithm writtenAs, AgilityAlgorithm relabelledAs)
    {
        // T2: one member's header parsed under another's id fails exact-length checks, whatever
        // the payload size, before any crypto.
        Pqc.RequireMLKem();
        foreach (int length in new[] { 0, 65, 1088, 1153 })
        {
            byte[] envelope = await bed.WriteAsync(writtenAs, new byte[length]);
            BinaryPrimitives.WriteUInt16BigEndian(envelope.AsSpan(Layout.AlgorithmId), (ushort)relabelledAs);

            var act = () => bed.Cipher(relabelledAs).GetPayloadLength(envelope);

            act.Should().Throw<EnvelopeRejectedException>().Which.Reason.Should().Be(EnvelopeRejection.Malformed);
        }
    }

    [Theory]
    [InlineData(AgilityAlgorithm.EcdhP256)]
    [InlineData(AgilityAlgorithm.EcdhP256MLKem768)]
    public async Task An_ephemeral_point_not_on_the_curve_is_refused_before_key_agreement(AgilityAlgorithm id)
    {
        // Key-wrapping T4, for both members that carry a point.
        Pqc.RequireMLKem();
        byte[] envelope = await bed.WriteAsync(id, Payload);
        int at = Layout.MemberHeader(TestBed.KeyIdBytes(id).Length);

        foreach (byte[] point in BadPoints(envelope.AsSpan(at, 65)))
        {
            byte[] tampered = envelope.ToArray();
            point.CopyTo(tampered, at);
            var act = () => bed.Cipher(id).GetPayloadLength(tampered);
            act.Should().Throw<EnvelopeRejectedException>().Which.Reason.Should().Be(EnvelopeRejection.InvalidEphemeralPoint);
        }
    }

    [Theory]
    [MemberData(nameof(Members), MemberType = typeof(Registries))]
    public async Task GetPayloadLength_EnvelopeOverMaximum_IsRefused(AgilityAlgorithm id)
    {
        // D5: a writer with a larger maximum than this reader.
        Pqc.RequireMLKem();
        byte[] envelope = await bed.WriteAsync(id, new byte[1025]);

        var atMaximum = () => bed.Cipher(id, maxPayloadSize: 1025).GetPayloadLength(envelope);
        var overMaximum = () => bed.Cipher(id, maxPayloadSize: 1024).GetPayloadLength(envelope);

        atMaximum.Should().NotThrow();
        overMaximum.Should().Throw<EnvelopeRejectedException>().Which.Reason.Should().Be(EnvelopeRejection.PayloadTooLarge);
    }

    [Fact]
    public async Task GetPayloadLength_IdNotOnAllowList_IsRefusedNamingTheId()
    {
        // R4: the same distinct exception Read throws (ReadFailureTests compares the two).
        Pqc.RequireMLKem();
        byte[] envelope = await bed.WriteAsync(Classical, Payload);

        var act = () => bed.Cipher(Hybrid, allowed: [Hybrid]).GetPayloadLength(envelope);

        act.Should().Throw<AlgorithmNotAllowedException>().Which.AlgorithmId.Should().Be(Classical);
    }

    private static IEnumerable<byte[]> BadPoints(ReadOnlySpan<byte> good)
    {
        byte[] compressedPrefix = good.ToArray();
        compressedPrefix[0] = 0x02;
        byte[] zeroPrefix = good.ToArray();
        zeroPrefix[0] = 0x00;
        byte[] xAboveP = good.ToArray();
        xAboveP.AsSpan(1, 32).Fill(0xFF);
        return [P256TestPoints.OffCurve(good), compressedPrefix, zeroPrefix, xAboveP];
    }
}
