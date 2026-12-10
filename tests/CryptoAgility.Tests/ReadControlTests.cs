using System.Security.Cryptography;
using System.Text;
using PlatformGate;
using static CryptoAgility.Tests.Registries;

namespace CryptoAgility.Tests;

/// <summary>The checks a read makes on the key store's answer and on its inputs (S2, S3, S5, T7, D3, D5; key-wrapping I1a, T1b).</summary>
public class ReadControlTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Theory]
    [MemberData(nameof(Members), MemberType = typeof(Registries))]
    public async Task Read_KeyIdBelongsToOtherAlgorithm_IsRefusedBeforeDecryption(AgilityAlgorithm id)
    {
        // S2: the envelope claims this member's id but names another member's key id. The
        // record's algorithm id must equal the envelope's, never the registry default.
        Pqc.RequireMLKem();
        using ReadScenario scenario = await ReadScenario.CreateAsync(id);

        var act = () => scenario.ReadAsync("record of another algorithm", new byte[ReadScenario.Payload.Length]);

        (await act.Should().ThrowAsync<EnvelopeRejectedException>()).Which.Reason.Should().Be(EnvelopeRejection.KeyAlgorithmMismatch);

        // The counting fake: with this id off the allow-list, the same envelope never reaches
        // the key store, so the store is no oracle for retired ids.
        int lookupsSoFar = scenario.Store.FindCalls;
        var notAllowed = () => scenario.ReadAsync("algorithm id not on the allow-list", new byte[ReadScenario.Payload.Length]);
        await notAllowed.Should().ThrowAsync<AlgorithmNotAllowedException>();
        scenario.Store.FindCalls.Should().Be(lookupsSoFar);
    }

    [Fact]
    public async Task A_not_allowed_id_never_reaches_the_key_store()
    {
        // S2: the allow-list check runs first, so the key store is not an oracle for retired ids.
        Pqc.RequireMLKem();
        using ReadScenario scenario = await ReadScenario.CreateAsync(Classical);

        var act = () => scenario.ReadAsync("algorithm id not on the allow-list", new byte[ReadScenario.Payload.Length]);

        await act.Should().ThrowAsync<AlgorithmNotAllowedException>();
        scenario.Store.FindCalls.Should().Be(0);
    }

    [Theory]
    [MemberData(nameof(Members), MemberType = typeof(Registries))]
    public async Task Read_KeyStoreReturnsRecordWithDifferentKeyId_IsRefusedBeforeDecryption(AgilityAlgorithm id)
    {
        // S3: an adapter that returns the current, the default or a cached record.
        Pqc.RequireMLKem();
        using ReadScenario scenario = await ReadScenario.CreateAsync(id);

        var act = () => scenario.ReadAsync("record for another key id", new byte[ReadScenario.Payload.Length]);

        (await act.Should().ThrowAsync<EnvelopeRejectedException>()).Which.Reason.Should().Be(EnvelopeRejection.KeyIdMismatch);
    }

    [Theory]
    [MemberData(nameof(Members), MemberType = typeof(Registries))]
    public async Task Read_KeyStoreRefusesCrossScopeKeyId_FailsBeforeDecryption(AgilityAlgorithm id)
    {
        // S5: the key store receives the context and refuses the other scope's key id, so no
        // private key of that scope ever meets attacker input.
        Pqc.RequireMLKem();
        using ReadScenario scenario = await ReadScenario.CreateAsync(id);
        string? askedFor = null;
        byte[]? askedWith = null;
        scenario.Store.ScopeCheck = (keyId, context) =>
        {
            askedFor = keyId;
            askedWith = context;
            return false;
        };

        var act = () => scenario.ReadAsync(new byte[ReadScenario.Payload.Length]);

        await act.Should().ThrowAsync<KeyNotAvailableException>();
        askedFor.Should().Be(TestBed.KeyId(id));
        askedWith.Should().Equal(ReadScenario.Context);
    }

    [Theory]
    [MemberData(nameof(MaterialMismatches))]
    public async Task Read_KeyMaterialParameterSetDiffersFromRecordAlgorithmId_IsRefused(string mismatch)
    {
        // T7: the label matches the envelope; the material does not.
        Pqc.RequireMLKem();
        AgilityAlgorithm id = MismatchedRecords.Label(mismatch);
        using var bed = new TestBed();
        byte[] envelope = await bed.WriteAsync(id, ReadScenario.Payload);
        string keyId = TestBed.KeyId(id);
        bed.Store.AddRecord(keyId, id, makeCurrent: false, () => MismatchedRecords.Build(mismatch, keyId));

        var act = () => bed.Cipher(id).ReadToArrayAsync(envelope, cancellationToken: Ct);

        (await act.Should().ThrowAsync<EnvelopeRejectedException>()).Which.Reason.Should().Be(EnvelopeRejection.KeyMaterialMismatch);
    }

    public static TheoryData<string> MaterialMismatches => WriteTests.MismatchedMaterial;

    [Theory]
    [InlineData(-1)]
    [InlineData(1)]
    public async Task Read_DestinationOfWrongLength_IsRefused(int difference)
    {
        Pqc.RequireMLKem();
        using ReadScenario scenario = await ReadScenario.CreateAsync(Hybrid);
        byte[] destination = Enumerable.Repeat((byte)0xAA, ReadScenario.Payload.Length + difference).ToArray();

        var act = () => scenario.ReadAsync(destination);

        await act.Should().ThrowAsync<ArgumentException>().WithParameterName("destination");
        destination.Should().OnlyContain(b => b == 0);
        scenario.Store.FindCalls.Should().Be(0);
    }

    [Fact]
    public async Task Read_PassesCancellationTokenToKeyStore()
    {
        // D3: a slow adapter can be cancelled by the host.
        Pqc.RequireMLKem();
        using ReadScenario scenario = await ReadScenario.CreateAsync(Hybrid);
        using var cancellation = new CancellationTokenSource();

        await scenario.Cipher().ReadAsync(scenario.Envelope, new byte[ReadScenario.Payload.Length], ReadScenario.Context, cancellation.Token);

        scenario.Store.LastToken.Should().Be(cancellation.Token);
    }

    [Fact]
    public async Task A_cancelled_read_stays_a_cancellation_and_leaves_the_destination_zeroed()
    {
        Pqc.RequireMLKem();
        using ReadScenario scenario = await ReadScenario.CreateAsync(Hybrid);
        scenario.Store.Failure = new OperationCanceledException();
        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();
        byte[] destination = Enumerable.Repeat((byte)0xAA, ReadScenario.Payload.Length).ToArray();

        var act = () => scenario.Cipher().ReadAsync(scenario.Envelope, destination, ReadScenario.Context, cancellation.Token);

        await act.Should().ThrowAsync<OperationCanceledException>();
        destination.Should().OnlyContain(b => b == 0);
    }

    [Theory]
    [MemberData(nameof(Members), MemberType = typeof(Registries))]
    public async Task Read_EnvelopeOverMaximumLength_IsRefusedBeforeAllocation(AgilityAlgorithm id)
    {
        // D5: a 1 MiB payload against a 1 KiB maximum. The refusal comes from the parse, before
        // the key store is asked and before any buffer the size of the payload exists.
        Pqc.RequireMLKem();
        using var bed = new TestBed(maxPayloadSize: 1 << 20);
        byte[] envelope = await bed.WriteAsync(id, new byte[1 << 20]);
        EnvelopeCipher reader = bed.Cipher(id, maxPayloadSize: 1024);

        long before = GC.GetAllocatedBytesForCurrentThread();
        Task<EnvelopePlaintext> read = reader.ReadToArrayAsync(envelope, cancellationToken: Ct);
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        (await read.Invoking(task => task).Should().ThrowAsync<EnvelopeRejectedException>())
            .Which.Reason.Should().Be(EnvelopeRejection.PayloadTooLarge);
        allocated.Should().BeLessThan(64 * 1024, "nothing the size of the payload may be allocated");
        bed.Store.FindCalls.Should().Be(0);
    }

    [Theory]
    [MemberData(nameof(Members), MemberType = typeof(Registries))]
    public async Task A_flipped_byte_in_any_field_makes_the_read_fail(AgilityAlgorithm id)
    {
        // Key-wrapping S3, T2: every header field is bound, and the body is AES-GCM's.
        Pqc.RequireMLKem();
        using ReadScenario scenario = await ReadScenario.CreateAsync(id);
        int keyIdLength = scenario.KeyIdLength;
        var fields = new Dictionary<string, int>
        {
            ["version"] = Layout.Version,
            ["algorithm id (high byte)"] = Layout.AlgorithmId,
            ["algorithm id (low byte)"] = Layout.AlgorithmId + 1,
            ["key id length"] = Layout.KeyIdLength,
            ["key id"] = Layout.KeyId + 2,
            ["payload length"] = Layout.PayloadLength(keyIdLength) + 3,
            ["member header (first byte)"] = Layout.MemberHeader(keyIdLength),
            ["member header (last byte)"] = Layout.Nonce(id, keyIdLength) - 1,
            ["nonce"] = Layout.Nonce(id, keyIdLength) + 5,
            ["ciphertext"] = Layout.Ciphertext(id, keyIdLength),
            ["tag"] = scenario.Envelope.Length - 1,
        };

        foreach ((string field, int offset) in fields)
        {
            byte[] tampered = scenario.Envelope.ToArray();
            tampered[offset] ^= 0x01;
            byte[] destination = new byte[ReadScenario.Payload.Length];

            var act = () => scenario.Cipher().ReadAsync(tampered, destination, ReadScenario.Context, Ct);

            await act.Should().ThrowAsync<CryptographicException>($"a flipped bit in the {field} must not go unnoticed");
            destination.Should().OnlyContain(b => b == 0, $"after a flipped {field}");
        }
    }

    [Fact]
    public async Task The_context_boundary_cannot_shift_into_the_key_id()
    {
        // Key-wrapping T1b: (key id "…02", context "x…") and (key id "…02x", context "…") must
        // give different associated data, even when the key store answers both key ids with the
        // same keys.
        Pqc.RequireMLKem();
        using var bed = new TestBed();
        string keyId = TestBed.KeyId(Hybrid);
        string longer = keyId + "t";
        byte[] envelope = await bed.WriteAsync(Hybrid, ReadScenario.Payload, "tenant-a"u8.ToArray());
        KeyRecord? original = await bed.Store.FindAsync(Encoding.UTF8.GetBytes(keyId), default, Ct);
        bed.Store.Own(original!);
        bed.Store.AddRecord(longer, Hybrid, makeCurrent: false, () => SameKeysUnder(original!, longer));

        byte[] shifted = Shift(envelope, keyId.Length, (byte)'t');

        var act = () => bed.Cipher(Hybrid).ReadToArrayAsync(shifted, "enant-a"u8.ToArray(), Ct);

        (await act.Should().ThrowExactlyAsync<CryptographicException>()).WithMessage(EnvelopeCipher.ReadFailedMessage);
    }

    // The same keys under another key id: a store that maps two ids to one key pair.
    private static KeyRecord SameKeysUnder(KeyRecord original, string keyId)
    {
        ECParameters p256 = original.P256!.ExportParameters(includePrivateParameters: true);
        byte[] seed = original.MLKem!.ExportPrivateSeed();
        return new KeyRecord(Encoding.UTF8.GetBytes(keyId), Hybrid, ECDiffieHellman.Create(p256), MLKem.ImportPrivateSeed(MLKemAlgorithm.MLKem768, seed));
    }

    // Moves the first context byte to the end of the key id: one byte longer key id, same body.
    private static byte[] Shift(byte[] envelope, int keyIdLength, byte moved)
    {
        int keyIdEnd = Layout.KeyId + keyIdLength;
        byte[] shifted = [.. envelope[..keyIdEnd], moved, .. envelope[keyIdEnd..]];
        shifted[Layout.KeyIdLength] = (byte)(keyIdLength + 1);
        return shifted;
    }
}
