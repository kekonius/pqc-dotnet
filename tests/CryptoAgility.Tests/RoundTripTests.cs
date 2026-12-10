using PlatformGate;
using static CryptoAgility.Tests.Registries;

namespace CryptoAgility.Tests;

/// <summary>Round trips, contexts, rotation and retirement (the brief's first acceptance criteria; T5, R2).</summary>
public class RoundTripTests : IDisposable
{
    private static readonly byte[] Payload = "an order: 3 widgets, ship to tenant A"u8.ToArray();
    private readonly TestBed bed = new();

    public void Dispose()
    {
        bed.Dispose();
        GC.SuppressFinalize(this);
    }

    [Theory]
    [MemberData(nameof(Members), MemberType = typeof(Registries))]
    public async Task Every_registered_algorithm_round_trips(AgilityAlgorithm id)
    {
        Pqc.RequireMLKem();
        EnvelopeCipher cipher = bed.Cipher(id);
        byte[] envelope = await cipher.WriteAsync(Payload, cancellationToken: TestContext.Current.CancellationToken);
        byte[] destination = new byte[cipher.GetPayloadLength(envelope)];

        await cipher.ReadAsync(envelope, destination, ReadOnlyMemory<byte>.Empty, TestContext.Current.CancellationToken);

        destination.Should().Equal(Payload);
    }

    [Theory]
    [MemberData(nameof(Members), MemberType = typeof(Registries))]
    public async Task An_empty_payload_round_trips(AgilityAlgorithm id)
    {
        Pqc.RequireMLKem();
        EnvelopeCipher cipher = bed.Cipher(id);
        byte[] envelope = await cipher.WriteAsync(ReadOnlyMemory<byte>.Empty, cancellationToken: TestContext.Current.CancellationToken);

        EnvelopePlaintext read = await cipher.ReadToArrayAsync(envelope, cancellationToken: TestContext.Current.CancellationToken);

        read.Plaintext.Should().BeEmpty();
    }

    [Fact]
    public async Task The_array_overload_returns_the_plaintext_and_the_labels()
    {
        Pqc.RequireMLKem();
        EnvelopeCipher cipher = bed.Cipher(Hybrid);
        byte[] envelope = await cipher.WriteAsync(Payload, cancellationToken: TestContext.Current.CancellationToken);

        EnvelopePlaintext read = await cipher.ReadToArrayAsync(envelope, cancellationToken: TestContext.Current.CancellationToken);

        read.Plaintext.Should().Equal(Payload);
        read.Info.AlgorithmId.Should().Be(Hybrid);
    }

    [Fact]
    public async Task A_hybrid_envelope_round_trips_with_and_without_a_context()
    {
        Pqc.RequireMLKem();
        EnvelopeCipher cipher = bed.Cipher(Hybrid);
        byte[] context = "tenant-a/record-7"u8.ToArray();
        CancellationToken ct = TestContext.Current.CancellationToken;

        byte[] withContext = await cipher.WriteAsync(Payload, context, ct);
        byte[] withoutContext = await cipher.WriteAsync(Payload, cancellationToken: ct);

        (await cipher.ReadToArrayAsync(withContext, context, ct)).Plaintext.Should().Equal(Payload);
        (await cipher.ReadToArrayAsync(withoutContext, cancellationToken: ct)).Plaintext.Should().Equal(Payload);
        (await cipher.ReadToArrayAsync(withoutContext, ReadOnlyMemory<byte>.Empty, ct)).Plaintext
            .Should().Equal(Payload, "no context and an empty context are the same");
    }

    [Fact]
    public async Task A_different_or_missing_context_makes_a_hybrid_read_fail()
    {
        Pqc.RequireMLKem();
        EnvelopeCipher cipher = bed.Cipher(Hybrid);
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] envelope = await cipher.WriteAsync(Payload, "tenant-a/record-7"u8.ToArray(), ct);

        var different = () => cipher.ReadToArrayAsync(envelope, "tenant-a/record-8"u8.ToArray(), ct);
        var missing = () => cipher.ReadToArrayAsync(envelope, cancellationToken: ct);

        (await different.Should().ThrowExactlyAsync<System.Security.Cryptography.CryptographicException>())
            .WithMessage(EnvelopeCipher.ReadFailedMessage);
        (await missing.Should().ThrowExactlyAsync<System.Security.Cryptography.CryptographicException>())
            .WithMessage(EnvelopeCipher.ReadFailedMessage);
    }

    [Fact]
    public async Task Data_written_under_the_old_default_reads_after_rotation()
    {
        // Phase 1: every reader allows the hybrid; phase 2: the default switches to it.
        Pqc.RequireMLKem();
        CancellationToken ct = TestContext.Current.CancellationToken;
        var before = bed.Cipher(Classical, allowed: [Classical]);
        byte[] old = await before.WriteAsync(Payload, cancellationToken: ct);

        var after = bed.Cipher(Hybrid, allowed: [Classical, Hybrid]);
        byte[] fresh = await after.WriteAsync(Payload, cancellationToken: ct);

        EnvelopePlaintext oldRead = await after.ReadToArrayAsync(old, cancellationToken: ct);
        oldRead.Plaintext.Should().Equal(Payload);
        oldRead.Info.AlgorithmId.Should().Be(Classical);
        (await after.ReadToArrayAsync(fresh, cancellationToken: ct)).Info.AlgorithmId.Should().Be(Hybrid);
    }

    [Fact]
    public async Task A_retired_id_is_refused()
    {
        // Phase 5: the classical id leaves the allow-list; an envelope nobody rewrote is refused, by name.
        Pqc.RequireMLKem();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] old = await bed.Cipher(Classical).WriteAsync(Payload, cancellationToken: ct);
        var retired = bed.Cipher(Hybrid, allowed: [Hybrid]);

        var act = () => retired.ReadToArrayAsync(old, cancellationToken: ct);

        (await act.Should().ThrowAsync<AlgorithmNotAllowedException>()).Which.AlgorithmId.Should().Be(Classical);
        bed.Store.FindCalls.Should().Be(0);
    }

    [Fact]
    public async Task An_unknown_id_is_refused()
    {
        Pqc.RequireMLKem();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] envelope = await bed.Cipher(Hybrid).WriteAsync(Payload, cancellationToken: ct);
        ReadScenario.Relabel(envelope, (AgilityAlgorithm)0x0004);

        var act = () => bed.Cipher(Hybrid).ReadToArrayAsync(envelope, cancellationToken: ct);

        (await act.Should().ThrowAsync<AlgorithmNotAllowedException>()).Which.AlgorithmId.Should().Be((AgilityAlgorithm)0x0004);
    }

    [Theory]
    [InlineData(AgilityAlgorithm.EcdhP256MLKem768, AgilityAlgorithm.EcdhP256)]
    [InlineData(AgilityAlgorithm.EcdhP256MLKem768, AgilityAlgorithm.MLKem768)]
    [InlineData(AgilityAlgorithm.EcdhP256, AgilityAlgorithm.EcdhP256MLKem768)]
    [InlineData(AgilityAlgorithm.MLKem768, AgilityAlgorithm.EcdhP256MLKem768)]
    public async Task Read_AlgorithmIdSwappedToOtherAllowedMember_Fails(AgilityAlgorithm writtenAs, AgilityAlgorithm swappedTo)
    {
        // T1: both ids are allowed. Every pair of members has a different fixed overhead, so the
        // swap is refused at the exact-length parse, before the key store is asked. The later
        // layers (the record check S2, the id in the associated data, and each member's own
        // info, pinned by Members_SameSharedSecrets_DeriveDifferentKeys) would refuse it in turn.
        Pqc.RequireMLKem();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] envelope = await bed.Cipher(writtenAs).WriteAsync(Payload, cancellationToken: ct);
        ReadScenario.Relabel(envelope, swappedTo);

        var act = () => bed.Cipher(swappedTo).ReadToArrayAsync(envelope, cancellationToken: ct);

        (await act.Should().ThrowAsync<EnvelopeRejectedException>()).Which.Reason.Should().Be(EnvelopeRejection.Malformed);
        bed.Store.FindCalls.Should().Be(0);
    }

    [Fact]
    public async Task Read_OlderEnvelopeOfSameRecordUnderStillAllowedId_Succeeds()
    {
        // T5 (transferred, documented here): after a record is rewritten under the hybrid, its
        // older classical envelope, put back from a backup, still reads while the classical id
        // is on the allow-list. Same record, same context: nothing fails. The defences are the
        // host's: retire promptly, put a record version in the context, and compare the
        // returned algorithm id with the one the host recorded at migration (R2).
        Pqc.RequireMLKem();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] context = "tenant-a/record-7"u8.ToArray();
        byte[] classical = await bed.Cipher(Classical).WriteAsync("old value"u8.ToArray(), context, ct);
        var rotated = bed.Cipher(Hybrid, allowed: [Classical, Hybrid]);
        _ = await rotated.WriteAsync("new value"u8.ToArray(), context, ct);

        EnvelopePlaintext rolledBack = await rotated.ReadToArrayAsync(classical, context, ct);

        rolledBack.Plaintext.Should().Equal("old value"u8.ToArray());
        rolledBack.Info.AlgorithmId.Should().Be(Classical, "the only signal a host gets is the returned algorithm id");
    }

    [Theory]
    [MemberData(nameof(Members), MemberType = typeof(Registries))]
    public async Task Read_ReturnsAlgorithmIdAndKeyIdOfEnvelope(AgilityAlgorithm id)
    {
        // R2: hosts track rotation progress and spot rollbacks from these.
        Pqc.RequireMLKem();
        using ReadScenario scenario = await ReadScenario.CreateAsync(id);
        byte[] destination = new byte[ReadScenario.Payload.Length];

        EnvelopeInfo info = await scenario.ReadAsync(destination);

        info.AlgorithmId.Should().Be(id);
        info.KeyId.ToArray().Should().Equal(TestBed.KeyIdBytes(id));
    }
}
