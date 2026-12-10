using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using PlatformGate;
using static CryptoAgility.Tests.Registries;

namespace CryptoAgility.Tests;

/// <summary>The write side: the registry default is the only way in, and the key store's answer is checked (T7, T8, E6, D5).</summary>
public class WriteTests
{
    private static readonly byte[] Payload = "a record worth protecting"u8.ToArray();

    [Theory]
    [MemberData(nameof(Members), MemberType = typeof(Registries))]
    public async Task A_write_labels_the_envelope_with_the_default_id_and_the_current_key_id(AgilityAlgorithm algorithm)
    {
        Pqc.RequireMLKem();
        using var store = new InMemoryKeyStore();
        store.Add(algorithm, "key-1");
        var cipher = new EnvelopeCipher(Registry(algorithm), store);

        byte[] envelope = await cipher.WriteAsync(Payload, cancellationToken: TestContext.Current.CancellationToken);

        envelope[0].Should().Be(1, "format version 1");
        BinaryPrimitives.ReadUInt16BigEndian(envelope.AsSpan(1)).Should().Be((ushort)algorithm);
        envelope[3].Should().Be(5);
        Encoding.UTF8.GetString(envelope, 4, 5).Should().Be("key-1");
        BinaryPrimitives.ReadInt32BigEndian(envelope.AsSpan(9)).Should().Be(Payload.Length);
        store.LastAlgorithmAsked.Should().Be(algorithm);
    }

    [Fact]
    public async Task Write_KeyStoreReturnsKeyOfOtherAlgorithm_IsRefused()
    {
        // T8 (★): the store's current key for the hybrid is a classical key. Sealing under it
        // would stamp the hybrid id on an envelope a classical key protects, and nothing would
        // ever fail on either side.
        Pqc.RequireMLKem();
        using var store = new InMemoryKeyStore();
        using var classical = new InMemoryKeyStore();
        classical.Add(Classical, "classical-1");
        store.AddRecord("classical-1", currentFor: Hybrid, makeCurrent: true, () => Lookup(classical, "classical-1"));
        var cipher = new EnvelopeCipher(Registry(Hybrid), store);

        var act = () => cipher.WriteAsync(Payload, cancellationToken: TestContext.Current.CancellationToken);

        (await act.Should().ThrowAsync<EnvelopeRejectedException>())
            .Which.Reason.Should().Be(EnvelopeRejection.KeyAlgorithmMismatch);
    }

    /// <summary>Key material that does not match its record's label, as "label: material".</summary>
    public static TheoryData<string> MismatchedMaterial => new()
    {
        "hybrid: ML-KEM-512",
        "hybrid: P-384",
        "hybrid: no ML-KEM key",
        "classical: P-384",
        "classical: an extra ML-KEM key",
        "PQC-only: ML-KEM-1024",
        "PQC-only: an extra P-256 key",
    };

    [Theory]
    [MemberData(nameof(MismatchedMaterial))]
    public async Task Write_KeyMaterialParameterSetDiffersFromRecordAlgorithmId_IsRefused(string mismatch)
    {
        // T7, T8 (★): the record's label is right, its material is not.
        Pqc.RequireMLKem();
        using var store = new InMemoryKeyStore();
        AgilityAlgorithm label = MismatchedRecords.Label(mismatch);
        store.AddRecord("key-1", currentFor: label, makeCurrent: true, () => MismatchedRecords.Build(mismatch, "key-1"));
        var cipher = new EnvelopeCipher(Registry(label), store);

        var act = () => cipher.WriteAsync(Payload, cancellationToken: TestContext.Current.CancellationToken);

        (await act.Should().ThrowAsync<EnvelopeRejectedException>())
            .Which.Reason.Should().Be(EnvelopeRejection.KeyMaterialMismatch);
    }

    [Fact]
    public async Task Write_PassesContextToCurrentKeyLookup()
    {
        // E6 (★): without the context, a multi-tenant store has one current key for every
        // tenant, and a buggy adapter seals tenant A's data to a key tenant B holds.
        Pqc.RequireMLKem();
        using var store = new InMemoryKeyStore();
        store.Add(Hybrid, "key-1");
        var cipher = new EnvelopeCipher(Registry(Hybrid), store);
        byte[] context = "tenant-a/record-7"u8.ToArray();
        using var cancellation = new CancellationTokenSource();

        await cipher.WriteAsync(Payload, context, cancellation.Token);

        store.LastContext.Should().Equal(context);
        store.LastToken.Should().Be(cancellation.Token);
    }

    [Fact]
    public async Task Write_PayloadOverMaximum_IsRefused()
    {
        // D5: refused before the key store is asked or anything is sealed.
        Pqc.RequireMLKem();
        using var store = new InMemoryKeyStore();
        store.Add(Hybrid, "key-1");
        var cipher = new EnvelopeCipher(Registry(Hybrid, maxPayloadSize: 64), store);

        var atMaximum = () => cipher.WriteAsync(new byte[64], cancellationToken: TestContext.Current.CancellationToken);
        var overMaximum = () => cipher.WriteAsync(new byte[65], cancellationToken: TestContext.Current.CancellationToken);

        await atMaximum.Should().NotThrowAsync();
        (await overMaximum.Should().ThrowAsync<EnvelopeRejectedException>())
            .Which.Reason.Should().Be(EnvelopeRejection.PayloadTooLarge);
        store.GetCurrentCalls.Should().Be(1, "only the write at the maximum reached the key store");
    }

    [Fact]
    public async Task A_write_with_no_current_key_is_refused_as_key_not_available()
    {
        Pqc.RequireMLKem();
        using var store = new InMemoryKeyStore();
        var cipher = new EnvelopeCipher(Registry(Hybrid), store);

        var act = () => cipher.WriteAsync(Payload, cancellationToken: TestContext.Current.CancellationToken);

        await act.Should().ThrowAsync<KeyNotAvailableException>();
    }

    [Fact]
    public async Task A_key_store_failure_on_write_is_key_not_available_without_the_adapter_message()
    {
        Pqc.RequireMLKem();
        using var store = new InMemoryKeyStore { Failure = new InvalidOperationException("connection string Server=vault;Password=hunter2") };
        var cipher = new EnvelopeCipher(Registry(Hybrid), store);

        var act = () => cipher.WriteAsync(Payload, cancellationToken: TestContext.Current.CancellationToken);

        KeyNotAvailableException exception = (await act.Should().ThrowAsync<KeyNotAvailableException>()).Which;
        exception.Message.Should().NotContain("hunter2");
        exception.InnerException.Should().BeSameAs(store.Failure);
    }

    [Fact]
    public async Task Each_write_draws_a_fresh_nonce_and_a_fresh_ephemeral_key()
    {
        Pqc.RequireMLKem();
        using var store = new InMemoryKeyStore();
        store.Add(Hybrid, "key-1");
        var cipher = new EnvelopeCipher(Registry(Hybrid), store);

        byte[] one = await cipher.WriteAsync(Payload, cancellationToken: TestContext.Current.CancellationToken);
        byte[] two = await cipher.WriteAsync(Payload, cancellationToken: TestContext.Current.CancellationToken);

        one.Length.Should().Be(two.Length);
        one.AsSpan(13).SequenceEqual(two.AsSpan(13)).Should().BeFalse();
        CryptographicOperations.FixedTimeEquals(one.AsSpan(0, 13), two.AsSpan(0, 13)).Should().BeTrue("the prefix is the same labels");
    }

    private static KeyRecord Lookup(InMemoryKeyStore store, string keyId) =>
        store.GetCurrentAsync(Classical, default, default).GetAwaiter().GetResult()
        ?? throw new InvalidOperationException($"no record for {keyId}");
}
