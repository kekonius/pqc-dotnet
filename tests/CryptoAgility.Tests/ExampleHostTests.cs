using System.Security.Claims;
using System.Text;
using CryptoAgility.Tests.ExampleHost;
using PlatformGate;

namespace CryptoAgility.Tests;

/// <summary>E1 and E6: the compiled example a multi-tenant host copies, and the rule it pins.</summary>
public class ExampleHostTests : IDisposable
{
    private readonly TenantKeyStore keyStore = new();
    private readonly ScopeRecorder recorder;
    private readonly RecordProtector protector;

    public ExampleHostTests()
    {
        Pqc.RequireMLKem();
        keyStore.AddTenant("tenant-a");
        keyStore.AddTenant("tenant-b");
        var registry = new AgilityRegistry(new AgilityRegistryOptions
        {
            DefaultAlgorithm = AgilityAlgorithm.EcdhP256MLKem768,
            AllowedAlgorithms = { AgilityAlgorithm.EcdhP256MLKem768 },
            MaxPayloadSize = 64 * 1024,
        });
        recorder = new ScopeRecorder(keyStore);
        protector = new RecordProtector(new EnvelopeCipher(registry, recorder));
    }

    public void Dispose()
    {
        keyStore.Dispose();
        GC.SuppressFinalize(this);
    }

    [Fact]
    public async Task ExampleHost_ScopeInContextComesFromPrincipal_RequestSuppliedScopeIgnored()
    {
        // E1: alice belongs to tenant A and asks to save into tenant B. The request's tenant is
        // ignored: the record is sealed under tenant A's key and bound to tenant A's scope.
        CancellationToken ct = TestContext.Current.CancellationToken;
        ClaimsPrincipal alice = User("alice", "tenant-a");
        ClaimsPrincipal bob = User("bob", "tenant-b");
        byte[] body = "alice's invoice"u8.ToArray();

        byte[] stored = await protector.ProtectAsync(alice, new SaveRecordRequest("invoice-7", "tenant-b", body), ct);

        recorder.LastScopeAsked.Should().Be("tenant-a");
        (await protector.UnprotectAsync(alice, new ReadRecordRequest("invoice-7", "tenant-b"), stored, ct)).Should().Equal(body);

        // Bob, in tenant B, naming tenant A in his request, gets nothing: the adapter refuses
        // tenant A's key id for tenant B's scope before any key leaves the store (S5).
        var bobReads = () => protector.UnprotectAsync(bob, new ReadRecordRequest("invoice-7", "tenant-a"), stored, ct);
        await bobReads.Should().ThrowAsync<KeyNotAvailableException>();
        recorder.LastScopeAsked.Should().Be("tenant-b");
    }

    [Fact]
    public async Task A_record_moved_to_another_record_id_does_not_read()
    {
        // The record id is in the context too, so an envelope copied onto another record fails.
        CancellationToken ct = TestContext.Current.CancellationToken;
        ClaimsPrincipal alice = User("alice", "tenant-a");
        byte[] stored = await protector.ProtectAsync(alice, new SaveRecordRequest("invoice-7", null, "x"u8.ToArray()), ct);

        var act = () => protector.UnprotectAsync(alice, new ReadRecordRequest("invoice-8", null), stored, ct);

        await act.Should().ThrowAsync<System.Security.Cryptography.CryptographicException>();
    }

    [Fact]
    public async Task A_principal_without_a_tenant_claim_is_refused_before_the_recipe_runs()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        var anonymous = new ClaimsPrincipal(new ClaimsIdentity());

        var act = () => protector.ProtectAsync(anonymous, new SaveRecordRequest("invoice-7", "tenant-a", [1]), ct);

        await act.Should().ThrowAsync<UnauthorizedAccessException>();
        recorder.LastScopeAsked.Should().BeNull();
    }

    [Fact]
    public void The_context_puts_the_scope_first_and_cannot_be_confused_by_a_slash_in_the_record_id()
    {
        byte[] context = RecordContext.For("tenant-a", "invoices/7");

        Encoding.UTF8.GetString(context).Should().Be("tenant-a/invoices/7");
        RecordContext.ScopeOf(context).Should().Be("tenant-a");
    }

    private static ClaimsPrincipal User(string name, string tenant) =>
        new(new ClaimsIdentity([new Claim(ClaimTypes.Name, name), new Claim(RecordProtector.TenantClaim, tenant)], authenticationType: "test"));

    /// <summary>Test-side instrumentation: records the scope each lookup was made for, then delegates.</summary>
    private sealed class ScopeRecorder(IKeyStore inner) : IKeyStore
    {
        public string? LastScopeAsked { get; private set; }

        public Task<KeyRecord?> GetCurrentAsync(AgilityAlgorithm algorithm, ReadOnlyMemory<byte> context, CancellationToken cancellationToken)
        {
            LastScopeAsked = RecordContext.ScopeOf(context.Span);
            return inner.GetCurrentAsync(algorithm, context, cancellationToken);
        }

        public Task<KeyRecord?> FindAsync(ReadOnlyMemory<byte> keyId, ReadOnlyMemory<byte> context, CancellationToken cancellationToken)
        {
            LastScopeAsked = RecordContext.ScopeOf(context.Span);
            return inner.FindAsync(keyId, context, cancellationToken);
        }
    }
}
