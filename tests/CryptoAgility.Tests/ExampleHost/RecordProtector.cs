using System.Security.Claims;

namespace CryptoAgility.Tests.ExampleHost;

/// <summary>A request as it arrives from a client. Its tenant id is untrusted and never used for scope.</summary>
public sealed record SaveRecordRequest(string RecordId, string? TenantId, byte[] Body);

/// <summary>A read request; the same rule applies to its tenant id.</summary>
public sealed record ReadRecordRequest(string RecordId, string? TenantId);

/// <summary>
/// The host-side service: builds the context from the authenticated principal, never from the
/// request (threat E1), and uses it for writes and reads alike (threat E6).
/// </summary>
public sealed class RecordProtector(EnvelopeCipher cipher)
{
    public const string TenantClaim = "tenant_id";

    public Task<byte[]> ProtectAsync(ClaimsPrincipal user, SaveRecordRequest request, CancellationToken cancellationToken)
    {
        // request.TenantId is deliberately ignored: a user could name any tenant there.
        byte[] context = RecordContext.For(TenantOf(user), request.RecordId);
        return cipher.WriteAsync(request.Body, context, cancellationToken);
    }

    public async Task<byte[]> UnprotectAsync(ClaimsPrincipal user, ReadRecordRequest request, byte[] stored, CancellationToken cancellationToken)
    {
        byte[] context = RecordContext.For(TenantOf(user), request.RecordId);
        EnvelopePlaintext read = await cipher.ReadToArrayAsync(stored, context, cancellationToken);
        return read.Plaintext; // The caller clears it with CryptographicOperations.ZeroMemory when done.
    }

    private static string TenantOf(ClaimsPrincipal user) =>
        user.Identity?.IsAuthenticated == true && user.FindFirst(TenantClaim)?.Value is { Length: > 0 } tenant
            ? tenant
            : throw new UnauthorizedAccessException("The caller has no tenant.");
}
