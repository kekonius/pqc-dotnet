namespace CryptoAgility;

/// <summary>
/// The key-store port: the host's adapter maps a request to a key record. The recipe owns no
/// keys, caches none, and calls this once per write or read.
/// </summary>
/// <remarks>
/// <para>
/// Both methods return null for "not available to you", whether the key is unknown or belongs
/// to another scope, so the two cannot be told apart (threat I3). Both receive the caller's
/// context, read-only, so a multi-tenant adapter can refuse a cross-scope request before any key
/// leaves the store (threats S5, E6). Adapters that need no scope ignore it.
/// </para>
/// <para>
/// The recipe disposes every record it is given, so return a fresh <see cref="KeyRecord"/>
/// with fresh key objects on every call (for example, imported from a stored seed).
/// </para>
/// </remarks>
public interface IKeyStore
{
    /// <summary>The key a write seals to: the current key for this algorithm id and context.</summary>
    Task<KeyRecord?> GetCurrentAsync(AgilityAlgorithm algorithm, ReadOnlyMemory<byte> context, CancellationToken cancellationToken);

    /// <summary>The key a read opens with: the key with this id, if this context may use it.</summary>
    /// <param name="keyId">From the envelope header: attacker-controlled until the read succeeds.</param>
    Task<KeyRecord?> FindAsync(ReadOnlyMemory<byte> keyId, ReadOnlyMemory<byte> context, CancellationToken cancellationToken);
}
