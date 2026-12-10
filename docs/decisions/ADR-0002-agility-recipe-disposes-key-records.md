# ADR-0002 · The crypto-agility recipe disposes every key record it receives

- **Status**: Accepted
- **Date**: 2026-12-10
- **Area**: Crypto-agility recipe, key-store port

## Context

The crypto-agility recipe (#15) gets its keys through a port the host implements: `IKeyStore.GetCurrentAsync` for writes and `FindAsync` for reads, each returning a `KeyRecord` that holds BCL key objects (`ECDiffieHellman`, `MLKem`). Someone has to dispose those objects. The threat model (`docs/security/agility-envelope.md`, decision 8) says the recipe does no caching. CLAUDE.md's secret-lifetime rule (in `docs/agents/invariants.md`) wants every key object inside a `using`. The key-wrapping recipe takes the other road: its `RecipientKey` borrows the key objects and never disposes them.

## Options

| Dimension | Recipe disposes each record | Adapter keeps ownership (borrow) |
| --- | --- | --- |
| Key lifetime in memory | Low: one call, then disposed | High: as long as the adapter keeps them |
| Adapter cost per call | Med: a fresh key import each call (the benchmark's figures include it) | Low: reuse cached objects |
| Misuse risk | Med: an adapter that returns a cached object finds it disposed on the next call, and fails loudly | Med: an adapter that creates per call leaks undisposed key objects, silently |
| Fit with "the recipe caches no keys" | High | Low: the cache moves into every adapter |

A multi-tenant host with thousands of tenant keys: under borrowing it either keeps every key object alive or writes its own expiry; under disposal it imports from its vault per call and nothing outlives the operation.

## Decision

The recipe disposes every `KeyRecord` either lookup returns, with a `using`, whether the operation succeeds or fails. `KeyRecord.Dispose` disposes the key objects it holds. Adapters return a fresh record with fresh key objects on every call. The `IKeyStore` remarks and the README's "Your key store" section say so.

## Rationale

The failure modes are not symmetric. A wrongly cached object under disposal throws `ObjectDisposedException` on the next call, which surfaces in the adapter's first test. A forgotten dispose under borrowing leaves private key material in native memory with nothing failing. The invariant baseline prefers the loud failure, and the recipe's "caches no keys" promise stays true end to end.

## Consequences

- Adapters pay a key import per operation; the benchmark's figures include it.
- An adapter that wants a cache must cache the raw material (seed, parameters), not the key objects.
- The two recipes differ on purpose: a `RecipientKey` is built by the caller for its own use, a `KeyRecord` crosses a port into code the adapter does not control.

**Trade-off accepted:** a key import on every write and read, in exchange for key objects that never outlive the operation that used them.

## Related

- `docs/security/agility-envelope.md`, decisions 8 and 10
- `docs/agents/invariants.md`, Secret lifetime
- `src/CryptoAgility/IKeyStore.cs`, `src/CryptoAgility/KeyRecord.cs`
