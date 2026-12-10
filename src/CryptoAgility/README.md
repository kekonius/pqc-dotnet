# Crypto agility: a versioned envelope and an immutable registry

This recipe stores an **algorithm id** with every output, so a system can **rotate** from classical to hybrid to PQC-only without changing its stored format. A write seals a payload into an **envelope** under the registry's default algorithm id. A read accepts only the ids on the registry's **allow-list**: it never falls back to a weaker one and never guesses an id from a length. Keys come from your key store, through a small port that knows the caller's scope.

This code is educational and unaudited. Read it, test it and own it before you rely on it.

```csharp
// Once, at startup: build the registry from configuration, never from request input.
var registry = new AgilityRegistry(new AgilityRegistryOptions
{
    DefaultAlgorithm = AgilityAlgorithm.EcdhP256MLKem768,               // hybrid
    AllowedAlgorithms = { AgilityAlgorithm.EcdhP256, AgilityAlgorithm.EcdhP256MLKem768 },
    MaxPayloadSize = 64 * 1024,
});
Console.WriteLine(registry.Describe());                                 // to your log: public data and a digest
var cipher = new EnvelopeCipher(registry, keyStore);                    // keyStore: your IKeyStore adapter

// Write: the scope part of the context comes from the authenticated principal.
byte[] context = Encoding.UTF8.GetBytes($"{tenantIdFromClaims}/{recordId}");
byte[] stored = await cipher.WriteAsync(payload, context, ct);

// Read into a buffer you clear; the result says which algorithm and key protected it.
byte[] plaintext = new byte[cipher.GetPayloadLength(stored)];
try
{
    EnvelopeInfo info = await cipher.ReadAsync(stored, plaintext, context, ct);
    // ... use the plaintext; info.AlgorithmId tells you whether this record still needs rewriting ...
}
finally
{
    CryptographicOperations.ZeroMemory(plaintext);
}
```

## What it protects against

- **Harvest now, decrypt later, from the moment you rotate.** Envelopes written under the hybrid id stay sealed against a future quantum computer, because the ML-KEM-768 half holds when P-256 falls. They also stay sealed if ML-KEM-768 turns out to be weak, because the P-256 half holds. Envelopes written *before* you rotate are not protected by rotating: see [What it leaves out](#what-it-leaves-out).
- **Silent downgrades.** A write has no algorithm parameter: the registry default is the only way in. A read refuses any id that is not on the allow-list, by name (`AlgorithmNotAllowedException`), before the key store is asked. The registry is built once and cannot change afterwards. Its constructor refuses an empty allow-list, a default that is not on it, and an id this host does not support. There is no degraded classical-only mode.
- **The wrong key from the key store.** A read refuses a record whose key id is not the envelope's (S3), whose algorithm id is not the envelope's (S2), or whose key material is a different curve or ML-KEM parameter set from what its id says (T7). A write refuses a current key labelled with another id or holding other material (T8, T7). Without these checks, an envelope labelled hybrid could be sealed under a classical key with nothing failing on either side.
- **Cross-scope reads, when the adapter checks scope.** Both key-store calls receive the caller's context. An adapter can refuse another tenant's key id before any key leaves the store (S5), and pick the current key per tenant on write (E6). The compiled example below shows it.
- **Tampering with any byte.** Every header field is AES-GCM associated data: format version, algorithm id, key id, payload length and member header. The nonce, ciphertext and tag are checked by AES-GCM. Each member's key derivation is domain-separated by its own `info` (T1), so an envelope relabelled with another member's id cannot open under the writer's key. Relabelling also fails the exact-length parse first.
- **Moving an envelope to another record or scope**, when the context names them. The context is bound into the associated data, never stored.
- **Malformed and oversized input.** The parse reads the format version first and refuses an unknown one before reading anything else. Then it checks the algorithm id against the allow-list, the key id, and the payload length against the maximum. Then the exact total length: no truncation, no trailing bytes. Last comes the member header. An ephemeral P-256 point is validated explicitly (`0x04`, 65 bytes, on the curve) before it meets a private key, for the classical and the hybrid member. An envelope longer than the maximum plus its overhead is refused before anything is allocated for it.
- **Error oracles.** Refusals on public data or on the key store's record are distinct (`EnvelopeRejectedException.Reason`, `AlgorithmNotAllowedException`, `KeyNotAvailableException`). "Unknown key id", "another scope's key id" and "the adapter threw" are one `KeyNotAvailableException`, with one message. Every failure after key agreement starts is a plain `CryptographicException` with one fixed message, in every member. A failed read leaves the destination zeroed.

### Members and algorithm ids

The algorithm id is two bytes, big-endian, in the header of every envelope. A new algorithm, parameter set, combiner layout or size gets a new code, and codes are never reused.

| Code | Name | Key exchange | Classical protection | Quantum protection |
| ---- | ---- | ------------ | -------------------- | ------------------ |
| `0x0001` | `EcdhP256` (classical) | Ephemeral-static ECDH on P-256 | Yes | **No** |
| `0x0002` | `EcdhP256MLKem768` (hybrid, the default) | ECDH P-256 and ML-KEM-768 | Yes | Yes |
| `0x0003` | `MLKem768` (PQC-only, a separately named option) | ML-KEM-768 | Rests on ML-KEM-768 alone | Yes |

All three derive an AES-256-GCM key with one HKDF-SHA-256 call (no salt, 32-byte output), seal with a fresh 12-byte nonce from `RandomNumberGenerator`, and use a 16-byte tag. They encrypt the payload directly: there is no separate data key. The HKDF input binds each member's public values, in the hybrid order minus what the member does not have:

| Member | HKDF input, in this order, with nothing between | `info` (UTF-8) |
| ------ | ------------------------------------------------ | -------------- |
| Classical | ECDH secret (32) ‖ ephemeral P-256 point (65) ‖ recipient P-256 point (65) | `pqc-dotnet/agility ECDH-P256` |
| Hybrid | ECDH secret (32) ‖ ML-KEM secret (32) ‖ ephemeral point (65) ‖ recipient point (65) ‖ ML-KEM ciphertext (1088) | `pqc-dotnet/agility ECDH-P256 ML-KEM-768` |
| PQC-only | ML-KEM secret (32) ‖ ML-KEM ciphertext (1088) | `pqc-dotnet/agility ML-KEM-768` |

The points are in the input on purpose. A negated ephemeral point (same X, opposite Y) is also on the curve, and it gives the *same* raw ECDH secret. The classical member has no ML-KEM secret to fall back on. Inside this recipe the associated data would catch the swap anyway, but the derivation is the part people copy on its own. The reasons are in [ADR-0001](../../docs/decisions/ADR-0001-key-wrapping-hybrid-uses-p256.md) and the [threat model](../../docs/security/agility-envelope.md).

**Deliberate duplication.** The hybrid member is the [key-wrapping recipe](../KeyWrapping/README.md)'s combiner, composed inline with the same input order and `info` layout under this recipe's name, not referenced. That way each recipe can be lifted on its own. Both recipes' combiner tests run the same fixed-input vector (`tests/CryptoAgility.Tests/Support/CombinerVector.cs` copies the key-wrapping literals) against BCL `HKDF` called directly, so the two compositions cannot drift apart. Their output bytes differ by design: the recipe name in `info` is domain separation. The P-256 point validation is copied the same way.

### Byte form (format version 1)

```
version (1) ‖ algorithm id (2, big-endian) ‖ key id length (1) ‖ key id (0..255)
‖ payload length (4, big-endian) ‖ member header ‖ nonce (12) ‖ ciphertext (payload length) ‖ tag (16)
```

The member header is the ephemeral P-256 point (65) for the classical member, the point and the ML-KEM-768 ciphertext (65 + 1088) for the hybrid, and the ML-KEM-768 ciphertext (1088) for PQC-only. The header is everything up to the nonce. The associated data is the header, then the context length as a 4-byte big-endian number, then the context.

### Envelope overhead

An envelope is **the member's fixed overhead + the key id + the payload**. Check your column limits against this table before you switch the default (D4): a hybrid envelope is about 1.1 KB larger than a classical one, and a column sized for classical envelopes can reject or truncate after the cutover. `ParseTests.Members_EnvelopeOverhead_MatchesDocumentedTable` reads this table and checks it against real envelopes.

| Code | Member | Member header | Fixed overhead (bytes) |
| ---- | ------ | ------------: | ---------------------: |
| `0x0001` | Classical | 65 | 101 |
| `0x0002` | Hybrid | 1153 | 1189 |
| `0x0003` | PQC-only | 1088 | 1124 |

## What it needs

- **Linux**: OpenSSL 3.5 or newer. The default .NET container tags (`sdk:10.0`, `aspnet:10.0`) are Ubuntu 24.04 with OpenSSL 3.0, where ML-KEM is unsupported; use the `10.0-alpine` tags.
- **Windows**: Windows 11 24H2 or later, or Windows Server 2025, patched to November 2025 or later.
- **macOS**: unsupported in .NET 10. Run it in Docker.
- **API**: .NET 10, `System.Security.Cryptography` only. No packages.

The registry constructor checks every allow-listed id against this host. When one is unsupported, it throws `PlatformNotSupportedException` naming the id and these requirements, and that happens at startup, not on the first read. That means a host without ML-KEM cannot read even its classical envelopes while the hybrid is on its allow-list. This is intended: fail fast, never a degraded mode. Run `pqc-doctor` (`dotnet run --project src/PqcDoctor -- --require MLKem`) in deployment and readiness checks, before traffic arrives (D2).

CI runs the tests with `PQC_REQUIRED=1` on Alpine (OpenSSL 3.5) and on the hosted Windows Server 2025 runner.

## How to run it

```sh
# Linux or macOS, in the Alpine SDK image (OpenSSL 3.5); PQC_REQUIRED=1 turns a skipped PQC test into a failure
docker run --rm -e PQC_REQUIRED=1 -v "$PWD":/repo -w /repo mcr.microsoft.com/dotnet/sdk:10.0-alpine \
  dotnet test --project tests/CryptoAgility.Tests
```

```powershell
# Windows
$env:PQC_REQUIRED = '1'; dotnet test --project tests/CryptoAgility.Tests
```

Each control has a test that fails when the control is removed. The test names carry the threat ids from the [threat model](../../docs/security/agility-envelope.md). Benchmark figures, with the machine that produced them, are in [`benchmarks/CryptoAgility.Benchmarks/RESULTS.md`](../../benchmarks/CryptoAgility.Benchmarks/RESULTS.md): on a throttled laptop, a median of about 0.28 ms to write and 0.33 ms to read a classical envelope, 0.46 ms and 0.50 ms for the hybrid, and 0.18 ms and 0.20 ms for PQC-only, each including one key import.

### Your key store

Implement `IKeyStore`:

- `GetCurrentAsync(algorithm, context, ct)`: the key a write seals to.
- `FindAsync(keyId, context, ct)`: the key a read opens with.

Return null for "not available to you", whether the key is unknown or belongs to another scope. The recipe **disposes every `KeyRecord` it receives**, so return a fresh record with fresh key objects on every call, for example imported from a stored seed. A write needs the public halves and a read the private halves. Material by id: P-256 only for `0x0001`; P-256 and ML-KEM-768 for `0x0002`; ML-KEM-768 only for `0x0003`.

The compiled example in `tests/CryptoAgility.Tests/ExampleHost/` is a multi-tenant adapter with a scope check, and a service that builds the context from the principal. Its scope check:

```csharp
public Task<KeyRecord?> FindAsync(ReadOnlyMemory<byte> keyId, ReadOnlyMemory<byte> context, CancellationToken cancellationToken)
{
    string scope = RecordContext.ScopeOf(context.Span);
    string id = Convert.ToHexStringLower(keyId.Span);

    // The scope check: another tenant's key id is "not available", exactly like an unknown one.
    KeyRecord? record = byKeyId.TryGetValue(id, out TenantKey? key) && key.TenantId == scope ? key.ToRecord(id) : null;
    return Task.FromResult(record);
}
```

and the service that feeds it:

```csharp
public Task<byte[]> ProtectAsync(ClaimsPrincipal user, SaveRecordRequest request, CancellationToken cancellationToken)
{
    // request.TenantId is deliberately ignored: a user could name any tenant there.
    byte[] context = RecordContext.For(TenantOf(user), request.RecordId);
    return cipher.WriteAsync(request.Body, context, cancellationToken);
}
```

### Rotating

Rotation runs in numbered phases. Confirm each phase on **every** instance before starting the next, by comparing the `Describe()` digests in your logs (D1, D6). In a rolling deploy, instances run different registries at once. A writer whose default moves to the hybrid before every reader allows it produces records the other readers refuse until the deploy completes. The same goes for a reader whose maximum payload size is smaller than a writer's.

1. **Add** the new id to every allow-list. The default stays.
2. **Switch** the default to the new id. New writes use it; old envelopes still read.
3. **Rewrite** every record: read it, write it again. The recipe does not do this for you.
4. **Inventory**: confirm no record remains under the old id. `ReadAsync` returns each envelope's algorithm id, so a scan can count them.
5. **Retire** the old id: remove it from every allow-list. An envelope nobody rewrote now fails with `AlgorithmNotAllowedException` naming its id, which is diagnosable, unlike tampering.

Log `registry.Describe()` at startup and on every swap (R1). It carries the format version, the default, the allow-list, the maximum payload size and a SHA-256 digest of them, the same whatever order the allow-list was configured in. It contains no key ids and no key material.

To swap without a restart, build a new `AgilityRegistry` and a new `EnvelopeCipher` from the new configuration and replace your own reference atomically. The recipe holds no mutable registry, and every operation uses the one instance it started with.

## What is experimental

Nothing. The recipe uses stable .NET 10 API only (`MLKem`, `ECDiffieHellman`, `HKDF`, `AesGcm`, `SHA256`). Its project does not opt in to `SYSLIB5006`, so the fact that it builds proves it. Keys travel in their raw forms. PKCS#8, SubjectPublicKeyInfo and PEM for ML-KEM are experimental in .NET 10 and are not used.

## What it leaves out

These are the caller's job. Each one names its threat id from the [threat model](../../docs/security/agility-envelope.md).

- **Writing is not authentication** (S1, R3, E2). Anyone with a recipient's public key can write an envelope that reads fine. A successful read grants nothing: never store authorization data (roles, permissions, prices) in an envelope and trust it on read. If you need to know who wrote it, sign it (planned as a separate recipe, #18).
- **The scope part of the context comes from the authenticated principal, never from request input**, for writes and reads alike (E1, E6). The recipe trusts the context it is given, and a scope-aware adapter uses it to pick keys. A tenant id taken from a query string or a body hands that user another tenant's key. The compiled example above shows the rule, and `ExampleHost_ScopeInContextComesFromPrincipal_RequestSuppliedScopeIgnored` pins it.
- **Registries are built only from configuration**, never from request or tenant input (S4). Whoever builds a registry decides which ids every read trusts.
- **The key-store adapter is trusted to return the right key** (S3, I3, D3). The recipe checks a record's key id, algorithm id and material, but it cannot detect a correctly labelled record holding the wrong key. Lookup timing, caching (negative lookups included) and rate limiting are the adapter's. An attacker who can write storage can fill envelopes with random key ids so every read misses the cache; the recipe makes no claim about that load. It passes your `CancellationToken` through and caches nothing.
- **Rollback during rotation** (T5, R2). After a record is rewritten under the hybrid, its older classical envelope, put back from a backup, a log or a replica, still reads while the classical id is on the allow-list. Same record, same context: nothing fails. Retire promptly after rewriting. Put a record version in the context where rollback matters. Remember which records you migrated, and compare the algorithm id `ReadAsync` returns with it. `Read_OlderEnvelopeOfSameRecordUnderStillAllowedId_Succeeds` documents the behaviour.
- **Rotation protects future captures only** (I6). Rewriting a record under the hybrid protects the new envelope. Every classical copy that already exists (backups, logs, replicas, anything already harvested) stays readable by a future quantum attacker, permanently. Expire or re-encrypt your backups too.
- **The migration state is visible** (I1) to anyone who can read storage: the algorithm id is in clear, because a reader must know the member before it can decrypt. So are key ids, which link every envelope written for the same key; put no personal data in them.
- **Envelope length reveals plaintext length** (I5), exactly: AES-GCM adds no padding. If lengths matter, pad before `WriteAsync`.
- **Do not pass exception details to untrusted clients** (I2). The allow-list is not secret, but `AlgorithmNotAllowedException` names ids, and `EnvelopeRejectedException` says which check refused.
- **The maximum payload size** (D5) prevents the plaintext buffer and its copies. It does not prevent the caller's own envelope buffer, which already exists when `ReadAsync` is called: bound what you read from storage. There is no `Stream` overload.
- **Re-encryption, a key-management service, a production adapter.** The recipe gives the port, an in-memory example and the rotation phases, nothing more.
- **Logging** (key-wrapping R3). The recipe logs nothing and takes no logging dependency. Exception messages carry public header data and the failure kind only. `KeyNotAvailableException` keeps an adapter's own exception as `InnerException`, for trusted-side logs; that inner message is the adapter's and may say more than you want a client to see.
- **Memory** (key-wrapping I3). The recipe clears every buffer it owns that held a secret (shared secrets, combiner input, derived key) in a `finally`. It disposes every key object it creates and every `KeyRecord` it receives. A managed runtime can still leave copies (GC relocation, swap, crash dumps), and how the BCL key objects clean up their native memory depends on the platform. `ReadToArrayAsync` returns an array you must clear; prefer `ReadAsync` with your own buffer.
- **Thread safety.** `AgilityRegistry` and `EnvelopeCipher` hold only readonly state. This README makes no claim about your `IKeyStore` under concurrent calls.
- **Format version 2.** A format-version downgrade is accepted as a risk until a second version exists (T3); the [threat model](../../docs/security/agility-envelope.md#open-at-format-version-2) explains what that version must decide.
