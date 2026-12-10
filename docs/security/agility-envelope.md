# Threat model: crypto-agility envelope

- **Flow**: writing and reading an envelope through the registry, including rotation and retired algorithm ids
- **Recipe**: crypto-agility envelope and registry, #15 (classical, hybrid and PQC-only members; AES-256-GCM; key lookup through a key-store port)
- **Method**: STRIDE, one letter at a time
- **Date**: 2026-12-10

Threat IDs (S1, T5, …) are stable: tests, READMEs and tickets may cite them. They are local to this model; a threat from the key-wrapping model is cited as "key-wrapping S1".

## Scope

The primitive under the hybrid member is modelled in [key-wrapping.md](key-wrapping.md): the combiner, the context binding, parse hardening, the error oracle, secret lifetime and point validation. This model takes those threats and their controls as given (see [Inherited from key wrapping](#inherited-from-key-wrapping)) and covers only what the registry adds: configuration, choosing an algorithm, rotation, retirement and the key-store port.

## The flow

```
  CONFIGURATION (TB1)                                  KEY STORE (TB3, host's adapter)
  default id, allow-list,                              GetCurrentAsync(alg id, context, ct)
  maximum payload size                                 FindAsync(key id, context, ct)
        │ built once, immutable                                 ▲        ▲
        ▼                                                       │        │
  ┌───────────────────────────────┐   current key record        │        │
  │ WRITER                        │ ────────────────────────────┘        │
  │ Write(plaintext, context?)    │                                      │
  │ registry default → key record │   envelope                           │
  │ → checks → member seals       │ ──────────┐                          │
  └───────────────────────────────┘           ▼                          │
                                  ┌─────────────────────────┐            │
                                  │ STORAGE (TB2)           │            │
                                  │ version | alg id |      │            │
                                  │ key id | member header |│            │
                                  │ nonce | ct | tag        │            │
                                  └─────────────────────────┘            │
                                              │ untrusted bytes          │
                                              ▼                          │
  ┌──────────────────────────────────────────────────────────────┐       │
  │ READER  Read(envelope, context?)                              │       │
  │ parse → version → alg id on allow-list? → key lookup ─────────┼───────┘
  │ → record key id and alg id match? → material matches id?     │
  │ → member opens → plaintext, alg id, key id                   │
  └──────────────────────────────────────────────────────────────┘
        ▲ TB4: platform crypto (OpenSSL 3.5+, CNG) answers IsSupported
```

**Actors**

| Actor | Holds | Trusted for |
|---|---|---|
| **Writer** (host code calling `Write`) | The plaintext and an optional context (a record or scope id) | Choosing the plaintext and context. It does **not** choose the algorithm or the key |
| **Reader** (host code calling `Read`) | The envelope bytes and the context it expects | Supplying the right context |
| **Operator** | The configuration: default algorithm id, allow-list, maximum payload size | Rotation and retirement |
| **Storage attacker** | Read and write access to envelopes at rest; includes a future quantum-capable attacker recording them today | Nothing |
| **Key-store adapter** (host code behind the recipe's port) | Maps a key id, or an algorithm id plus context, to a key record | Returning the right key for the request |
| **Platform crypto** (OpenSSL 3.5 or newer, CNG) | The primitives and `IsSupported` | Correct primitives (key-wrapping A3) |

**Data stores**: configuration, the key store, envelope storage.

**Trust boundaries**

- **TB1, configuration → registry.** The registry is built from configuration, once. Whoever edits configuration, or builds a registry, is the operator: they decide which ids a reader trusts.
- **TB2, storage → reader.** Envelope bytes are attacker-controlled until the AEAD tag verifies.
- **TB3, registry ↔ key-store port.** Key material crosses into the recipe from adapter code the recipe does not own.
- **TB4, recipe → platform.** Whether an algorithm is supported is decided outside .NET.

**Scopes**: the recipe has no tenants. A multi-tenant host gets isolation through two things only: the context (bound into the AAD, and passed to the key-store port) and the key-store adapter's scope check. Each tenant's scope is a boundary the recipe sees only as context bytes.

**Assets**

| Asset | Where | Lifetime |
|---|---|---|
| Plaintext payload | Writer input, reader output | Caller's after the call returns |
| Recipient private keys (per member) | Key store, then the reader during one read | Out of scope (storage); the recipe holds a record for one call |
| Configuration (default, allow-list, maximum) | Configuration source, then the registry | Until the registry is replaced |
| Shared secrets and derived keys | Inside a member, during one operation | Key-wrapping's **Secret lifetime** rules |
| The record of which records are migrated | Host (for example a column holding the last written algorithm id) | Host's |

**Assumptions**

- **A1**: the key-store adapter returns, for a well-formed request, the key the host means. The recipe checks the record's labels and key material; it cannot detect a correctly labelled wrong key (S3).
- **A2**: configuration and the code that builds a registry are privileged; neither takes request or tenant input (S4).
- **A3**: the platform primitives are correct and constant-time (key-wrapping A3).
- **A4**: the scope part of the context comes from the authenticated principal, never from request input (E1).

## Design decisions this model adds to #15

1. **Three members that differ only in key exchange.** Classical: ephemeral-static ECDH P-256 → HKDF-SHA-256 → AES-256-GCM. Hybrid: ECDH P-256 + ML-KEM-768 with #14's combiner. PQC-only (a separately named option): ML-KEM-768. The envelope encrypts the payload directly, HPKE single-shot style; there is no data key.
2. **Algorithm id is a fixed-width `ushort` code**, 2 bytes big-endian like the context length prefix. The README holds the table of codes and names. (I7)
3. **Each member's HKDF `info` names its own algorithm set** (P-256; P-256 + ML-KEM-768; ML-KEM-768), in #14's layout, so the shared combiner vector still holds. A new parameter set gets a new name and a new code. (T1)
4. **Each member parses its own header with exact lengths**; there is no shared lenient parser. (T2) *Amended by [ADR-0003](../decisions/ADR-0003-agility-envelope-carries-payload-length.md):* the header also carries a 4-byte big-endian payload length after the key id, so the total length is exact and trailing bytes are refused before any key agreement.
5. **Registry is immutable.** Built once from configuration, with defensive copies into frozen collections; rotation builds a new registry (restart or an atomic swap of the host's reference). The recipe exposes no mutable holder. A read or a write uses one registry instance throughout. (T4, T6)
6. **Construction fails** unless the default is on the allow-list, the allow-list is non-empty, and every allow-listed id is supported on this platform. Retired ids are not checked. No degraded classical-only mode. (S4, D2)
7. **`Write` has no algorithm id parameter.** The registry default is the only way in; tests that need another algorithm build a registry with that default. (T8)
8. **Key-store port** (names indicative):
   - `Task<KeyRecord?> GetCurrentAsync(algorithmId, context, cancellationToken)` for writes (E6);
   - `Task<KeyRecord?> FindAsync(keyId, context, cancellationToken)` for reads (S5, I3).

   The context is passed read-only, so an adapter can refuse a cross-scope request; adapters that need no scope ignore it. A record carries its key id, its algorithm id and the key material. Null means "not available to you". The recipe does no caching, and disposes every record it receives ([ADR-0002](../decisions/ADR-0002-agility-recipe-disposes-key-records.md)).
9. **Order of checks on read**: parse (format version, algorithm id, key id, member header, exact lengths, length within the maximum) → algorithm id on the allow-list → `FindAsync` → record key id equals the envelope's (S3) → record algorithm id equals the **envelope's**, never the registry default (S2) → key material matches the algorithm id (curve, `MLKemAlgorithm`) (T7) → member opens. A not-allowed id never reaches the key store. As built, the allow-list check runs inside the parse, right after the algorithm id is read, because the id chooses which member parses the rest; nothing about the member is read for an id that is not allowed.
10. **The same record checks on write**: record algorithm id equals the default, key material matches it. (T8, T7)
11. **Two error groups**, extending key-wrapping I1:
    - "algorithm id not allowed" is a distinct exception naming the id as bounded hex (R4, I7);
    - "key not available" is one exception for null, cross-scope and adapter failure. An adapter exception is wrapped without its message in the text; it stays attached as the inner exception for trusted-side logging (I3);
    - every failure after key agreement shares one identical exception (key-wrapping I1), across all members.
12. **`Read` returns the envelope's algorithm id and key id (R2), and writes the plaintext into a caller-provided buffer.** `Span<byte>` cannot be a parameter of an async method, so `Write` and `Read` take `ReadOnlyMemory<byte>` inputs, and `Read` writes into a `Memory<byte>` destination of exactly the payload length; a destination of another length is refused. On any failure the recipe zeroes the destination (key-wrapping I1a). A convenience overload returning `byte[]` documents that the caller must zero it. The caller learns the length from `GetPayloadLength(envelope)`, which is synchronous and runs the same parse path as `Read` (format version, algorithm id on the allow-list, member header, exact lengths, maximum), so the two can never disagree. A not-allowed id throws the same distinct exception as `Read` (R4). It does no key lookup and no crypto.
13. **`Describe()`** returns public data only: format version, default id, allow-list, maximum payload size, and a stable digest of those, independent of allow-list order. No key ids, no key material. (R1, I4, D6)
14. **Maximum payload size**, set at construction. `Write` refuses a larger payload; `Read` refuses an envelope longer than the maximum plus the member's overhead before allocating the plaintext buffer or any copy. (D5)
15. **Compiled example host** in the tests project: a multi-tenant adapter and a host-side service that builds the context from a `ClaimsPrincipal`. The README quotes it. (E1)
16. **Every member binds its public values in its HKDF input**, in the hybrid order minus what the member does not have (key-wrapping I4a):
    - classical: ECDH shared secret, ephemeral P-256 public key, recipient P-256 public key;
    - PQC-only: ML-KEM shared secret, ML-KEM ciphertext;
    - hybrid: unchanged, as in the ADR-0001 amendment.

    The classical member has no ML-KEM secret to fall back on, so a negated ephemeral point would otherwise derive the identical key; inside the recipe the AAD catches it, but the derivation is the part readers lift.

## Threats

### S: Spoofing

- **S1. Anyone with a recipient's public key can write a valid envelope**, under any allow-listed algorithm. Inherited from key-wrapping S1. **Accept**, with the same README wording; origin needs a signature (#18).
- **S2. Key confusion.** An envelope claims the hybrid id but names a key id that belongs to a classical key, hoping the reader uses the weaker key. **Mitigate** with decision 9: the record's algorithm id must equal the envelope's, and the allow-list check runs before the key store is called, so the key store is not an oracle for retired ids.
- **S3. The key-store adapter returns the wrong key for an id.** **Mitigate** the cheap part: the record carries its key id, and a mismatch with the envelope's is refused before decryption. This catches an adapter that returns the default, the current or a cached record. **Transfer** the residual, a well-formed and correctly labelled record holding the wrong key, to the host (A1).
- **S4. Operator impersonated.** Someone edits configuration, or a code path builds a registry from request or tenant input, and adds a retired id back or sets a weak default. **Transfer** (A2): configuration is privileged, as in key-wrapping E3. With an immutable registry, whoever builds the replacement for a swap is the operator; the README says registries are built only from configuration. Construction checks (decision 6) refuse an inconsistent configuration.
- **S5. An envelope names another scope's key id.** In a multi-tenant host with one key store, an envelope in tenant A's storage names tenant B's key id. The algorithm check does not stop it, and even when the scope is in the context, the reader would use B's private key on attacker input before the tag fails. **Mitigate** with decision 8: `FindAsync` receives the context, so an adapter can refuse the cross-scope id before any key leaves the store. **Transfer** the scope check itself to the adapter; the compiled example shows it.

### T: Tampering

- **T1. Algorithm id swapped to another allowed member.** The S2 check refuses it first, since the record's algorithm no longer matches. The id is in the AAD, so the tag fails as well. Each member's `info` names its own algorithm set (decision 3), so even byte-identical inputs give different keys under two members. **Mitigate.**
- **T2. Member headers have different shapes.** A header built for one member is parsed under another. **Mitigate** with decision 4: it fails exact-length checks before any crypto.
- **T3. Format version downgrade.** Unknown versions are refused and the version is in the AAD. A downgrade to an older format becomes possible only once version 2 exists. **Accept until format version 2.** See [Open at format version 2](#open-at-format-version-2).
- **T4. One operation mixes two registries** (one registry's default with another's allow-list) during a swap. **Mitigate** by design (decision 5): an operation holds one immutable instance, and the host swaps a reference. Architecture tests check the registry has no mutable state and the recipe exposes no mutable holder.
- **T5. Rollback during rotation.** After a record is rewritten under hybrid, an attacker with storage write access puts back its older classical envelope from a backup, log or replica. The context matches (same record) and the classical id is still on the allow-list during the rotation window, so it reads fine: a downgrade that breaks nothing. Old copies always exist (I6). **Transfer**, in the README: rollback stays possible until the classical id is retired, so retire promptly after rewriting; include a record version in the context where rollback matters; and detect it through R2, which needs the host to remember which records it has migrated. A test documents the behaviour. **One of the two top findings of this model**: it is the downgrade the registry introduces.
- **T6. The allow-list is mutated after construction.** If the registry kept a reference to the set it was given, the host could add a retired id after the construction checks passed. **Mitigate** with defensive copies into frozen collections (decision 5).
- **T7. The key record's label is trusted, its material is not checked.** Someone with key-store write access, or a buggy adapter, labels an ML-KEM-512 or P-384 key with the hybrid-768 id. More parameter sets will come ("Algorithm as data"), so this grows more likely. **Mitigate**: each member checks the key material (curve, `MLKemAlgorithm`) against its id, on read and on write.
- **T8. The writer seals under the wrong algorithm's key.** `GetCurrentAsync` returns a record for another algorithm, and the writer stamps the hybrid id on an envelope sealed with a weaker key. Nothing fails, on either side. **Mitigate** with decision 10 and decision 7 (no way to choose the algorithm on write). **Mandatory for #15**: the failure is silent.

### R: Repudiation

- **R1. Operator changes are deniable** (default changed, id retired or restored). The recipe logs nothing (key-wrapping R3). **Transfer**: configuration lives in source control and the deployment pipeline, which are the audit trail. To help, `Describe()` (decision 13) gives hosts a safe description to log at startup **and on every swap**; its digest lets logs from many instances in a rolling deploy be compared at a glance.
- **R2. Which algorithm protected a record is unknown.** **Mitigate** with decision 12: `Read` returns the envelope's algorithm id and key id. Hosts track rotation progress (how many records are still classical) and spot T5 rollbacks, provided they remember which records they migrated.
- **R3. A writer can deny writing.** No signature. Inherited from key-wrapping R1. **Accept**, with the README pointer to #18.
- **R4. A refused retired id cannot be told apart from tampering.** After retirement someone finds a record nobody rewrote; an opaque failure hides "we retired too early". **Mitigate** with decision 11: the allow-list check runs before any crypto, on public header bytes, so it can name the id without weakening the single exception for failures after key agreement.

### I: Information disclosure

- **I1. The header shows which records are still classical.** A storage reader gets a ready-made priority list for harvest now, decrypt later. **Accept**: the reader must know the member before it can decrypt, so the id cannot be hidden. The README says the migration state is visible to anyone who can read storage. Key id linkability is inherited from key-wrapping I5.
- **I2. The allow-list can be probed** through the distinct not-allowed exception (R4), for example to learn whether the T5 window is still open. **Accept**: the allow-list is not secret, and keeping exception details from untrusted clients is a general host rule, not a control for this threat.
- **I3. Key id existence leaks**, across scopes too, through the error or its timing. **Mitigate** with decisions 8 and 11: null covers both "unknown" and "not yours", and adapter exceptions do not reach the exception text. **Transfer** lookup timing to the adapter; the README notes it.
- **I4. `Describe()` or the values `Read` returns leak something.** **Mitigate**: they carry only public data (decision 13); `Describe()` never lists key ids or key material.
- **I5. Envelope length reveals plaintext length exactly**, since AES-GCM adds no padding. **Accept** for the recipe; padding is out of scope. **Transfer** to hosts whose plaintext length is sensitive: pad before `Write`. The README says so.
- **I6. Rotation does not erase old exposure.** Re-encrypting a record under hybrid protects only the new envelope. Every classical copy that already exists (backups, logs, replicas, anything already harvested) stays readable by a future quantum attacker forever. **Transfer**: the README states plainly that rotation protects future captures only, and that hosts expire or re-encrypt backups too. Rated L only because it needs a quantum computer; if one arrives, the exposure is certain, and the README must not soften it. This is also where T5's rollback copies come from.
- **I7. Attacker bytes reflected into exception text.** The id in a refused envelope comes from untrusted storage; rendered as text it could inject control characters or fake lines into the host's logs. **Mitigate** with decisions 2 and 11: the id is a fixed-width code rendered as bounded hex.

### D: Denial of service

- **D1. Retiring an id makes every envelope not yet rewritten unreadable** (key-wrapping D3). **Transfer**, with the order in the README: rewrite all records, confirm none remain under the old id (an inventory scan using R2), then retire. R4 makes an early retirement diagnosable.
- **D2. Construction fails on a host without PQC support** (for example an image with OpenSSL below 3.5), which takes down reads of classical data too. Intended: fail fast, never a degraded classical-only mode (**Silent downgrade**). **Transfer**: the README says to run `pqc-doctor` in deployment and readiness checks, before traffic arrives. The construction checks (decision 6) carry tests.
- **D3. Key-store load.** A slow or unavailable adapter blocks reads, and an attacker with storage write access can fill envelopes with random key ids so every read misses. The header is public, so well-formed, allow-listed envelopes with random key ids are easy to build: parsing first does not reduce this load, and the README claims nothing about it. The recipe passes the `CancellationToken` through and does no caching. **Transfer** caching (including negative lookups) and rate limiting to the host.
- **D4. Envelopes grow on rotation.** A hybrid envelope carries the 1088-byte ML-KEM-768 ciphertext and the 65-byte ephemeral point, so a small record grows by about 1.2 KB. A column sized for classical envelopes can reject or truncate after the cutover: permanent loss. **Transfer**: the README gives each member's fixed overhead in a table, a test keeps that table true, the benchmark records envelope sizes, and hosts check column limits before switching the default.
- **D5. Oversized payloads exhaust memory**, since sealing is single-shot. **Mitigate** with decision 14. The check prevents the plaintext buffer and its copies; the caller's own envelope buffer is already allocated, and the README says so. No `Stream` overload.
- **D6. Rotation steps applied out of order across instances.** In a rolling deploy, instances run different registries at once. If a writer's default moves to hybrid before every reader allows hybrid, records written in that window are refused until the deploy completes; the same holds for a reader with a smaller maximum payload size than a writer. **Transfer**: the README gives rotation as numbered phases (add the id to every allow-list; switch the default; rewrite; inventory; retire), each confirmed on every instance by comparing `Describe()` digests before the next. The maximum payload size is part of the digest.

### E: Elevation of privilege

- **E1. Context taken from the wrong source.** The recipe trusts the context it is given, and under S5 the adapter uses it to pick a scope. If a host builds the context from request input (a tenant id in a query string or body), a user passes tenant B's scope and the adapter hands back B's key: a cross-tenant read through the recipe's own scope feature. **Transfer** (A4), as the most important README rule of this model: the scope part of the context always comes from the authenticated principal. The compiled example host (decision 15) shows it, and its test pins the rule. **One of the two top findings of this model.**
- **E2. A successful read treated as authorization.** Inherited from key-wrapping E2 and S1: anyone with a public key can write an envelope that reads fine, so decrypted content is only as trustworthy as storage write access. **Transfer**: a README rule never to store authorization data (roles, permissions, prices) in an envelope and trust it on read; pointer to #18.
- **E6. Picking the key on the write side is not scope-aware.** Without the context, a multi-tenant host has one current key for all tenants, and a buggy adapter can seal tenant A's data to a key tenant B holds; B then reads A's data with no tampering at all. **Mitigate** with decision 8: `GetCurrentAsync` receives the context, and A4 covers it. **Mandatory for #15**: the failure is silent.

Closed, no new threat:

- **A lower-privilege caller choosing the algorithm or key.** Writers cannot choose an algorithm (decision 7) or a key id (the key store picks the current key). On read, the envelope's choices are constrained by the allow-list, S2, T7 and the scope-aware lookup (S5). The tests above cover it.
- **The PQC-only member** adds no privilege path. Its risks are availability (D6) and confidence in ML-KEM alone (key-wrapping I4).
- **A registry built from untrusted input** is S4.

## Ratings

Ratings are inherent (before mitigation), to show why each control exists.

- **Likelihood**: H, any party that can write storage; M, needs a specific host or adapter mistake, or a deployment step out of order; L, needs configuration access, a broken primitive or a quantum computer.
- **Impact**: H, plaintext disclosed (including across scopes), a silent downgrade, or data permanently lost; M, a forged or rolled-back record accepted, an outage until a deploy completes, or the migration state exposed; L, diagnosability, probing of public data, or one failed call.

| ID | Threat | L | I | Decision |
|---|---|---|---|---|
| S1 | Anyone with the public key writes a valid envelope | H | M | Accept |
| S2 | Key id belongs to another algorithm | H | M | Mitigate |
| S3 | Adapter returns the wrong key | M | H | Mitigate (key id echo); transfer residual |
| S4 | Operator impersonated: config edit or registry built from input | L | H | Transfer |
| S5 | Envelope names another scope's key id | M | H | Mitigate (context in the port); transfer the adapter's check |
| T1 | Algorithm id swapped to another allowed member | H | M | Mitigate |
| T2 | Member header parsed under another member | H | L | Mitigate |
| T3 | Format version downgrade | L | M | Accept until format version 2 |
| T4 | One operation mixes two registries | L | M | Mitigate |
| **T5** | **Rollback to an older classical envelope** | **H** | **M** | **Transfer (documenting test)** |
| T6 | Allow-list mutated after construction | M | H | Mitigate |
| T7 | Key material does not match its record's id | M | H | Mitigate |
| **T8** | **Writer seals under another algorithm's key** | **M** | **H** | **Mitigate (mandatory)** |
| R1 | Operator changes deniable | M | L | Transfer; `Describe()` |
| R2 | Unknown which algorithm protected a record | M | M | Mitigate |
| R3 | Writer denies writing | H | L | Accept |
| R4 | Refused retired id indistinguishable from tampering | M | L | Mitigate |
| I1 | Header shows which records are still classical | H | M | Accept |
| I2 | Allow-list probed through the not-allowed exception | M | L | Accept |
| I3 | Key id existence leaks, across scopes too | M | M | Mitigate; transfer timing |
| I4 | `Describe()` or return values leak | L | L | Mitigate |
| I5 | Envelope length reveals plaintext length | H | L | Accept; transfer padding |
| I6 | Old classical copies stay harvestable | L | H | Transfer |
| I7 | Attacker bytes reflected into exception text | H | M | Mitigate |
| D1 | Retirement makes data not yet rewritten unreadable | M | H | Transfer |
| D2 | Construction fails without PQC support | M | M | Transfer (fail fast by design) |
| D3 | Key-store load from random key ids | M | M | Transfer |
| D4 | Envelope growth overflows columns | M | H | Transfer |
| D5 | Oversized payload exhausts memory | M | L | Mitigate |
| D6 | Rotation steps out of order across instances | M | M | Transfer |
| **E1** | **Scope in the context taken from request input** | **M** | **H** | **Transfer; compiled example and test** |
| E2 | Successful read treated as authorization | M | H | Transfer |
| **E6** | **Write-side key lookup not scope-aware** | **M** | **H** | **Mitigate (mandatory)** |

### Accepted risks

- **S1 / R3**, anonymous writing: the standard design for KEM-based encryption; origin and non-repudiation need a signature, offered as a separate recipe (#18).
- **T3**, format version downgrade: only format version 1 exists, so there is nothing to downgrade to. Revisit when version 2 is proposed.
- **I1**, migration state visible in the header: the reader must know the member before it can decrypt; the README says the state is visible to anyone who reads storage.
- **I2**, allow-list probing: the allow-list is public configuration; the distinct exception buys diagnosability (R4) and reveals nothing secret.
- **I5**, plaintext length: padding is a host concern and out of scope for the recipe; hosts whose lengths are sensitive pad before `Write`.

## Tests

Each mitigation names the test that fails when the control is removed. `tdd` builds them in #15. ★ marks a test that is **mandatory for #15** because the failure it guards against is silent.

| Threat | Test |
|---|---|
| S2 | `Read_KeyIdBelongsToOtherAlgorithm_IsRefusedBeforeDecryption` (a counting fake also asserts that a not-allowed id never reaches the key store) |
| S3 | `Read_KeyStoreReturnsRecordWithDifferentKeyId_IsRefusedBeforeDecryption` |
| S4, D2 | `Construct_DefaultNotOnAllowList_IsRefused` |
| S4, D2 | `Construct_AllowListedIdUnsupported_IsRefused` (through an internal capability seam, since `IsSupported` cannot be faked) |
| S5 | `Read_KeyStoreRefusesCrossScopeKeyId_FailsBeforeDecryption` |
| T1 | `Read_AlgorithmIdSwappedToOtherAllowedMember_Fails` |
| T1 | `Members_SameSharedSecrets_DeriveDifferentKeys` |
| Decision 16 ★ | `Combiner_ClassicalEphemeralPointNegated_YieldsDifferentKey` (no AEAD involved) |
| T2 | `Parse_MemberHeaderOfOtherAlgorithm_Fails` |
| T4 | `Registry_HasNoMutableState` (architecture) |
| T4 | `Recipe_ExposesNoMutableRegistryHolder` (architecture) |
| T5 | `Read_OlderEnvelopeOfSameRecordUnderStillAllowedId_Succeeds` (documents the transfer; a comment points at T5) |
| T6 | `Construct_ThenMutateSourceAllowList_RegistryUnchanged` |
| T7 | `Read_KeyMaterialParameterSetDiffersFromRecordAlgorithmId_IsRefused` |
| T7, T8 ★ | `Write_KeyMaterialParameterSetDiffersFromRecordAlgorithmId_IsRefused` |
| T8 ★ | `Write_KeyStoreReturnsKeyOfOtherAlgorithm_IsRefused` |
| R1 | `Registry_Describe_ReturnsDefaultAndAllowList` |
| R1 | `Registry_Describe_DigestIsIndependentOfAllowListOrder` |
| R2 | `Read_ReturnsAlgorithmIdAndKeyIdOfEnvelope` |
| Decision 12, key-wrapping I1a | `Read_Failure_LeavesDestinationZeroed` (every failure case) |
| Decision 12, key-wrapping I1a | `Read_DestinationOfWrongLength_IsRefused` |
| Decision 12 | `GetPayloadLength_MatchesWrittenPayloadLength_ForEveryMember` |
| R4 | `Read_IdNotOnAllowList_ThrowsDistinctExceptionNamingTheId` |
| R4 | `Read_EveryPostAgreementFailure_ThrowsIdenticalException` (across every member) |
| R4 | `GetPayloadLength_IdNotOnAllowList_ThrowsSameExceptionAsRead` |
| I3 | `Read_UnknownKeyIdAndCrossScopeKeyId_ThrowIdenticalException` |
| I3 | `Read_KeyStoreThrows_ExceptionTextContainsNoAdapterMessage` |
| I4 | `Registry_Describe_ContainsNoKeyIdsOrKeyMaterial` |
| I7 | `Read_IdNotOnAllowList_ExceptionRendersIdAsBoundedHex` |
| D3 | `Read_PassesCancellationTokenToKeyStore` |
| D4 | `Members_EnvelopeOverhead_MatchesDocumentedTable` (each member's fixed overhead against the README table hosts size their columns from) |
| D5 | `Write_PayloadOverMaximum_IsRefused` |
| D5 | `Read_EnvelopeOverMaximumLength_IsRefusedBeforeAllocation` |
| D5 | `GetPayloadLength_EnvelopeOverMaximum_IsRefused` |
| D6 | `Registry_Describe_IncludesMaximumPayloadSize` |
| E1 | `ExampleHost_ScopeInContextComesFromPrincipal_RequestSuppliedScopeIgnored` |
| E6 ★ | `Write_PassesContextToCurrentKeyLookup` |

T5's test documents a transfer rather than guarding a control. E2 and the rest of D1, D3, D4 and D6 are host behaviour, stated in the README.

## Inherited from key wrapping

These controls from [key-wrapping.md](key-wrapping.md) apply to every member where the envelope has the same part, and their tests run across every member, not only the hybrid one:

- Parse rules and the flipped-byte test per field (key-wrapping S3, T2), including `Parse_Truncated_Fails`, `Parse_TrailingBytes_Fails`, `Parse_OversizedKeyId_Fails` and `Parse_UnknownFormatVersion_Fails`.
- Context binding (key-wrapping T1, T1b): AAD = header ‖ 4-byte big-endian length of the context ‖ context.
- Explicit validation of the ephemeral P-256 point at parse (key-wrapping T4, its top finding), for the classical and hybrid members.
- No logging and no key material in exception text (key-wrapping R3).
- One exception for every failure after key agreement (key-wrapping I1).
- Secret lifetime (key-wrapping I3), checked by `code-review`.
- The combiner binds the public values (key-wrapping I4a), with the shared fixed-input vector from #15's acceptance criteria. Decision 16 extends this to the classical and PQC-only members.
- `PlatformNotSupportedException` naming the requirement (key-wrapping D2).
- `Construct_EmptyAllowList_IsRefused` (key-wrapping E3).

## README obligations

The recipe's README, under "what it leaves out" or beside the relevant section, states:

- Writing is not authentication; a successful read grants nothing. Never store authorization data in an envelope and trust it on read. Callers who need origin sign (#18). (S1, R3, E2)
- The scope part of the context comes from the authenticated principal, never from request input, for reads and writes; the compiled example shows it. (E1, E6)
- Registries are built only from configuration, never from request or tenant input. (S4)
- The key-store adapter is trusted to return the right key; lookup timing and caching are the adapter's. (S3, I3, D3)
- Rollback to an older envelope stays possible until its id is retired: retire promptly, put a record version in the context where rollback matters, and remember which records were migrated to detect it. (T5, R2)
- Rotation protects future captures only: existing classical copies, backups included, stay readable by a future quantum attacker. Expire or re-encrypt backups. (I6)
- The migration state is visible to anyone who can read storage. (I1)
- Envelope length reveals plaintext length; pad before `Write` if that matters. (I5)
- Do not pass exception details to untrusted clients. (I2)
- Log `Describe()` at startup and on every swap. (R1)
- Rotation as numbered phases, each confirmed on every instance by comparing digests: add the id to every allow-list; switch the default; rewrite; inventory; retire. (D1, D6)
- Each member's fixed overhead in a table; check column limits before switching the default. (D4)
- The maximum payload size check prevents the plaintext buffer and its copies, not the caller's envelope buffer. (D5)
- Run `pqc-doctor` in deployment and readiness checks. (D2)
- The table of algorithm id codes and names. (decision 2)
- The deliberate duplication of #14's combiner (from #15's brief).

## Open at format version 2

Format version downgrade (T3) is accepted until a second format version exists. Whoever proposes it decides, with key-wrapping's [Open at format version 2](key-wrapping.md#open-at-format-version-2), how an older version stays readable without becoming a downgrade path: for example, a per-registry minimum format version that retirement raises, as the allow-list does for algorithm ids.

## Follow-ups

- **#15**: update the brief for decisions 1 to 16, the tests above (★ mandatory) and the README obligations. Drafted after this document merges and shown as a diff before the issue is edited.
- **#18**: already covers signed envelopes for origin (S1, R3, E2).
