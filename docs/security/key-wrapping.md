# Threat model: hybrid key wrapping

- **Flow**: wrapping a data key for a recipient, the wrapped key at rest, and unwrapping it
- **Recipe**: hybrid key wrapping, #14 (ECDH P-256 + ML-KEM-768, one combiner, AES-256-GCM)
- **Method**: STRIDE, one letter at a time
- **Date**: 2026-12-10

Threat IDs (S1, T4, …) are stable: tests, READMEs and tickets may cite them.

## The flow

```
  SENDER PROCESS                     STORAGE / TRANSIT                RECIPIENT PROCESS
  ┌──────────────────────┐         ┌────────────────────┐         ┌──────────────────────────┐
  │ caller: data key,    │  wrap,  │ wrapped key:       │ parse,  │ caller: P-256 private    │
  │ recipient P-256 pub, │serialize│  version, alg id,  │ unwrap  │ key, ML-KEM-768 decaps   │
  │ recipient ML-KEM pub,│ ──────► │  key id, eph P-256 │ ──────► │ key, context             │
  │ context              │   TB2   │  pub, KEM ct,      │   TB3   │ recipe: checks → ECDH +  │
  │ recipe: validate keys│         │  nonce, ct, tag    │         │ decaps → combiner →      │
  │ → eph ECDH + encaps →│         └────────────────────┘         │ AES-GCM open → data key  │
  │ combiner → AES-GCM   │                                        └──────────────────────────┘
  └──────────────────────┘                                                     ▲ TB4
        ▲ TB1                                                       private keys loaded
  recipient public keys arrive                                      (out of scope)
```

**Actors**

- **Sender caller**: application code that wraps a data key for one recipient.
- **Recipient caller**: application code that holds the recipient's private keys and unwraps.
- **The recipe**: a stateless library in each caller's process. It authorizes nothing and runs with its caller's privileges.
- **Storage or transit attacker**: can read, copy, replace, replay or delete wrapped-key bytes. Includes a future quantum-capable attacker who records them today (harvest now, decrypt later).

**Trust boundaries**

- **TB1, recipient public keys entering the sender.** That the keys belong to the intended recipient is the *caller's* job (assumption A1). Rejecting malformed keys is the *recipe's* job: a P-256 point not on the curve, or an ML-KEM-768 encapsulation key that fails import.
- **TB2 / TB3, the wrapped key leaving one process and entering another.** Everything outside the two processes is untrusted.
- **TB4, private keys entering the recipient.** Key storage and distribution are out of scope in #14 (assumption A2).

**Scopes**: the recipe has no notion of tenants. The key id names which recipient key a wrapped key is for; the caller-supplied context (T1) is how a caller binds a wrapped key to its own scope.

**Assets**

| Asset | Where | Lifetime |
|---|---|---|
| Data key | Sender input, recipient output | Caller's after the call returns |
| Recipient private keys (P-256, ML-KEM-768) | Recipient | Out of scope (storage) |
| Sender's ephemeral P-256 private key | Sender, during wrap | One wrap, then disposed |
| ECDH shared secret | Both sides | Until the combiner has used it |
| ML-KEM shared secret | Both sides | Until the combiner has used it |
| Derived wrapping key (HKDF output) | Both sides | One AES-GCM operation |

The last four fall under the **Secret lifetime** invariant.

**Assumptions**

- **A1**: the recipient public keys a caller passes to wrap come from an authenticated source.
- **A2**: private keys are stored, loaded and backed up by the caller.
- **A3**: ECDH, ML-KEM decapsulation and the GCM tag check run in constant time in the platform crypto library (OpenSSL, CNG). Recorded under `docs/research/`.

## Design decisions this model adds to #14

These change #14's brief (and #15's, which duplicates the combiner). See [Follow-ups](#follow-ups).

1. **Combiner binds the public values (I4a).** HKDF-SHA-256 input, in this fixed, documented order: ECDH shared secret, ML-KEM shared secret, ephemeral P-256 public key, recipient P-256 public key, ML-KEM ciphertext. The `info` still names the recipe and both algorithms. ADR-0001 is amended to match.
2. **Optional caller-supplied context (T1).** Passed on wrap and on unwrap, bound into the AAD, never stored in the wrapped key. AAD = header ‖ 4-byte big-endian length of the context ‖ context. No context and an empty context are the same thing.
3. **Key id check (S3b).** The recipient key object carries its key id; a header with a different id fails with `KeyIdMismatch` before any key agreement.
4. **Two error groups (I1).** Checks on public data before key agreement fail with distinct errors. Every failure after key agreement starts fails with one identical exception type and message.
5. **Unwrap writes into a caller-provided `Span<byte>` of exactly 32 bytes (I1a, I3),** zeroed on any failure. A convenience overload returning `byte[]` is documented: the caller must zero it.
6. **The data key is exactly 32 bytes (I5).** The length belongs to the algorithm id; another size is a new id.
7. **Allow-list (E3)** taken once at construction as a defensive copy, immutable, never empty, defaulting to the current hybrid id only. No per-call way to pass or widen algorithms.
8. **Parse rules (T2).** Format version first (unknown is refused before anything else is read), then algorithm id; every later field has a fixed size for that id except the key id, which is raw bytes with a 1-byte length prefix (at most 255). Exact lengths, no trailing bytes, no allocation sized from attacker input, all before any crypto.
9. **Ephemeral point validated explicitly at parse (T4)**: `0x04` prefix, exactly 65 bytes, on the P-256 curve, without relying on the BCL to do it.
10. **No logging (R3).** The recipe logs nothing and takes no logging dependency.

## Threats

### S: Spoofing

- **S1. Anyone can make a valid wrapped key.** Wrapping needs only the recipient's public keys and values the sender generates, so a clean unwrap proves "wrapped for me", never who wrapped it. This includes a **substitute**: anyone who can write where a wrapped key is stored can replace it with one whose data key they know, for the same key id and the same (public) context. **Accept**: anonymous wrapping is the design, as in HPKE base mode. Callers who need origin sign the wrapped key and context (ML-DSA); a signed variant is #18.
- **S2. Swapped recipient public keys at TB1.** Whoever swapped them receives the data key and nothing fails. **Transfer** to the caller (A1).
- **S3. Key id or algorithm id edited in the header.** Every header field is AAD, so any edit fails the GCM tag. A changed key id selects the wrong private key, ML-KEM implicit rejection yields a wrong secret, and the tag fails. The algorithm id is checked against the allow-list before any crypto runs, for an explicit refusal (**Silent downgrade**). **Mitigate.**
- **S3b. Header key id does not match the key object.** **Mitigate** with an explicit `KeyIdMismatch` before key agreement. Not an oracle: the key id is public header data. This is for diagnosability; the tag would fail anyway.
- The key id is a label, never proof: it says which key to try, not who sent the wrapped key or what it is for.

### T: Tampering

- **T0. Malformed recipient public keys at TB1.** **Mitigate**: wrap refuses a P-256 point not on the curve and an ML-KEM encapsulation key that fails import, before any work.
- **T1. A valid wrapped key moved to another record**, with its ciphertext, unwraps fine. **Mitigate** with the optional context (decision 2), for example a record id or purpose.
- **T1r. Replay of an older wrapped key** and its ciphertext rolls a record back to old data. The recipe is stateless and cannot see it. **Transfer** to the caller; the README says so.
- **T1b. The boundary between header and context shifts**, so different (key id, context) pairs give the same AAD. **Mitigate**: the header delimits itself (length-prefixed key id) and the context carries a 4-byte big-endian length prefix.
- **T2. Malformed bytes at parse**: truncated, too long, a lying length, an unknown format version. **Mitigate** with the parse rules (decision 8).
- **T3. What the recipient learns**: only "unchanged since someone wrapped it for me". No origin (S1), no freshness (T1r). No separate decision.
- **T4. Invalid-curve attack on the recipient's static key.** At unwrap the ephemeral point comes from the header, so anyone who writes storage controls it, and ECDH with the static private key runs before the tag is checked. **Mitigate** with explicit point validation at parse (decision 9). **This is the top finding of this model** (the only H/H): its test and the `docs/research/` finding on whether the BCL validates points on Linux and Windows are mandatory for #14. The ML-KEM ciphertext is attacker input too, but ML-KEM is CCA-secure with implicit rejection, so the exact-length check is enough there.

### R: Repudiation

- **R1. A sender can deny wrapping.** Anyone can wrap (S1). **Accept**: non-repudiation needs a signature, out of scope for #14. The README points to ML-DSA signing.
- **R2. A recipient can deny unwrapping.** The recipe keeps no record. **Transfer**: auditing belongs to the application.
- **R3. Secrets reaching logs.** **Mitigate**: the recipe logs nothing and takes no logging dependency (this also keeps it liftable). Exception messages are the recipe's only output channel and callers log them, so they carry public header data and the failure kind only. The README lists what a caller may log: format version, algorithm id, key id, a context identifier if it is not sensitive, the outcome and a timestamp. Never the data key, shared secrets, derived key or private keys. Not the wrapped-key bytes either: they are not secret today, but logging them copies harvest-now-decrypt-later material into more places.

### I: Information disclosure

- **I1. Error oracle.** Failures on public data before key agreement (bad version, algorithm id not on the allow-list, key id mismatch, malformed lengths, ephemeral point not on the curve) are distinct: the attacker knows or controls these inputs. Every failure after key agreement starts (wrong key, wrong context, tampered KEM ciphertext, tampered ciphertext, bad tag) throws one identical exception. With implicit rejection they all fail at the tag anyway; the recipe adds no checks that split them. AES-GCM has no padding-oracle-style weakness, so this is defence in depth. **Mitigate.**
- **I1a. Partial output in the caller's buffer.** A failed unwrap leaves the destination span zeroed, done by the recipe rather than relying on how `AesGcm` treats its output on a tag mismatch. **Mitigate.**
- **I2. Timing.** The recipe makes no branch or comparison on secret values and never compares secrets itself. Rejections before key agreement are faster, but they depend on public data only. **Accept** the platform's constant-time behaviour (A3).
- **I3. Secrets left in memory.** Span overloads wherever the BCL has them (ML-KEM encapsulate and decapsulate, HKDF), into stack buffers zeroed in `finally`; the raw ECDH secret, which the BCL returns as `byte[]`, zeroed right after the combiner; the ephemeral key and `AesGcm` disposed in `finally`. **Mitigate** what the recipe owns. **Accept** the residual: a managed runtime cannot rule out copies (GC relocation, swap, crash dumps), and the BCL key objects (`AesGcm`, `MLKem`, `ECDiffieHellman`) copy keys into native memory with platform-dependent cleanup. The README says so. No unit test can prove zeroing; `code-review` checks it against **Secret lifetime**.
- **I4. Harvest now, decrypt later.** A wrapped key recorded today becomes readable only if an attacker recovers both shared secrets. A quantum computer breaks P-256, so against it the protection rests on ML-KEM-768; if ML-KEM proves weak, P-256 still holds against classical attackers. The hybrid stops helping only when ML-KEM is broken and a quantum computer exists. AES-256-GCM on the data key is fine against Grover. The real exposure is **no forward secrecy**: recipient keys are static, so anyone who ever obtains them reads every wrapped key made for them, past and future. **Transfer**: callers rotate recipient keys and rewrap. The README states it plainly.
- **I4a. The combiner does not bind the public values.** The raw P-256 ECDH secret is the x-coordinate of the shared point, so a negated ephemeral point (same x, opposite y) is on the curve and yields the identical ECDH secret. Within this recipe the AAD catches it, but the combiner is the part readers lift alone, and #15 duplicates it. **Mitigate** with decision 1. HPKE's DHKEM (RFC 9180) and X-Wing are cited from primary sources under `docs/research/` before any README claims anything about them.
- **I5. Metadata visible to a storage reader.** Format version, algorithm id and key id. The key id shows which recipient key a wrapped key is for and links every record wrapped for it. **Accept**; the README says not to put names, email addresses or other personal data in key ids. The context is not stored; the ephemeral point is fresh per wrap; the data key is fixed at 32 bytes, so lengths reveal nothing.

### D: Denial of service

- **D1. Forced unwrap cost.** Every field after the algorithm id has a fixed size, so there is no amplification; cheap checks run first. The most an attacker can force per wrapped key is one ECDH and one ML-KEM decapsulation, and that needs write access to storage and a caller that unwraps on demand. **Accept**; rate limiting is the caller's.
- **D2. Unsupported platform.** When ML-KEM or ECDH is unsupported, wrap and unwrap fail at once with `PlatformNotSupportedException` and a message naming the requirement (OpenSSL 3.5 or newer, the Windows build). Never a classical-only fallback (**Silent downgrade**). **Mitigate.** An OS or OpenSSL change that removes support makes data unreadable on that host: **transfer**, callers run `pqc-doctor` in deployment checks.
- **D3. Data made permanently unreadable.** **Transfer**, each stated in the README: lost recipient private keys lose everything wrapped for them (back them up); rotating keys without rewrapping (keep old private keys until every wrapped key is rewrapped); retiring an algorithm id from the allow-list (rewrap first, retire second, the deliberate tension between **Silent downgrade** and availability). The recipe's own part: it keeps reading every format version it has written. See [Open at format version 2](#open-at-format-version-2).

### E: Elevation of privilege

- **E1. Unwrap across scopes.** A caller holding keys for several tenants or users: the recipe guarantees only that a wrapped key opens under the key object passed in, with a matching key id. **Transfer** scope separation to the caller, in two ways the README states: pick the recipient key from the authenticated requester's scope, never from the header's key id (otherwise tenant B's wrapped key copied into tenant A's record unwraps B's data key for A); and put the scope id in the context. With a keypair per scope, choosing the key correctly already separates scopes; with one service keypair for all scopes, the context is the only separation. The README names which setup needs which control. **Mitigate** through the context.
- **E2. A successful unwrap treated as authorization.** Because of S1, "it unwrapped" means "wrapped for this key", never "trusted" or "authorized". **Transfer**: a README rule; caller behaviour, no test.
- **E3. The allow-list widened or emptied.** Whoever controls it can re-enable a retired algorithm (a downgrade) or retire a live one (D3). **Mitigate** with decision 7; the caller keeps it in code or protected configuration, never in request input.

## Ratings

Ratings are inherent (before mitigation), to show why each control exists.

- **Likelihood**: H, any party that can write storage; M, needs a specific caller mistake or capability; L, needs a broken primitive or a compromised host.
- **Impact**: H, data key disclosed or data permanently lost; M, a wrong or forged data key accepted, or a record rolled back; L, diagnosability, linkability or one failed call.

| ID | Threat | L | I | Decision |
|---|---|---|---|---|
| S1 | Anyone can make a valid wrapped key (incl. substitute) | H | M | Accept |
| S2 | Swapped recipient public keys at TB1 | M | H | Transfer (A1) |
| S3 | Key id or algorithm id edited | H | M | Mitigate |
| S3b | Header key id ≠ key object | H | L | Mitigate |
| T0 | Malformed recipient public keys | M | M | Mitigate |
| T1 | Wrapped key moved to another record | H | M | Mitigate |
| T1r | Wrapped key replayed (rollback) | H | M | Transfer |
| T1b | Header/context boundary shifted | M | M | Mitigate |
| T2 | Malformed bytes at parse | H | L | Mitigate |
| **T4** | **Invalid-curve ephemeral point** | **H** | **H** | **Mitigate (mandatory)** |
| R1 | Sender denies wrapping | H | L | Accept |
| R2 | Recipient denies unwrapping | M | L | Transfer |
| R3 | Secrets in logs or exception text | M | H | Mitigate |
| I1 | Error oracle after key agreement (incl. I1a) | L | M | Mitigate |
| I2 | Timing in platform primitives | L | H | Accept (A3) |
| I3 | Secrets left in memory | L | H | Mitigate; accept residual |
| I4 | Harvest now, decrypt later; no forward secrecy | L | H | Transfer |
| I4a | Combiner does not bind public values | L | M | Mitigate |
| I5 | Key id links records | H | L | Accept |
| D1 | Forced unwrap cost | M | L | Accept |
| D2 | Platform unsupported or support lost | M | M | Mitigate; transfer |
| D3 | Data permanently unreadable | M | H | Transfer |
| E1 | Unwrap across scopes | M | H | Transfer; mitigate via context |
| E2 | Unwrap treated as authorization | M | M | Transfer |
| E3 | Allow-list widened or emptied | L | H | Mitigate |

### Accepted risks

- **S1 / R1**, anonymous wrapping: the standard design for a KEM-based wrap; origin and non-repudiation need a signature, offered as a separate recipe.
- **I2**, timing in the platform primitives: the recipe implements no primitive (BCL only), so it cannot do better than the platform.
- **I3 residual**, copies the runtime and the BCL make: not controllable from managed code.
- **I5**, key id linkability: the key id must be readable for the recipient to pick a key; the harm is limited by keeping personal data out of key ids.
- **D1**, forced unwrap cost: bounded at one ECDH and one decapsulation per wrapped key, and it needs write access to storage.

## Tests

Each mitigation names the test that fails when the control is removed. `tdd` builds them in #14.

| Threat | Test |
|---|---|
| S3, T2 | `Unwrap_FlippedByteInEachField_Fails` (one case per field: version, algorithm id, key id, ephemeral key, KEM ciphertext, nonce, ciphertext, tag) |
| S3, E3 | `Unwrap_AlgorithmIdNotOnAllowList_IsRefusedBeforeKeyAgreement` |
| S3b | `Unwrap_KeyIdMismatch_IsRefusedBeforeKeyAgreement` |
| T0 | `Wrap_P256PointNotOnCurve_IsRefused` |
| T0 | `Wrap_MalformedMlKemEncapsulationKey_IsRefused` |
| **T4** | **`Unwrap_EphemeralPointNotOnCurve_IsRefusedBeforeKeyAgreement`** |
| T1 | `Unwrap_DifferentContext_Fails` |
| T1 | `Unwrap_MissingContextWhenWrappedWithOne_Fails` |
| T1b | `Unwrap_ContextBoundaryShiftedIntoKeyId_Fails` |
| T2 | `Parse_Truncated_Fails` (including a short tag) |
| T2 | `Parse_TrailingBytes_Fails` |
| T2 | `Parse_OversizedKeyId_Fails` |
| T2 | `Parse_UnknownFormatVersion_Fails` |
| R3 | `WrapAndUnwrap_EveryFailure_ExceptionTextContainsNoKeyMaterial` (checks `ToString()` against the hex and Base64 of every secret the test holds) |
| R3 | `KeyWrapping_ReferencesNoLoggingPackage` (a new rule in `Architecture.Tests`, which #3 creates) |
| I1 | `Unwrap_EveryPostAgreementFailure_ThrowsIdenticalException` |
| I1a | `Unwrap_Failure_LeavesDestinationZeroed` (every failure case) |
| I1a | `Unwrap_DestinationNot32Bytes_IsRefused` |
| I4a | `Unwrap_EphemeralPointNegated_Fails` |
| I4a | `Combiner_EphemeralPointNegated_YieldsDifferentKey` (no AEAD involved) |
| I5 | `Wrap_DataKeyNotExactly32Bytes_IsRefused` |
| D2 | `Wrap_WhenMLKemUnsupported_ThrowsPlatformNotSupported` (through an internal capability seam, since `IsSupported` cannot be faked) |
| E1 | `Unwrap_WrappedKeyMovedToAnotherScope_FailsWhenScopeIsInContext` |
| E3 | `Construct_EmptyAllowList_IsRefused` |
| E3 | `Construct_CallerMutatesAllowListSourceAfterwards_AcceptanceUnchanged` |
| D3 | `Unwrap_EveryPublishedFormatVersionVector_StillReads`: deferred, see below |

I3 (zeroing) has no test: `code-review` checks it against **Secret lifetime**. E2 is caller behaviour.

## README obligations

The recipe's README, under "what it leaves out" or beside the relevant section, states:

- Wrapping is not authentication. Anyone who can write where a wrapped key is stored can replace it with one whose data key they know. Callers who need origin sign the wrapped key and context with ML-DSA. (S1, R1)
- Public keys must come from an authenticated source. (S2)
- The key id says which key to try, never who sent the wrapped key; pick the recipient key from the requester's scope, not from the header. (S3, E1)
- Replay detection is the caller's. (T1r)
- What a caller may and may not log. (R3)
- No forward secrecy: rotate recipient keys and rewrap. (I4)
- The residual memory risk of a managed runtime and of BCL key objects. (I3)
- No personal data in key ids. (I5)
- No context and an empty context are the same. (T1)
- Which scope setup needs which control. (E1)
- A successful unwrap grants nothing. (E2)
- Run `pqc-doctor` in deployment checks; back up private keys; rewrap before retiring a key or an algorithm id. (D2, D3)
- The combiner layout, and its deliberate duplication in #15.
- No thread-safety claim for shared key objects until it is sourced. (Open questions)

## Open at format version 2

`Unwrap_EveryPublishedFormatVersionVector_StillReads` (D3) is deferred: with only format version 1 it tests nothing. It also conflicts with two rules, and whoever proposes format version 2 decides this first:

- **No key material in git** (CLAUDE.md): unwrapping a stored vector needs the recipient private keys in git; the only exception is public known-answer vectors with a source beside them. A seed instead of keys is still key material.
- **Unsourced vector** (`docs/agents/invariants.md`): a vector produced by an earlier release of this recipe is "an 'expected' value produced by this repo's own code".

Options:

- **(a)** An ADR adding a second named exception: test-only keys for format-regression vectors under `tests/**/Vectors/`, each with a note naming the release that produced it and stating the keys protect nothing; the invariant updated to match.
- **(b)** Drop the test and state the read-every-version promise untested, against the verifiability quality attribute.

## Open questions (research)

Each goes to `docs/research/` from a primary source before any README relies on it.

- Does the BCL validate an imported P-256 public point on Linux (OpenSSL) and Windows (CNG)? (T4; the recipe validates regardless)
- Constant-time behaviour of ECDH, ML-KEM decapsulation and the GCM tag check in OpenSSL and CNG. (A3, I2)
- HPKE's DHKEM (RFC 9180) and X-Wing: how they bind public values in their combiners. (I4a)
- Is an `MLKem` (and `ECDiffieHellman`) instance safe to share across concurrent unwraps? (README thread-safety statement)

## Follow-ups

- **#14**: edit the brief for decisions 1 to 10, the new tests, and the README obligations above. T4's test and research finding are mandatory acceptance criteria.
- **#15**: the new combiner layout (decision 1), the optional context parameter (decision 2), and a new shared fixed-input combiner vector replacing the old one.
- **ADR-0001**: amended with the extended combiner layout (done alongside this document).
- **#18**: signed wrapped key (ML-DSA over the wrapped key and context), `needs-triage`, not part of v0.1. (S1, R1)
