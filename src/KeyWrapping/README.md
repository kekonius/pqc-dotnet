# Hybrid key wrapping

This recipe wraps a 32-byte **data key** for one recipient, using ephemeral-static ECDH on P-256 beside ML-KEM-768. Both shared secrets go through one **combiner**. The data key is sealed with AES-256-GCM, and the **header** and an optional caller context are its associated data. The result is a **wrapped key** that only the recipient's private keys can open. It stays protected as long as *either* P-256 or ML-KEM-768 holds.

This code is educational and unaudited. Read it, test it and own it before you rely on it.

```csharp
// Recipient, once: generate keys, keep the private halves, publish the public halves.
using var p256 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
using var mlKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
var recipient = new RecipientKey("orders-2026-12"u8, p256, mlKem);
RecipientPublicKey publicKey = recipient.ExportPublicKey();   // hand over on an authenticated channel

// Sender: wrap a data key, bound to the record it protects.
byte[] dataKey = RandomNumberGenerator.GetBytes(32);
var keyWrap = new KeyWrap();                                  // allow-list: the current hybrid id only
byte[] context = "tenant-42/order-7"u8.ToArray();
byte[] stored = keyWrap.Wrap(publicKey, dataKey, context).ToBytes();

// Recipient: parse, unwrap into a buffer the caller clears.
Span<byte> unwrapped = stackalloc byte[32];
try
{
    keyWrap.Unwrap(recipient, keyWrap.Parse(stored), unwrapped, context);
    // ... use the data key ...
}
finally
{
    CryptographicOperations.ZeroMemory(unwrapped);
}
```

## What it protects against

- **Harvest now, decrypt later.** A wrapped key recorded today stays sealed against a future quantum computer, because the ML-KEM-768 half holds even when P-256 falls. It also stays sealed against a classical attacker if ML-KEM-768 turns out to be weak, because the P-256 half holds. The hybrid stops helping only when ML-KEM-768 is broken *and* a quantum computer exists. AES-256-GCM over the data key is not the weak point.
- **Tampering with any byte.** Every header field is associated data: format version, algorithm id, key id, ephemeral point and KEM ciphertext. The nonce, encrypted data key and tag are checked by AES-GCM. A changed byte anywhere makes the unwrap fail.
- **Algorithm swaps and downgrades.** A reader accepts only the algorithm ids on its **allow-list**. The list is given once, at construction, copied, never empty, and defaults to the current hybrid. An id not on it is refused before any key agreement. The recipe never falls back to a classical-only algorithm.
- **Invalid-curve attacks on the recipient's static key.** The ephemeral point in the header is attacker-controlled, and it meets the recipient's private key in ECDH before the tag is checked. The recipe checks it on public data before any key agreement: `0x04` prefix, 65 bytes, X and Y below p, and on the P-256 curve. It checks regardless of what the platform does. On Linux, .NET 10 with OpenSSL 3.5 also rejects such points at import; on Windows, Microsoft's documentation does not establish the platform's behaviour ([research](../../docs/research/p256-point-validation.md)).
- **Moving a wrapped key to another record or scope**, when the caller binds it with a context (below).
- **Error oracles.** Refusals on public data (unknown version, algorithm not allowed, key id mismatch, malformed bytes, invalid point) each have a distinct `KeyWrapRejectedException.Reason`. Every failure after key agreement starts throws a `CryptographicException` with one fixed message and no inner exception, so a wrong key, a wrong context, a tampered KEM ciphertext and a tampered encrypted data key or tag all look the same. A failed unwrap leaves the destination zeroed.

### The combiner

One HKDF-SHA-256 call, no salt, a 32-byte output. Its input is the concatenation of these five values, in this order, with nothing between them:

| # | Value | Bytes |
| - | ----- | ----: |
| 1 | ECDH P-256 shared secret (the X coordinate of the shared point) | 32 |
| 2 | ML-KEM-768 shared secret | 32 |
| 3 | Sender's ephemeral P-256 public key, uncompressed | 65 |
| 4 | Recipient's P-256 public key, uncompressed | 65 |
| 5 | ML-KEM-768 ciphertext | 1088 |

The `info` is the UTF-8 string `pqc-dotnet/kem-wrap ECDH-P256 ML-KEM-768`: the recipe and both algorithms. Every input has a fixed size for this algorithm id, so the concatenation is unambiguous. The combiner carries no version of its own. The algorithm id versions the whole construction, so a change to the input order, the `info`, the salt or any size is a new algorithm id.

The public values are in the input on purpose. A negated ephemeral point (same X, opposite Y) is also on the curve, and it gives the *same* raw ECDH secret. A combiner over the secrets alone would not tell the two points apart. Inside this recipe the associated data would catch it anyway, but the combiner is the part people copy on its own. The design and its reasons are in [ADR-0001](../../docs/decisions/ADR-0001-key-wrapping-hybrid-uses-p256.md) and the [threat model](../../docs/security/key-wrapping.md).

**Deliberate duplication.** The [crypto-agility recipe](../CryptoAgility/README.md) composes the same hybrid inline, with the same input order and `info` layout under its own recipe name, rather than referencing this recipe. That way each recipe can be lifted on its own. Both recipes' combiner tests run the same fixed inputs (`tests/KeyWrapping.Tests/CombinerVector.cs` here, copied literal for literal into `tests/CryptoAgility.Tests/Support/CombinerVector.cs`), so the order and layout cannot drift apart. The two recipes' output bytes differ by design, because the recipe name is domain separation.

### Byte form (format version 1)

```
version (1) ‖ algorithm id (1) ‖ key id length (1) ‖ key id (0..255)
‖ ephemeral P-256 public key (65) ‖ ML-KEM-768 ciphertext (1088)
‖ nonce (12) ‖ encrypted data key (32) ‖ tag (16)
```

The header is everything up to and including the ML-KEM ciphertext. The associated data is the header, then the context length as a 4-byte big-endian number, then the context. The context is never stored. A wrapped key is **1216 bytes plus the key id**. Algorithm id `1` fixes every size, the 32-byte data key included; a different algorithm or size is a new id, not a format change. `Parse` reads the version first and refuses an unknown one before reading anything else. Then it checks the algorithm id against the allow-list, then the exact length (no trailing bytes), then the ephemeral point.

## What it needs

- **Linux**: OpenSSL 3.5 or newer. The default .NET container tags (`sdk:10.0`, `aspnet:10.0`) are Ubuntu 24.04 with OpenSSL 3.0, where ML-KEM is unsupported; use the `10.0-alpine` tags.
- **Windows**: Windows 11 24H2 or later, or Windows Server 2025, patched to November 2025 or later.
- **macOS**: unsupported in .NET 10. Run it in Docker.
- **API**: .NET 10, `System.Security.Cryptography` only. No packages.

When ML-KEM-768 or ECDH P-256 is unsupported, `Wrap` and `Unwrap` throw `PlatformNotSupportedException` at once, with a message naming these requirements. Run `pqc-doctor` (`dotnet run --project src/PqcDoctor -- --require MLKem`) in your deployment checks. An OS or OpenSSL change that removes support makes wrapped keys unreadable on that host.

CI runs the tests with `PQC_REQUIRED=1` on Alpine (OpenSSL 3.5) and on the hosted Windows Server 2025 runner.

## How to run it

```sh
# Linux or macOS, in the Alpine SDK image (OpenSSL 3.5); PQC_REQUIRED=1 turns a skipped PQC test into a failure
docker run --rm -e PQC_REQUIRED=1 -v "$PWD":/repo -w /repo mcr.microsoft.com/dotnet/sdk:10.0-alpine \
  dotnet test --project tests/KeyWrapping.Tests
```

```powershell
# Windows
$env:PQC_REQUIRED = '1'; dotnet test --project tests/KeyWrapping.Tests
```

Each control has a test that fails when the control is removed. The test names carry the threat ids from the [threat model](../../docs/security/key-wrapping.md). ML-KEM-768 decapsulation is checked against NIST ACVP cases, whose source is in `tests/KeyWrapping.Tests/Vectors/SOURCE.md`. Benchmark figures, with the machine that produced them, are in [`benchmarks/KeyWrapping.Benchmarks/RESULTS.md`](../../benchmarks/KeyWrapping.Benchmarks/RESULTS.md): about 0.3 ms to wrap and 0.26 ms to unwrap on a laptop.

## What is experimental

Nothing. The recipe uses stable .NET 10 API only (`MLKem`, `ECDiffieHellman`, `HKDF`, `AesGcm`). Its project does not opt in to `SYSLIB5006`, so the fact that it builds proves it. Keys travel in their raw forms: the uncompressed P-256 point and the ML-KEM-768 encapsulation key. PKCS#8, SubjectPublicKeyInfo and PEM for ML-KEM are experimental in .NET 10 and are not used.

## What it leaves out

These are the caller's job. Each one names its threat id from the threat model.

- **Wrapping is not authentication** (S1, R1). Anyone with the recipient's public keys can wrap. Anyone who can write where a wrapped key is stored can replace it with one whose data key they know, for the same key id and the same context. If you need to know who wrapped it, sign the wrapped key and context with ML-DSA (planned as a separate recipe, #18).
- **Public keys must come from an authenticated source** (S2). Whoever swaps the recipient's public keys receives the data key, and nothing fails. The recipe refuses *malformed* keys (a P-256 point not on the curve, an ML-KEM-768 encapsulation key that fails import), not *wrong* ones.
- **The key id says which key to try, never who sent the wrapped key** (S3, E1). Pick the recipient key from the authenticated requester's scope, never from the header's key id. A header naming another key id fails with `KeyIdMismatch`, which helps diagnosis but proves nothing.
- **Which scope setup needs which control** (E1). With a key pair per tenant or scope, choosing the key from the requester's scope already separates scopes. With one service key pair for every scope, the context is the *only* separation: put the scope id (and the record id) in it. Otherwise tenant B's wrapped key, copied into tenant A's record, unwraps B's data key for A.
- **No context and an empty context are the same** (T1). Pass the same context to unwrap as to wrap. It is bound, not stored.
- **Replay detection** (T1r). An older wrapped key, replayed with the data it protected, unwraps fine and rolls a record back. The recipe is stateless and cannot see it.
- **A successful unwrap grants nothing** (E2). It means "wrapped for this key", never "trusted" or "authorized".
- **No forward secrecy** (I4). Recipient keys are static. Anyone who ever obtains them reads every wrapped key made for them, past and future. Rotate recipient keys and rewrap.
- **Keep it available** (D2, D3). Back up recipient private keys: losing them loses everything wrapped for them. Keep old private keys until every wrapped key is rewrapped under the new ones. Rewrap first and retire second, both for a key and for an algorithm id on the allow-list. Run `pqc-doctor` in deployment checks.
- **No personal data in key ids** (I5). The key id is stored in clear and links every record wrapped for the same key.
- **Logging** (R3). The recipe logs nothing and takes no logging dependency; exception messages carry public header data and the failure kind only. A caller may log the format version, the algorithm id, the key id, a context identifier if it is not sensitive, the outcome and a timestamp. A caller must not log the data key, shared secrets, the derived key, private keys, or the wrapped-key bytes. The wrapped-key bytes are not secret today, but logging them copies harvest-now-decrypt-later material into more places.
- **Memory** (I3). The recipe clears every buffer it owns that held a secret (shared secrets, the combiner input, the derived key) in a `finally`, and disposes every key object it creates. A managed runtime can still leave copies (GC relocation, swap, crash dumps). The BCL key objects (`AesGcm`, `MLKem`, `ECDiffieHellman`) copy keys into native memory, and how that memory is cleaned up depends on the platform. The `byte[]` overload of `Unwrap` returns an array the caller must clear; prefer the `Span<byte>` overload.
- **Thread safety.** This README makes no claim about sharing a `RecipientKey`, or the `MLKem` and `ECDiffieHellman` objects under it, across concurrent unwraps. A `KeyWrap` instance holds only its allow-list, which nothing changes after construction.
- **Key lifetime.** `RecipientKey` borrows the `ECDiffieHellman` and `MLKem` objects it is given and never disposes them. Keep them in a `using` for as long as the `RecipientKey` is in use.
- **Key storage and distribution**, **an ML-KEM-only option**, **rate limiting** of unwraps.
- **A format-version regression vector.** It is deferred to format version 2; the [threat model](../../docs/security/key-wrapping.md#open-at-format-version-2) explains why.
