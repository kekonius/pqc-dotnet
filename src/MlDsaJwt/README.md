# ML-DSA-signed JWTs (PQC-only)

This recipe issues and validates JSON Web Tokens signed with **ML-DSA-65**, the `ML-DSA-65` JOSE algorithm of [RFC 9964](../../docs/research/ml-dsa-jwt-snippet.md). It runs over Microsoft.IdentityModel's `JsonWebTokenHandler` and `MlDsaSecurityKey`. The signature itself comes from the BCL's `MLDsa`: pure ML-DSA, empty context. The validator pins `ValidAlgorithms` to its own configured algorithm.

It is a **PQC-only** recipe, named as such, and the one exception to this repo's "hybrid first" rule. No standard hybrid JOSE signature exists yet, and signatures are not exposed to harvest-now-decrypt-later. [ADR-0004](../../docs/decisions/ADR-0004-jwt-recipe-is-pqc-only.md) records the decision and the migration path from ES256.

This code is educational and unaudited. Read it, test it and own it before you rely on it.

```csharp
// Issuer: sign with the private key (load it from your key store; generated here).
using MLDsa signingKey = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
var tokens = new MlDsaTokens(new MlDsaTokenOptions("https://issuer.example", "api"));
string jwt = tokens.Issue(signingKey, "2026-12-a", new Dictionary<string, object> { ["sub"] = "user-7" });

// Validator: the public key is enough. ValidAlgorithms is pinned to ML-DSA-65 inside.
byte[] published = signingKey.ExportMLDsaPublicKey();
using MLDsa publicKey = MLDsa.ImportMLDsaPublicKey(MLDsaAlgorithm.MLDsa65, published);
TokenValidationResult result = await tokens.ValidateAsync(jwt, publicKey);
if (!result.IsValid) { /* 401: never read result.Claims */ }
```

`ValidateAsync` returns IdentityModel's own `TokenValidationResult` rather than a record of the recipe's, so the result plugs into code that already handles IdentityModel results; ADR-0004 says why.

`MlDsaTokenOptions` holds the issuer and audience the tokens carry and the validator requires, along with the parameter set (`ML-DSA-65` by default; `ML-DSA-44` and `ML-DSA-87` are also there), the lifetime (5 minutes) and the clock skew (5 minutes). Issuer and validator share one set of options.

## What it protects against

- **Forged tokens after a quantum computer arrives.** Once a cryptographically relevant quantum computer exists, ES256 and RS256 signatures can be forged. An ML-DSA-65 signature can't, as far as anyone knows today. That makes this a migration you finish before that day. Unlike encryption, a token is not at risk from "harvest now, decrypt later": NIST IR 8547 §3.1.2 says an authentication system "remains secure as long as the cryptographic algorithms and keys used to perform the authentication are secure when the authentication is performed" ([research](../../docs/research/ml-dsa-jwt-recipe.md)). The same sources warn about long-lived signing keys and trust anchors, and a JWT signing key is one, so plan the migration rather than defer it indefinitely.
- **Tampering with the header, claims or signature.** One flipped signature byte, a changed claim, or a token signed by another key is refused.
- **Algorithm swaps and downgrades.** The validator takes its algorithm from its own options, never from the token. A header naming `ES256`, `HS256`, `ML-DSA-44`, `ML-DSA-87` or `none` is refused, and so is an unsigned token. Two layers do this. The recipe refuses a key whose parameter set isn't the configured one (`ArgumentException`), and `ValidAlgorithms` is pinned to the configured `alg`. The downgrade test (an ML-DSA-44 token offered with its own ML-DSA-44 key) fails only when both layers are removed. The `ES256` and `HS256` swaps prove less: an ML-DSA key can't verify them at all, so they would be refused even without the pin.
- **Tokens for another issuer or audience, expired tokens and tokens not yet valid**, beyond the clock skew.
- **A copy of the private key left behind.** IdentityModel caches signature providers process-wide by default, and its ML-DSA provider holds its own clone of your key, re-imported from the private seed. With the cache on, that clone would outlive your `using`. The recipe turns caching off for its own keys, so each provider and its clone are disposed when the call ends. `KeyLifetimeTests` checks the cache is empty afterwards. This costs about 1.6 ms per issued token on the benchmark laptop (2.9 ms against 1.3 ms with the cache) and almost nothing per validation. `RESULTS.md` has the figures and the trade-off.

## What it needs

- **Linux**: OpenSSL 3.5 or newer. The default .NET container tags (`sdk:10.0`, `aspnet:10.0`) are Ubuntu 24.04 with OpenSSL 3.0, where ML-DSA is unsupported; use the `10.0-alpine` tags.
- **Windows**: Windows 11 24H2 or later, or Windows Server 2025, patched to November 2025 or later.
- **macOS**: unsupported in .NET 10. Run it in Docker.
- **Packages**: `Microsoft.IdentityModel.JsonWebTokens` **8.19.0 or later**, referenced directly. 8.19.0 is the first version with `MlDsaSecurityKey`, and `Microsoft.AspNetCore.Authentication.JwtBearer` can bring an older one in transitively. Check with `dotnet list package --include-transitive`; `PackageVersionTests` checks the version that actually loads. The recipe references 8.25.0. It also pins `Microsoft.Bcl.Cryptography` 10.0.16, because IdentityModel 8.25.0 brings in 10.0.2. GitHub advisory GHSA-jhxf-6qff-p2jg marks that version vulnerable, and NuGet's `NU1903` warning then fails a `-warnaserror` build ([research](../../docs/research/ml-dsa-jwt-snippet.md)). Remove the pin once IdentityModel raises its own reference. IdentityModel does the JOSE encoding and the validation rules. The signature is computed by the BCL, so the recipe implements no primitive and takes none from a package.

When ML-DSA is unsupported, `Issue` and `ValidateAsync` throw `PlatformNotSupportedException` at once, with a message naming these requirements. Run `pqc-doctor` (`dotnet run --project src/PqcDoctor -- --require MLDsa`) in your deployment checks.

CI runs the tests with `PQC_REQUIRED=1` on Alpine (OpenSSL 3.5) and on the hosted Windows Server 2025 runner.

### Size

An ML-DSA-65 signature is 3309 bytes, so 4412 base64url characters, against 86 for ES256. Measured with this recipe:

| Claims | ES256 token | ML-DSA-65 token | ML-DSA-65 `Authorization: Bearer` line |
| ------ | ----------: | --------------: | -------------------------------------: |
| `iss`, `aud`, `iat`, `nbf`, `exp` only | 275 B | 4607 B | 4629 B |
| plus six typical claims | 570 B | 4902 B | 4924 B |

In an `Authorization` header, the token fits every default limit checked. The tightest is nginx's 8 KB per header line; HTTP.sys and IIS allow 16 KB for the request line plus all headers, and Kestrel 32 KB of headers. **It does not fit in one cookie.** RFC 6265 guarantees only 4096 bytes per cookie, and the RFC 6265bis draft makes browsers drop a larger one silently. A token carried in a cookie needs chunking or a server-side session. Limits and their sources: [research](../../docs/research/ml-dsa-jwt-recipe.md); the measurements and the machine that produced them: [`RESULTS.md`](../../benchmarks/MlDsaJwt.Benchmarks/RESULTS.md).

## How to run it

```sh
# Linux or macOS, in the Alpine SDK image (OpenSSL 3.5); PQC_REQUIRED=1 turns a skipped PQC test into a failure
docker run --rm -e PQC_REQUIRED=1 -v "$PWD":/repo -w /repo mcr.microsoft.com/dotnet/sdk:10.0-alpine \
  dotnet test --project tests/MlDsaJwt.Tests
```

```powershell
# Windows
$env:PQC_REQUIRED = '1'; dotnet test --project tests/MlDsaJwt.Tests
```

Each control has a test in `ControlTests` or `ParameterSetTests` that fails when the control is removed. A refusal is asserted as `IsValid == false`, not as an exception type. IdentityModel reports an `alg` swap as a signature failure or as a missing key, depending on whether the token has a `kid`. That is observed behaviour, not a contract.

The known answers come from RFC 9964 Appendix A.1, the ML-DSA-65 example: seed to public key, verification of the RFC's signature, and the JWK thumbprint that is its `kid`. Their source is in `tests/MlDsaJwt.Tests/Vectors/SOURCE.md` ([research](../../docs/research/ml-dsa-jwt-snippet.md)). The RFC's payload is plain text, not a claims set, so the example can't go through `JsonWebTokenHandler` as a JWT, and the tests verify it with `MLDsa` directly.

Benchmark figures, against ES256, are in [`benchmarks/MlDsaJwt.Benchmarks/RESULTS.md`](../../benchmarks/MlDsaJwt.Benchmarks/RESULTS.md): about 2.9 ms to issue and 0.28 ms to validate an ML-DSA-65 token on a laptop, against 0.035 ms and 0.08 ms for ES256.

## What is experimental

Nothing. The recipe uses stable .NET 10 API (`MLDsa`) and IdentityModel's public `MlDsaSecurityKey`. Its project does not opt in to `SYSLIB5006`, so the fact that it builds proves it. Keys cross the interface as `MLDsa` objects. Their raw public-key and seed forms are stable API; PKCS#8, SubjectPublicKeyInfo and PEM for ML-DSA are experimental in .NET 10 and are not used.

A hybrid (composite) JOSE signature such as `ML-DSA-65-ES256` would be experimental twice over: the format is still a draft, `draft-ietf-jose-pq-composite-sigs` ([research](../../docs/research/ml-dsa-jwt-recipe.md)), and the BCL's `CompositeMLDsa` is `[Experimental]`. The recipe leaves it out.

## What it leaves out

- **A JWKS endpoint and key distribution.** In a JWKS, an ML-DSA key has the shape `{"kty":"AKP","alg":"ML-DSA-65","kid":"…","pub":"…"}`. The migration from ES256 publishes both keys side by side and moves one validator at a time ([ADR-0004](../../docs/decisions/ADR-0004-jwt-recipe-is-pqc-only.md)). A validator here takes one key and one parameter set. Running ES256 and ML-DSA-65 validators side by side, and choosing the key by `kid`, are the caller's job. Choose the key from your own configuration, never from the token.
- **Hybrid signatures.** See above and ADR-0004.
- **An injectable validation clock.** IdentityModel's `TokenValidationParameters.TimeProvider` is `internal`, so validation uses the system clock. `Issue` takes a `TimeProvider` for `iat`, `nbf` and `exp`. The tests move the issuer's clock to make expired and not-yet-valid tokens ([research](../../docs/research/ml-dsa-jwt-snippet.md)). Replacing IdentityModel's `LifetimeValidator` would inject a clock, but it would also replace the lifetime check itself, and the recipe doesn't do that.
- **Key storage and rotation.** The recipe borrows the `MLDsa` you pass and never disposes it. Keep it in a `using`. Store the 32-byte seed, not the key object, and treat it like any other signing secret.
- **Token revocation, replay detection, `jti` tracking, scopes and authorization.** A valid token means "signed by this key, for this issuer and audience, within its lifetime" and nothing more.
- **ASP.NET Core wiring** (`AddJwtBearer`). `JwtBearer` validates with the same `TokenValidationParameters`: pin `ValidAlgorithms` there too. Turn off the provider cache with a non-caching `CryptoProviderFactory` if you care how long the key's clone lives.
- **Logging.** The recipe logs nothing. Don't log tokens: a bearer token is a credential until it expires.
