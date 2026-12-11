# Tokens

The disclosed half of [`dotnet-pqc`](SKILL.md) for JWT, JOSE and COSE with ML-DSA. Checked on 2026-12-11: the Microsoft.IdentityModel section by compiling and running the snippet below on `sdk:10.0-alpine`, and RFC 9964 by reading Sections 3 to 8 and running its Appendix A.1 examples: [docs/research/ml-dsa-jwt-snippet.md](../../../docs/research/ml-dsa-jwt-snippet.md).

## The standard

RFC 9964, "ML-DSA for JOSE and COSE" (May 2026):

- `alg` is `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` (COSE: -48, -49, -50).
- Keys use the key type `AKP` (algorithm key pair): `kty: "AKP"`, the `alg` the key is bound to, `pub` (base64url of the raw public key) and, in a private key, `priv` (base64url of the 32-byte seed).
- A JWK thumbprint hashes `alg`, `kty` and `pub`, in that order.
- Signing is pure ML-DSA with an empty context. HashML-DSA has no JOSE algorithm, so a token is signed with `SignData`, never `SignPreHash`.
- Appendix A.1 has complete examples for all three parameter sets: the all-zeros seed, its `pub`, a `kid` that is the JWK thumbprint, and a compact JWS. They are known answers for seed to public key, `VerifyData` over `header.payload` and the thumbprint. The payload is plain text, not a claims set, so `JsonWebTokenHandler` refuses them (IDX14101): verify them with `MLDsa` directly.

Composite signatures (ML-DSA with ECDSA or EdDSA under one `alg`, such as `ML-DSA-65-ES256`) are still an IETF draft, `draft-ietf-jose-pq-composite-sigs`. A composite token format can change under you: label it experimental.

## Microsoft.IdentityModel

From version 8.19.0 (June 2026), `Microsoft.IdentityModel.Tokens` signs and validates ML-DSA itself, with `MlDsaSecurityKey` and `SecurityAlgorithms.MlDsa44`, `MlDsa65` and `MlDsa87`. A custom `ICryptoProvider` is only for a stack pinned below that version.

```csharp
using MLDsa mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
var key = new MlDsaSecurityKey(mlDsa) { KeyId = "2026-12-a" };
var handler = new JsonWebTokenHandler();

string jwt = handler.CreateToken(new SecurityTokenDescriptor
{
    Issuer = "https://issuer.example",
    Audience = "api",
    Expires = DateTime.UtcNow.AddMinutes(5),
    SigningCredentials = new SigningCredentials(key, SecurityAlgorithms.MlDsa65),
});

TokenValidationResult result = await handler.ValidateTokenAsync(jwt, new TokenValidationParameters
{
    ValidIssuer = "https://issuer.example",
    ValidAudience = "api",
    IssuerSigningKey = key,
    ValidAlgorithms = [SecurityAlgorithms.MlDsa65],
});
```

This snippet compiles unchanged, with no `SYSLIB5006` opt-in, against 8.19.0 and 8.25.0, and issues and validates an ML-DSA-65 token of 4607 characters on `sdk:10.0-alpine`. Windows was not run.

- **`ValidAlgorithms` is the control.** It pins the verifier to its own configuration, so a token that names another `alg` is refused. Its tamper test swaps the header's `alg`. At 8.19.0 and 8.25.0 the refusal arrived as `SecurityTokenInvalidSignatureException` when the token had a `kid` and as `SecurityTokenSignatureKeyNotFoundException` (IDX10517) when it had none, not as an algorithm exception. That is observed behaviour, not a contract: assert `IsValid` is false, not the exception type.
- **The key does not own the `MLDsa`.** `MlDsaSecurityKey` is itself `IDisposable`, but disposing it leaves an `MLDsa` you passed in untouched: keep the `using` on the `MLDsa`, and dispose the key as well when you are done with it. It owns and disposes the `MLDsa` only when it was built from a `JsonWebKey`.
- **The provider cache keeps a clone of the key.** By default IdentityModel caches signature providers process-wide, keyed by the JWK thumbprint, and its ML-DSA provider clones the `MLDsa` by exporting and re-importing the private seed (`AsymmetricAdapter`, `MlDsaAdapter.CloneMlDsa` at 8.25.0). The clone outlives your `using`. To keep no copy, give the key (and `TokenValidationParameters`) a `new CryptoProviderFactory { CacheSignatureProviders = false }`; it cost about 1.6 ms per signed token on a laptop. Checked by `tests/MlDsaJwt.Tests/KeyLifetimeTests.cs` and `benchmarks/MlDsaJwt.Benchmarks/RESULTS.md`.
- **No public `TimeProvider`.** `TokenValidationParameters.TimeProvider` is `internal`. Inject a clock through `LifetimeValidator`, which replaces the default lifetime check, and set `Expires`, `IssuedAt` and `NotBefore` on the descriptor from the same `TimeProvider`.
- **Check the resolved version.** `Microsoft.AspNetCore.Authentication.JwtBearer` brings IdentityModel in transitively, and a version below 8.19.0 has no `MlDsaSecurityKey`. Reference `Microsoft.IdentityModel.JsonWebTokens` directly, and read `dotnet list package --include-transitive`.
- **Pin `Microsoft.Bcl.Cryptography`.** IdentityModel 8.25.0 brings in `Microsoft.Bcl.Cryptography` 10.0.2, which GHSA-jhxf-6qff-p2jg (CVE-2026-128145) marks vulnerable below 10.0.16. NuGet raises `NU1903`, and `dotnet build -warnaserror` fails on it. A direct reference to 10.0.16 builds clean.
- **Composite is closed.** IdentityModel keeps its composite ML-DSA key type internal while the JOSE draft and the BCL type are unfinished.

## Size

| Algorithm | Signature | In base64url | Public key |
| --------- | --------- | ------------ | ---------- |
| ML-DSA-44 | 2420 bytes | 3227 characters | 1312 bytes |
| ML-DSA-65 | 3309 bytes | 4412 characters | 1952 bytes |
| ML-DSA-87 | 4627 bytes | 6170 characters | 2592 bytes |

An ES256 signature is 86 characters, so an ML-DSA-65 token is about 4.3 KB larger than the ES256 token it replaces. The recipe's benchmark measures the whole `Authorization` header against the limits in the path. Common defaults, to confirm for the versions deployed: 4096 bytes for one cookie, 8 KB for one header line in nginx, 16 KB in HTTP.sys and IIS, 32 KB of total request headers in Kestrel. A bearer token in a cookie no longer fits in one cookie.

## COSE

`new CoseKey(MLDsa key)` in `System.Security.Cryptography.Cose` signs with ML-DSA. It is experimental under `SYSLIB5006`.

## Sources

- RFC 9964 (May 2026), Sections 3 to 8 and Appendix A.1; `draft-ietf-jose-pq-composite-sigs` (October 2026).
- `AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet`: `src/Microsoft.IdentityModel.Tokens/MlDsaSecurityKey.cs`, `SecurityAlgorithms.cs`; first present at tag `8.19.0`, absent at `8.18.0`; `TokenValidationParameters.cs` and `Validators.cs` at `8.19.0` and `8.25.0`.
- GHSA-jhxf-6qff-p2jg (2026-12-10).
- The compiled spike: [docs/research/ml-dsa-jwt-snippet.md](../../../docs/research/ml-dsa-jwt-snippet.md).
- `dotnet/runtime`, `release/10.0`: `System.Security.Cryptography.Cose` reference source.
