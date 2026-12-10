# Tokens

The disclosed half of [`dotnet-pqc`](SKILL.md) for JWT, JOSE and COSE with ML-DSA.

## The standard

RFC 9964, "ML-DSA for JOSE and COSE" (2026):

- `alg` is `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` (COSE: -48, -49, -50).
- Keys use the key type `AKP` (algorithm key pair): `kty: "AKP"`, the `alg` the key is bound to, `pub` (base64url of the raw public key) and, in a private key, `priv` (base64url of the 32-byte seed).
- A JWK thumbprint hashes `alg`, `kty` and `pub`, in that order.
- Signing is pure ML-DSA with an empty context. HashML-DSA has no JOSE algorithm, so a token is signed with `SignData`, never `SignPreHash`.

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

This snippet is the shape, taken from the library's source and not yet compiled in this repo: the recipe's first test is what proves it.

- **`ValidAlgorithms` is the control.** It pins the verifier to its own configuration, so a token that names another `alg` is refused. Its tamper test swaps the header's `alg`.
- **The key does not own the `MLDsa`.** `MlDsaSecurityKey` leaves the instance you pass undisposed: keep the `using`.
- **Check the resolved version.** `Microsoft.AspNetCore.Authentication.JwtBearer` brings IdentityModel in transitively, and a version below 8.19.0 has no `MlDsaSecurityKey`. Reference `Microsoft.IdentityModel.JsonWebTokens` directly, and read `dotnet list package --include-transitive`.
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

- RFC 9964; `draft-ietf-jose-pq-composite-sigs` (October 2026).
- `AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet`: `src/Microsoft.IdentityModel.Tokens/MlDsaSecurityKey.cs`, `SecurityAlgorithms.cs`; first present at tag `8.19.0`, absent at `8.18.0`.
- `dotnet/runtime`, `release/10.0`: `System.Security.Cryptography.Cose` reference source.
