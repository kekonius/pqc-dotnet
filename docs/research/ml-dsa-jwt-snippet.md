# ML-DSA JWT snippet against Microsoft.IdentityModel

- **Question**: does the `dotnet-pqc` skill's TOKENS.md snippet compile and run, does `TokenValidationParameters` accept a `TimeProvider`, does RFC 9964 carry a complete example usable as a known answer, and does `MlDsaSecurityKey` leave the `MLDsa` it is given undisposed? (#10)
- **Retrieved**: 2026-12-11
- **Sources**:
  - A throwaway console app, compiled and run in the image below. It is not in the repo, so its results are reproduced here as the program printed them, together with the code that matters (the snippet) and each check's inputs.
  - `AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet` at tags `8.19.0` and `8.25.0`, under `src/Microsoft.IdentityModel.Tokens/`:
    - `MlDsaSecurityKey.cs`: https://github.com/AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet/blob/8.19.0/src/Microsoft.IdentityModel.Tokens/MlDsaSecurityKey.cs and https://github.com/AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet/blob/8.25.0/src/Microsoft.IdentityModel.Tokens/MlDsaSecurityKey.cs
    - `TokenValidationParameters.cs`: https://github.com/AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet/blob/8.19.0/src/Microsoft.IdentityModel.Tokens/TokenValidationParameters.cs and https://github.com/AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet/blob/8.25.0/src/Microsoft.IdentityModel.Tokens/TokenValidationParameters.cs
    - `Validators.cs`: https://github.com/AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet/blob/8.19.0/src/Microsoft.IdentityModel.Tokens/Validators.cs and https://github.com/AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet/blob/8.25.0/src/Microsoft.IdentityModel.Tokens/Validators.cs
    - `Microsoft.IdentityModel.Tokens.csproj`: https://github.com/AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet/blob/8.25.0/src/Microsoft.IdentityModel.Tokens/Microsoft.IdentityModel.Tokens.csproj
  - RFC 9964, "ML-DSA for JSON Object Signing and Encryption (JOSE) and CBOR Object Signing and Encryption (COSE)", May 2026, Standards Track: https://www.rfc-editor.org/rfc/rfc9964.txt
  - GitHub advisory GHSA-jhxf-6qff-p2jg (CVE-2026-128145), published 2026-12-10: https://github.com/advisories/GHSA-jhxf-6qff-p2jg

## Environment

| Field | Value |
| ----- | ----- |
| Image | `mcr.microsoft.com/dotnet/sdk:10.0-alpine` (`sha256:044eb0d119adb0b9f8a2a9ad039742d61aa70ff17a8e9d67648464250da0193e`) |
| Alpine | 3.24.4 |
| OpenSSL | `libcrypto3-3.5.10-r0` |
| .NET SDK / runtime | 10.0.405 / Microsoft.NETCore.App 10.0.16 |
| `MLDsa.IsSupported` | `True` |

## Package resolution

The app referenced `Microsoft.IdentityModel.JsonWebTokens` directly. With `Version="8.*"`, `dotnet list package --include-transitive` reported:

```
   Top-level Package                            Requested   Resolved
   > Microsoft.IdentityModel.JsonWebTokens      8.*         8.25.0

   Transitive Package                                           Resolved
   > Microsoft.Bcl.Cryptography                                 10.0.2
   > Microsoft.Extensions.DependencyInjection.Abstractions      8.0.0
   > Microsoft.Extensions.Logging.Abstractions                  8.0.0
   > Microsoft.IdentityModel.Abstractions                       8.25.0
   > Microsoft.IdentityModel.Logging                            8.25.0
   > Microsoft.IdentityModel.Tokens                             8.25.0
```

The same app pinned to `8.19.0`, the first release with `MlDsaSecurityKey`, gave the same results for every check in this file. The only difference was `Microsoft.IdentityModel.Tokens` resolving to 8.19.0.

**The transitive `Microsoft.Bcl.Cryptography` 10.0.2 fails a `-warnaserror` build.** `Microsoft.IdentityModel.Tokens` references it (`Microsoft.IdentityModel.Tokens.csproj` at `8.25.0`). GHSA-jhxf-6qff-p2jg lists `Microsoft.Bcl.Cryptography` `>= 10.0.0, <= 10.0.15` as vulnerable and 10.0.16 as fixed, so NuGet raises `NU1903`, and `dotnet build -warnaserror` turns it into `error NU1903` and fails. Adding a direct `<PackageReference Include="Microsoft.Bcl.Cryptography" Version="10.0.16" />` made the same build succeed. The repo's verify command builds with `-warnaserror`, so the recipe (#13) needs that pin until an IdentityModel release raises its own reference.

## The snippet as it compiled

The TOKENS.md snippet compiled unchanged on 8.19.0 and on 8.25.0, with no `SYSLIB5006` opt-in. The only additions were the `using` lines and the top-level statements around it:

```csharp
using System.Security.Cryptography;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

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

Run output:

```
IsValid: True
Header: {"alg":"ML-DSA-65","kid":"2026-12-a","typ":"JWT"}
Token length: 4607, signature b64url length: 4412
```

The 4412-character signature matches the size table in TOKENS.md.

### Refusals

Each case ran against the same key and parameters:

| Change to a valid ML-DSA-65 token | `IsValid` | Exception |
| --------------------------------- | --------- | --------- |
| Header `alg` swapped to `ML-DSA-44` (token has a `kid`) | `False` | `SecurityTokenInvalidSignatureException` |
| Same swap, `ValidAlgorithms` also allowing ML-DSA-44 | `False` | `SecurityTokenInvalidSignatureException` |
| One signature byte flipped | `False` | `SecurityTokenInvalidSignatureException` |
| Untouched token without a `kid`, `ValidAlgorithms = [MlDsa44]` | `False` | `SecurityTokenSignatureKeyNotFoundException` (IDX10517) |
| Header `alg` swapped to `ML-DSA-44` (token without a `kid`) | `False` | `SecurityTokenSignatureKeyNotFoundException` (IDX10517) |

Every tampered token was refused, and so was the untouched token whose `alg` the verifier did not allow. No case raised an algorithm-specific exception: the handler reports the refusal as a signature failure or as no matching key, and which one depends on whether the token carries a `kid`. A tamper test should therefore assert `IsValid == false`, not a particular exception type.

## Answers

### Does the snippet compile as written?

**Yes**, on 8.19.0 and 8.25.0, without an experimental opt-in. It issues and validates an ML-DSA-65 token on Alpine (see above).

### Does `TokenValidationParameters` accept a `TimeProvider`?

**No, not publicly.** At both tags, `TokenValidationParameters.cs` declares the property `internal`:

```csharp
internal TimeProvider TimeProvider { get; set; } = TimeProvider.System;
```

Lifetime validation in `Validators.cs` reads `validationParameters.TimeProvider.GetUtcNow()`, but application code can't set it. Reflection over the public properties found only `ClockSkew`, `LifetimeValidator`, `RequireExpirationTime` and `ValidateLifetime`. `SecurityTokenDescriptor` has no public `TimeProvider` property either.

The public way to inject a clock is the `LifetimeValidator` delegate, which replaces the default check (`Validators.cs`: `if (validationParameters.LifetimeValidator != null)`). In the spike, a delegate that compared `exp` against a `TimeProvider` 10 minutes ahead refused a 5-minute token with `SecurityTokenInvalidLifetimeException`. The same delegate on the system clock accepted it. At issuance, the times come from the descriptor's `Expires` (and `IssuedAt` and `NotBefore`), which the caller can fill from a `TimeProvider`.

### Does RFC 9964 include a complete example token usable as a known answer?

**Yes, as a JWS for each parameter set, but not as a JWT.** Appendix A.1 has three complete JOSE examples: ML-DSA-44, ML-DSA-65 and ML-DSA-87. Each has a JWK with `kid`, `kty: "AKP"`, `alg`, `pub` and `priv`, plus a compact `jws`. The text wraps them across lines but leaves nothing out. Every example uses the all-zeros 32-byte seed (`"priv": "AAAA…AAA"`, 43 characters), and the header is `{"alg":"ML-DSA-NN","kid":"<thumbprint>"}`. The payload is the plain text `It’s a dangerous business, Frodo, going out your door.`, not a JSON claims set. (The figures in Section 3 are truncated; Appendix A is not.)

Spike results for each of the three:

| Check | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
| ----- | --------- | --------- | --------- |
| `pub` length | 1312 B | 1952 B | 2592 B |
| Signature length | 2420 B | 3309 B | 4627 B |
| `ImportMLDsaPrivateSeed(zeros).ExportMLDsaPublicKey()` equals `pub` | True | True | True |
| `MLDsa.VerifyData(ASCII(header.payload), signature)` with empty context | True | True | True |
| `MlDsaSecurityKey.ComputeJwkThumbprint()` (base64url) equals `kid` | True | True | True |
| `JsonWebTokenHandler.ValidateTokenAsync` | False: `ArgumentException` IDX14101 | same | same |

So the examples are known answers for seed to public key, JWS signature verification and the AKP thumbprint. They can't be fed through `JsonWebTokenHandler`, which refused all three with IDX14101 ("Unable to decode the payload … as Base64Url encoded string"); a plain-text payload is not a JWT. The same happened when the RFC's JWK was given to the handler as a `JsonWebKey`. A recipe test that wants to exercise the handler on a known answer has to verify the RFC's JWS with `MLDsa` directly, or sign its own token.

The vectors are public (RFC text, all-zeros seed). Under the repo's rules they can go under `tests/**/Vectors/` with RFC 9964 Appendix A.1 named as their source beside them.

Supporting statements in the RFC, checked against the skill:

- Section 4: "the priv parameter MUST be the seed and MUST have a length of 32 bytes."
- Section 5: "The ctx parameter MUST be the empty string for ML-DSA-44, ML-DSA-65, and ML-DSA-87."
- Section 6: the JWK thumbprint's required members are `kty`, `alg` and `pub`, hashed in lexicographic order `alg`, `kty`, `pub`.
- Section 7.2: HashML-DSA is not specified; supporting it "would require the registration of additional algorithms."
- Sections 8.1.1 and 8.1.4: the COSE algorithms are registered as -48, -49 and -50, and the JOSE algorithms as `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`.

### Does `MlDsaSecurityKey` leave the `MLDsa` it is given undisposed?

**Yes.** `MlDsaSecurityKey` itself implements `IDisposable`. At both tags, `Dispose(bool)` disposes the `MLDsa` only when `_ownsMlDsa` is true, and that flag is set only by the internal constructor that builds the key from a `JsonWebKey`. The public `MlDsaSecurityKey(MLDsa mlDsa)` constructor documents: "The caller is responsible for the lifetime of this instance; disposing the key does not dispose the MLDsa."

In the spike, an `MLDsa` given to a key that then signed and validated a token, followed by `key.Dispose()` and a full GC, still signed afterwards (no `ObjectDisposedException`).

## Limits

- One image digest, two IdentityModel versions (8.19.0 and 8.25.0). Versions in between weren't run; the source files cited agree at both ends.
- Windows wasn't run. The snippet uses no platform-specific API beyond `MLDsa`, which the Windows runner supports (`windows-runner-pqc.md`), but this file doesn't prove it there.
- The `Microsoft.Bcl.Cryptography` advisory was published the day before this check. A later IdentityModel release may raise its reference and make the pin unnecessary.
- The exception types in the refusals table are observed behaviour, not a documented contract.

## Verdict

- The TOKENS.md snippet **compiles and runs unchanged** on `Microsoft.IdentityModel.JsonWebTokens` 8.19.0 and 8.25.0, on `sdk:10.0-alpine` with OpenSSL 3.5.10.
- `TokenValidationParameters` **has no public `TimeProvider`**. Inject time through `LifetimeValidator`.
- RFC 9964 Appendix A.1 **has complete JWS examples** for ML-DSA-44, ML-DSA-65 and ML-DSA-87. They are known answers for seed, signature and thumbprint, but not JWTs that `JsonWebTokenHandler` accepts.
- `MlDsaSecurityKey(MLDsa)` **does not dispose** the `MLDsa`. The key is itself `IDisposable`, and owns the `MLDsa` only when it was built from a `JsonWebKey`.
- A direct reference to IdentityModel 8.25.0 brings in `Microsoft.Bcl.Cryptography` 10.0.2, which **fails `-warnaserror` with NU1903**. Pin `Microsoft.Bcl.Cryptography` 10.0.16.
