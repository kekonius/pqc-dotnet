# ML-DSA JWT benchmark results

One run, on one laptop, in a container. Treat the figures as an order of magnitude for your own hardware, not a promise.

## Machine

| Field | Value |
| ----- | ----- |
| Recorded | 2026-12-11 |
| CPU | Intel Core i7-1065G7 @ 1.30 GHz, 4 cores / 8 threads (a laptop, not a server) |
| Host OS | Fedora 44, Linux kernel 7.3.6-200.fc44.x86_64, Docker 29.10.1 |
| Container image | `mcr.microsoft.com/dotnet/sdk:10.0-alpine` (`sha256:044eb0d119adb0b9f8a2a9ad039742d61aa70ff17a8e9d67648464250da0193e`, Alpine Linux 3.24.4) |
| Crypto library | OpenSSL 3.5.10 (`libcrypto3-3.5.10-r0`) |
| .NET | SDK 10.0.405, runtime 10.0.16, X64 RyuJIT x86-64-v4 |
| Packages | Microsoft.IdentityModel.JsonWebTokens 8.25.0, Microsoft.Bcl.Cryptography 10.0.16 |
| Tool | BenchmarkDotNet 0.15.8, default job, `MemoryDiagnoser` |

## Inputs

One token per operation, with the recipe's own claims (`iss`, `aud`, `iat`, `nbf`, `exp`) plus six typical access-token claims (`sub`, `scope`, `tid`, `azp`, `roles`, `jti`; `Claims.Typical`). Keys are generated per run: ML-DSA-65 and ECDSA P-256.

## Time

| Operation | Mean | Error | StdDev | Ratio to ES256 issue | Allocated (managed) |
| --------- | ---: | ----: | -----: | -------------------: | ------------------: |
| Issue, ES256 (handler directly, provider cache off) | 34.7 µs | 0.7 µs | 1.1 µs | 1.00 | 10.07 KB |
| Issue, ML-DSA-65 (the recipe: provider cache off) | 2,900.8 µs | 57.8 µs | 133.9 µs | 83.6 | 21.93 KB |
| Issue, ML-DSA-65 (handler directly, IdentityModel's default provider cache) | 1,332.5 µs | 26.2 µs | 48.6 µs | 38.4 | 16.29 KB |
| Validate, ES256 (provider cache off) | 79.6 µs | 0.4 µs | 0.3 µs | 2.3 | 7.52 KB |
| Validate, ML-DSA-65 (the recipe: provider cache off) | 281.3 µs | 2.0 µs | 1.7 µs | 8.1 | 11.70 KB |
| Validate, ML-DSA-65 (IdentityModel's default provider cache) | 267.7 µs | 3.6 µs | 3.2 µs | 7.7 | 7.35 KB |

BenchmarkDotNet removed between 2 and 6 high outliers per case; the laptop ran at a 1.33 GHz maximum clock.

**What the recipe pays for its key lifetime.** With the provider cache off, each issue builds a fresh signature provider, which clones the key (seed export and re-import), and `MlDsaSecurityKey` probes for a private key by signing a one-byte message. That is about 1.6 ms per issued token on this machine, roughly doubling the cost of issuing. In exchange, no copy of the private key outlives the call (the recipe's README, "What it protects against"). Validation needs only the public key and costs about the same either way. An issuer that signs many tokens a second and accepts a cached clone of its key can take the cached path. That is a decision about key lifetime, not about speed alone.

## Size

Printed by `Program.cs` before the timed runs; deterministic for a given claim set.

| Algorithm | Claims | Token | Signature segment | `Authorization: Bearer <token>` line |
| --------- | ------ | ----: | ----------------: | -----------------------------------: |
| ES256 | recipe's only | 275 B | 86 chars | 297 B |
| ML-DSA-65 | recipe's only | 4607 B | 4412 chars | 4629 B |
| ES256 | typical | 570 B | 86 chars | 592 B |
| ML-DSA-65 | typical | 4902 B | 4412 chars | 4924 B |

The ML-DSA-65 signature is 3309 bytes (FIPS 204), 4412 base64url characters. The signature costs 4326 bytes more than ES256's, whatever the claims.

### Against common limits

Defaults and their sources are in [`docs/research/ml-dsa-jwt-recipe.md`](../../docs/research/ml-dsa-jwt-recipe.md). Headroom below is for the typical-claims token (a 4924-byte `Authorization` line, a 4902-byte cookie value).

| Where the token goes | Limit (default) | Fits? | Headroom |
| -------------------- | --------------- | ----- | -------: |
| nginx, one header line (`large_client_header_buffers 4 8k`) | 8192 B | Yes | 3268 B |
| HTTP.sys / IIS, one header (`MaxFieldLength`) | 16384 B | Yes | 11460 B |
| HTTP.sys / IIS, request line plus all headers (`MaxRequestBytes`) | 16384 B | Yes, shared with every other header | 11460 B before any other header |
| Kestrel, all request headers (`MaxRequestHeadersTotalSize`) | 32768 B | Yes | 27844 B |
| AWS ALB, single header | 16 K | Yes | |
| Azure Application Gateway, HTTP/2 header field | 8 KB | Yes | 3268 B |
| One browser cookie, RFC 6265 guaranteed minimum (name + value + attributes) | 4096 B | **No** | -806 B before the name and attributes |
| One browser cookie, RFC 6265bis draft hard cap (name + value) | 4096 B | **No**: the browser drops it silently | -806 B before the name |

The limits are documented defaults, not measured; a proxy, CDN or WAF in your path may be tighter. Production tokens with more claims are larger than these.

## Reproduce

```sh
docker run --rm -v "$PWD":/src:ro mcr.microsoft.com/dotnet/sdk:10.0-alpine sh -c \
  'cp -r /src /work && cd /work && dotnet run -c Release --project benchmarks/MlDsaJwt.Benchmarks -- --filter "*"'
```
