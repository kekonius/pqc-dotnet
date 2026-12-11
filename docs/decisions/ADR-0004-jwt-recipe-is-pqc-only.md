# ADR-0004 · The JWT recipe signs with ML-DSA alone, a named PQC-only option

- **Status**: Accepted
- **Date**: 2026-12-11
- **Area**: ML-DSA JWT recipe (`src/MlDsaJwt`)

## Context

CLAUDE.md's "Hybrid first" rule says that where a classical algorithm protects something today, a recipe adds PQC beside it, and that a PQC-only variant is a separate, named option. A JWT is protected today by a classical signature (ES256, RS256). Following the rule would mean a hybrid signature: ML-DSA and ECDSA under one `alg`.

Three facts stand against that (sources in `docs/research/ml-dsa-jwt-recipe.md` and `docs/research/ml-dsa-jwt-snippet.md`):

- **No standard hybrid JOSE signature exists.** `draft-ietf-jose-pq-composite-sigs` is at `-07` (2026-11-23), a JOSE WG document that has not reached Last Call. The IANA JOSE registry has no composite `alg`. The only registered ML-DSA values are RFC 9964's `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`. A composite token today is a draft format that can change under its readers. Microsoft.IdentityModel keeps its composite key type internal, and the BCL's `CompositeMLDsa` is `[Experimental]`.
- **Signatures are not exposed to harvest-now-decrypt-later.** NIST IR 8547 (final, October 2026) §3.1.2: "Unlike with encryption, where there is a threat of HNDL, an authentication system remains secure as long as the cryptographic algorithms and keys used to perform the authentication are secure when the authentication is performed." RFC 9958 §7 draws the same line between confidentiality and authentication. A recorded token gives an attacker nothing to decrypt later; a forgery needs a quantum computer at the time of the forgery.
- **A hybrid's second half buys little here.** The hybrid argument for key exchange is "it holds if either algorithm holds". For a token, the classical half's value is hedging a flaw in ML-DSA, and that hedge already exists operationally: the migration below keeps ES256 alive beside ML-DSA until ML-DSA is trusted.

The same sources set limits on the argument. RFC 9958 §7 and the NCSC both name long-lived signing keys and trust anchors as needing attention before a quantum computer exists. A JWT signing key lives far longer than any token it signs. So this ADR does not say token signing can wait indefinitely: it says a draft hybrid format is the wrong place to start.

## Options

| | ML-DSA alone (RFC 9964) | Composite ML-DSA + ECDSA (draft) | Two signatures, two tokens |
| --- | --- | --- | --- |
| Standard | RFC 9964, registered `alg` | Internet-Draft `-07` | Each part standard; the pairing is ad hoc |
| Library support | IdentityModel 8.19.0+, stable BCL `MLDsa` | IdentityModel internal; BCL `[Experimental]` | Stable, but the validator must require both |
| Holds if ML-DSA is broken | No (the migration keeps ES256 available) | Yes | Yes, if the validator requires both |
| Token size | ~4.6 KB | ~4.7 KB | ~4.9 KB, two tokens to carry |

## Decision

The recipe signs with pure ML-DSA, `ML-DSA-65` by default, empty context, per RFC 9964, and is named as a PQC-only option. It has no hybrid mode. When `draft-ietf-jose-pq-composite-sigs` becomes an RFC and both IdentityModel and the BCL type are stable, a composite option is a new, separately named recipe or option, recorded in an ADR that amends this one.

### Migration path from ES256

A service moves one validator at a time, never by trusting the token's header:

1. The issuer publishes both keys in its JWKS: the existing EC key and an ML-DSA key in the RFC 9964 shape, `{"kty":"AKP","alg":"ML-DSA-65","kid":"…","pub":"<base64url public key>"}`. The JWK thumbprint (RFC 9964 §6) hashes `alg`, `kty` and `pub`, in that order.
2. Each validator pins `ValidAlgorithms` in its own configuration: `[ES256]` until it is ready, then `[ES256, ML-DSA-65]` while issuance switches over, then `[ML-DSA-65]`. A validator never accepts an `alg` because a token names it.
3. The issuer switches to ML-DSA-65 once every validator accepts it, then retires the EC key from the JWKS once every ES256 token has expired.

The recipe itself validates against one configured parameter set and one key. Running two validators side by side, or a JWKS endpoint, is the caller's (the recipe's README says so).

### Over Microsoft.IdentityModel, with its types at the interface

The recipe does no JOSE encoding of its own. It issues and validates through `JsonWebTokenHandler` and `MlDsaSecurityKey` (Microsoft.IdentityModel 8.19.0 or later), and `ValidateAsync` returns IdentityModel's `TokenValidationResult`. That makes it the first recipe with a runtime package beyond the BCL, and an exception to the pack's rule that a recipe's interface speaks bytes, BCL key types and small records.

- **Why not hand-written JOSE.** Token validation is more than a signature check: `alg` handling, `none`, `kid`, issuer, audience, lifetime and skew. A hand-written validator is where JWT vulnerabilities live. IdentityModel is the library ASP.NET Core's `JwtBearer` already validates with, so a reader's existing validation pipeline is the one this recipe configures. It is a JOSE library, not a primitive: the signature is computed by the BCL's `MLDsa`, so "BCL only" holds (spec #1).
- **Why its result type.** A caller that already handles `TokenValidationResult` (claims, `SecurityToken`, the exception) keeps doing so. A recipe-owned record would copy part of it and drop the rest.
- **What comes with it** (all in the README and `docs/research/ml-dsa-jwt-snippet.md`): a version floor of 8.19.0, checked at run time; a direct pin of `Microsoft.Bcl.Cryptography` 10.0.16 while IdentityModel 8.25.0 brings in a vulnerable 10.0.2; no injectable validation clock (`TokenValidationParameters.TimeProvider` is `internal`); and a process-wide provider cache that would hold a clone of the private key, which the recipe turns off at about 1.6 ms per issued token (`benchmarks/MlDsaJwt.Benchmarks/RESULTS.md`).
- **The guard.** `Architecture.Tests` fails if the recipe takes any package beyond these two.

## Consequences

- The recipe uses stable API only: `MLDsa` from the BCL and `MlDsaSecurityKey` from IdentityModel 8.19.0+. No `SYSLIB5006` opt-in.
- A token is about 4.6 KB instead of about 0.3 KB. It fits in an `Authorization` header under every default limit checked, but not in one browser cookie (`benchmarks/MlDsaJwt.Benchmarks/RESULTS.md`).
- If ML-DSA is broken classically, tokens signed with it are forgeable; the mitigation is the migration path run backwards, which keeps ES256 deployable until then.
- "Hybrid first" stays the rule. This is the named exception the rule allows, recorded here, not a change to the rule.

**Trade-off accepted:** no protection against a classical break of ML-DSA inside a single token, in exchange for a standard, registered format that stable libraries support today.

## Related

- `docs/research/ml-dsa-jwt-recipe.md` (HNDL sources, composite-draft status, size limits)
- `docs/research/ml-dsa-jwt-snippet.md` (the compiled IdentityModel spike, RFC 9964 examples)
- `src/MlDsaJwt/README.md`
- CLAUDE.md, "Hybrid first"
