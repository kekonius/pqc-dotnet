# ADR-0001: Hybrid key wrapping uses ECDH P-256 with ML-KEM-768

- **Status**: Accepted
- **Date**: 2026-12-10

## Context

The key-wrapping recipe is hybrid ("Hybrid first" in CLAUDE.md): a classical key agreement and ML-KEM-768, both shared secrets combined through one HKDF call, so the wrapped key stays protected if either algorithm is broken. X25519 was the first choice for the classical half, because it is the classical half of X25519MLKEM768, the hybrid the TLS recipe negotiates.

.NET 10 has no X25519 in `System.Security.Cryptography`. The repo takes primitives from the BCL only, so X25519 from a package is ruled out.

The TLS recipe is not affected: there the operating system's TLS stack (OpenSSL or Schannel) performs X25519MLKEM768, not .NET.

## Decision

The key-wrapping recipe pairs ephemeral-static ECDH on NIST P-256 (`ECDiffieHellman` on `ECCurve.NamedCurves.nistP256`) with ML-KEM-768.

- Both shared secrets go through one HKDF-SHA-256 call in a fixed order: the ECDH secret first, then the ML-KEM secret. The HKDF `info` names the recipe and both algorithms.
- The algorithm identifier in the wrapped key's header names P-256 and ML-KEM-768, so a later pairing is a new identifier, not a format change.
- There is no ML-KEM-only option.

## Consequences

- The recipe stays on BCL primitives only, on Linux and on Windows.
- P-256 with ML-KEM-768 is the same pairing as the `secp256r1_mlkem768` TLS group (SecP256r1MLKEM768), so the recipe's classical half is a NIST curve, which suits teams with FIPS-aligned policies. The README still makes no FIPS claim.
- The P-256 ephemeral public key adds to the header: 65 bytes uncompressed, against 32 for X25519. The recipe's benchmark records the wrapped-key size.
- If a later .NET adds X25519 to the BCL, adding X25519 with ML-KEM-768 is a new algorithm identifier, recorded in a new ADR that supersedes this one.
- Before the recipe's README states that .NET 10 has no X25519, the claim gets a primary source (the `dotnet/runtime` reference source on `release/10.0`) under `docs/research/`.

## Amendment (2026-12-10): the combiner binds the public values

Amended before anything was built on this ADR; had anything been built on it, a superseding ADR would replace it instead.

The HKDF-SHA-256 input is extended. In this fixed order: the ECDH shared secret, the ML-KEM shared secret, the ephemeral P-256 public key, the recipient's P-256 public key, the ML-KEM ciphertext. The `info` still names the recipe and both algorithms. The secret order above is unchanged.

Why, from the threat model in `docs/security/key-wrapping.md` (threat I4a):

- **Point negation.** The raw P-256 ECDH secret is the x-coordinate of the shared point, so a negated ephemeral point (same x, opposite y) is on the curve and yields the identical ECDH secret. Inside the recipe the AEAD associated data catches it, but the derivation alone did not.
- **Liftability.** The combiner is the part readers copy on its own, and the crypto-agility recipe duplicates it inline. Lifted into a setting without AEAD over the header, a combiner that ignores the public values is not a robust hybrid combiner.

The crypto-agility recipe adopts the same layout, with a new shared fixed-input combiner vector. Any claim about how published designs (HPKE's DHKEM, X-Wing) bind public values is cited from a primary source under `docs/research/` before a README makes it.
