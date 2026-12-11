# Project invariants

Rules this repo holds on top of `code-review`'s invariant baseline (interface bypass, layer inversion, non-idempotent consumer, foreign write, secrets in code, test shape). `code-review` pastes every entry into its Architecture sub-agent and treats a breach exactly as it treats a baseline breach.

Write each entry as one line in the baseline's shape: **Name**: the breach to look for, with the concrete forms it takes in this codebase.

## Invariants

- **Hand-rolled primitive**: a KEM, signature, cipher, hash, MAC or KDF implemented in this repo, or taken from outside `System.Security.Cryptography` (BouncyCastle, a liboqs binding, a "PQC" NuGet package).
- **Unguarded PQC call**: a path that reaches `MLKem`, `MLDsa`, `SlhDsa` or `CompositeMLDsa` with no `IsSupported` check ahead of it, so an unsupported host fails with a bare `PlatformNotSupportedException` instead of the recipe's own clear error.
- **Silent downgrade**: a fall back to a classical-only algorithm when the PQC or hybrid one is unsupported or fails, without an explicit, configured opt-in; a verifier that takes the algorithm from the incoming header instead of its own configuration, or accepts one it was not configured for.
- **Unlabelled output**: a wrapped key, envelope or signature written without an algorithm id and a key id in its header; a reader that infers the algorithm from a length.
- **Unbound header**: header fields (algorithm identifier, key identifier, KEM ciphertext) that are neither AEAD associated data nor HKDF `info`, so they can be swapped without the operation failing.
- **Raw shared secret**: an ML-KEM or ECDH shared secret used directly as a cipher key; a hybrid secret built by XOR or bare concatenation instead of both secrets going through the combiner: in a fixed order, through one HKDF call whose `info` names the recipe and both algorithms.
- **Nonce reuse**: an AES-GCM nonce that is constant, static, time-derived, or used twice under one key, rather than drawn from `RandomNumberGenerator` for that single encryption.
- **Variable-time comparison**: a tag, MAC, shared secret or derived key compared with `==`, `SequenceEqual` or `Equals` instead of `CryptographicOperations.FixedTimeEquals`.
- **Secret lifetime**: a shared secret, seed, private key or derived key left in a `byte[]` that no `finally` clears with `CryptographicOperations.ZeroMemory`; a key object (`MLKem`, `MLDsa`, `AesGcm`) outside a `using`; a secret in a `string`, a log line, an exception message or test output.
- **Experimental creep**: `SYSLIB5006` suppressed in `Directory.Build.props`, in a `#pragma`, or in a recipe whose README lacks the "Experimental API" notice; an opt-in with no comment naming the member that needs it.
- **Unsourced vector**: a known-answer vector with no source recorded beside it (the NIST ACVP file and test case), or an "expected" value produced by this repo's own code.
- **Silent skip**: a PQC test that returns early or passes when `IsSupported` is false instead of going through the platform gate; a skip outside the gate, an `Assert.Skip` or `Assert.SkipUnless` on the OS included (an OS-scoped test opens with `Pqc.OnlyOnLinux`, the one skip `PQC_REQUIRED=1` leaves in place: ADR-0006); a CI job that runs the tests without `PQC_REQUIRED=1`.
- **Overclaim**: a README, comment or post that calls a recipe production-ready, audited, quantum-proof or FIPS-validated; a benchmark figure without the machine, OS, crypto library version and .NET version that produced it.
