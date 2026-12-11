# Known-answer vectors

Public test vectors, never produced by this repo's code. The private key in them is the all-zeros seed and protects nothing.

## rfc9964-a1-ml-dsa-65.json

- **Source**: RFC 9964, "ML-DSA for JSON Object Signing and Encryption (JOSE) and CBOR Object Signing and Encryption (COSE)", May 2026, https://www.rfc-editor.org/rfc/rfc9964.txt
- **Retrieved**: 2026-12-11; SHA-256 of the `.txt` file retrieved: `8c42035b948301b197d431de8b3f40019bdaa3bb40150dc523306923948f34cf`
- **Section**: Appendix A.1 (JOSE), the ML-DSA-65 example (Figure 4)
- **Fields**: all of them, unchanged: `priv` (the 32-byte seed, hex), `jwk` (`kid`, `kty`, `alg`, `pub`, `priv`), `jws` (compact), `raw_to_be_signed` (hex of the JWS signing input), `raw_signature` (3309 bytes, hex) and `raw_public_key` (1952 bytes, hex). A `source` object naming this section was added at the top.
- **Extracted with**: a script that took the example's lines from the `.txt`, joined the string values the RFC wraps across lines, and parsed the result as JSON. Nothing was retyped.
- **What it is a known answer for**: seed to public key, ML-DSA-65 verification of the JWS signing input with an empty context (RFC 9964 Section 5), and the JWK thumbprint that is the `kid` (Section 6). Its payload is plain text, not a claims set, so `JsonWebTokenHandler` refuses it as a JWT (`docs/research/ml-dsa-jwt-snippet.md`): the tests verify it with `MLDsa` directly.
