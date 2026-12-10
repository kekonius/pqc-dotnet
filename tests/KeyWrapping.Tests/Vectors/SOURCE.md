# Known-answer vectors

Public test vectors, never produced by this repo's code. The decapsulation key in them protects nothing.

## mlkem768-decapsulation.json

- **Source**: NIST ACVP-Server, https://github.com/usnistgov/ACVP-Server
- **File**: `gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json`
- **Commit**: `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (2026-12-01)
- **Test group**: `tgId` 5, `function` `decapsulation`, `parameterSet` `ML-KEM-768`, `testType` `VAL`
- **Test cases**: `tcId` 86 (valid decapsulation) and `tcId` 87 (modified ciphertext: `k` is the FIPS 203 implicit-rejection value)
- **Fields kept**: `dk` (expanded decapsulation key, 2400 bytes), `c` (ciphertext, 1088 bytes), `k` (expected shared secret, 32 bytes), hex as in the source. The `ek` and `deferred` fields were dropped; the values kept are unchanged.
- **Extracted with**: `jq` from the file above, selecting the two test cases by `tcId`.
