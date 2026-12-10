# ADR-0003 · The crypto-agility envelope header carries the payload length

- **Status**: Accepted
- **Date**: 2026-12-10
- **Area**: Crypto-agility recipe, envelope format version 1

## Context

The #15 brief lists the envelope's fields as format version, algorithm id, key id, member header, nonce, ciphertext and tag. The same brief, and decisions 4 and 9 of `docs/security/agility-envelope.md`, require the parse to use exact lengths, to refuse trailing bytes, and to do all of it before any key agreement. The payload is variable-length. Without a length field, the total length is the only thing that says where the ciphertext ends, so a trailing byte simply becomes one more byte of ciphertext and is caught only by the AES-GCM tag, after key agreement. For the same reason, one member's envelope relabelled with another member's id can parse cleanly whenever the payload is long enough to cover the difference in member-header size (T2).

## Options

| Dimension | 4-byte payload length in the header | No length field (the brief's list) |
| --- | --- | --- |
| Trailing bytes refused before key agreement | Yes | No: caught by the tag, after ECDH and decapsulation |
| T2 (member header under another id) refused at parse | Always | Only when the payload is shorter than the size difference |
| Envelope size | +4 bytes per envelope | Baseline |
| Redundancy | The total length must agree with it, which is one more check | None |

A storage attacker appends a byte to a hybrid envelope. With the field, the read refuses it as `Malformed` without touching a private key. Without it, the recipient's P-256 private key meets the (valid) ephemeral point and the ML-KEM key decapsulates, and only then does the tag fail.

## Decision

Format version 1 puts a 4-byte big-endian payload length after the key id, before the member header. It is part of the header and therefore of the AES-GCM associated data. The parse checks it against the registry's maximum and requires the total length to equal the member's fixed overhead plus the key id plus this length. Fixed overheads: classical 101 bytes, hybrid 1189, PQC-only 1124.

## Rationale

The brief's parse requirements (exact lengths, no trailing bytes, before any key agreement) are its security properties; its field list is the means. Where they conflict, the property wins: refusing on public bytes keeps attacker input away from private keys, which is the whole point of the key-wrapping model's parse rules (key-wrapping S3, T2) that this recipe inherits.

## Consequences

- Every envelope is 4 bytes larger than the brief's list implies; the README's overhead table and its test include them.
- Changing or removing the field is a new format version.
- The #15 brief's field list is out of date on this point; this ADR and the threat model's decision 4 amendment are the record.

**Trade-off accepted:** 4 bytes per envelope and a redundant length that must agree with the total, in exchange for refusing malformed envelopes before any key agreement.

## Related

- `docs/security/agility-envelope.md`, decisions 4, 9 and 14
- `docs/security/key-wrapping.md`, parse rules
- `src/CryptoAgility/EnvelopeLayout.cs`, `src/CryptoAgility/EnvelopeCipher.cs` (`Parse`)
