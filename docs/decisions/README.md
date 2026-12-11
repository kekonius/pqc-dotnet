# Decisions

| ADR | Title | Status |
| --- | ----- | ------ |
| [ADR-0001](ADR-0001-key-wrapping-hybrid-uses-p256.md) | Hybrid key wrapping uses ECDH P-256 with ML-KEM-768 | Accepted |
| [ADR-0002](ADR-0002-agility-recipe-disposes-key-records.md) | The crypto-agility recipe disposes every key record it receives | Accepted |
| [ADR-0003](ADR-0003-agility-envelope-carries-payload-length.md) | The crypto-agility envelope header carries the payload length | Accepted |
| [ADR-0004](ADR-0004-jwt-recipe-is-pqc-only.md) | The JWT recipe signs with ML-DSA alone, a named PQC-only option | Accepted |
| [ADR-0005](ADR-0005-windows-ci-writes-the-ecc-curve-order-policy.md) | Windows CI enables the hybrid group through the ECC Curve Order policy as well as the cmdlet | Accepted |
| [ADR-0006](ADR-0006-os-scoped-skips-survive-pqc-required.md) | An OS-scoped test skips off its OS even under PQC_REQUIRED=1 | Accepted |
| [ADR-0007](ADR-0007-pqc-doctor-is-two-executables-sharing-linked-source.md) | pqc-doctor is two executables that share linked source files | Accepted |
