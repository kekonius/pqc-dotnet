# pqc-dotnet

Recipes for making .NET 10 applications quantum-safe, using only the post-quantum types in `System.Security.Cryptography`: ML-KEM key wrapping, ML-DSA-signed JWTs, a crypto-agility layer, and hybrid TLS on Kestrel. Beside them sits `pqc-doctor`, a console probe that reports what the machine it runs on supports.

Each recipe is one small project under `src/`, with its own tests, benchmark and README. It references no other recipe, so you can copy it into your own code whole. Its README says what it protects against, what platform it needs, how to run it, what is experimental, and what it leaves out.

This code is educational and unaudited. Read it, test it and own it before you rely on it. [SECURITY.md](SECURITY.md) says more, and how to report a problem.

## Recipes

| Recipe | What it protects against |
| ------ | ------------------------ |
| [Hybrid TLS on Kestrel](src/HybridTls/README.md) | Traffic recorded today and decrypted later by a quantum computer: Kestrel negotiates X25519MLKEM768 as its TLS 1.3 key exchange, with no change to application code. |
| [Hybrid key wrapping](src/KeyWrapping/README.md) | A data key wrapped today and opened later: ECDH on P-256 beside ML-KEM-768, so the wrapped key holds as long as either holds, with tampering and algorithm downgrades refused. |
| [ML-DSA-signed JWTs](src/MlDsaJwt/README.md) | Tokens forged once ES256 and RS256 can be broken: tokens signed and validated with ML-DSA-65, with the algorithm pinned by the validator. PQC-only, by [ADR-0004](docs/decisions/ADR-0004-jwt-recipe-is-pqc-only.md). |
| [Crypto agility](src/CryptoAgility/README.md) | Data stored today and decrypted later, from the moment you rotate to the hybrid. Every envelope carries its algorithm id, so a system rotates from classical to hybrid to PQC-only without a format change. A read refuses any id off its allow-list, so nothing downgrades silently. |

Two tools sit beside the recipes. They protect nothing themselves, and they are two executables so that `pqc-doctor` stays stable API only ([ADR-0007](docs/decisions/ADR-0007-pqc-doctor-is-two-executables-sharing-linked-source.md)):

- [`pqc-doctor`](src/PqcDoctor/README.md) reports which post-quantum types the machine supports, and why a missing one is missing.
- [`pqc-doctor-experimental`](src/PqcDoctor.Experimental/README.md) probes the types .NET 10 still marks experimental (SLH-DSA, composite ML-DSA).

## Where PQC runs

.NET does not implement the post-quantum algorithms itself. It calls the operating system's crypto library, and every PQC type has a static `IsSupported` that the library answers.

- **Linux**: OpenSSL 3.5 or newer. Ubuntu 24.04 carries OpenSSL 3.0, and so do the default .NET image tags (`sdk:10.0`, `aspnet:10.0`), which are Ubuntu 24.04: PQC is unsupported there. The Alpine tags (`sdk:10.0-alpine`, `aspnet:10.0-alpine`) carry OpenSSL 3.5 ([research](docs/research/ubuntu-openssl-default-images.md), [research](docs/research/openssl-conf-hybrid-tls-alpine.md)).
- **Windows**: Windows 11 24H2 or later, or Windows Server 2025, patched to November 2025 or later ([research](docs/research/windows-pqc-requirements.md)). Post-quantum key exchange in TLS is a separate, machine-wide Schannel setting that ships switched off ([research](docs/research/windows-schannel-hybrid-tls.md)).
- **macOS**: .NET 10 has no post-quantum cryptography on macOS. `IsSupported` is false, and installing a newer OpenSSL with Homebrew does not change that, because .NET on macOS does not use OpenSSL ([research](docs/research/macos-pqc-dotnet10.md)). Run everything in the Alpine container instead.

### What is proven where

CI runs every test with `PQC_REQUIRED=1` on two runners, and the `main` branch requires both:

- **Linux**: the `sdk:10.0-alpine` image on GitHub's `ubuntu-24.04` runner. At the run below it was Alpine 3.24 with OpenSSL 3.5.10; the tag moves, and `pqc-doctor` reports what it carries now ([research](docs/research/openssl-conf-hybrid-tls-alpine.md)).
- **Windows**: GitHub's `windows-2025` runner, Windows Server 2025 build 26100, where .NET uses Windows CNG ([research](docs/research/windows-runner-pqc.md)).

The list of CI exceptions in [`docs/agents/issue-tracker.md`](docs/agents/issue-tracker.md#ci-exceptions) is empty. The table matches the [run on `main` at `ef68900`](https://github.com/kekonius/pqc-dotnet/actions/runs/48722164724): 535 of 535 tests passed on Linux, and 533 passed with 2 skipped on Windows.

| | Linux (Alpine, OpenSSL 3.5) | Windows Server 2025 |
| - | - | - |
| [Hybrid TLS](src/HybridTls/README.md) | CI: the default and the PQC-pinned profile | CI: Schannel with `x25519_mlkem768` first in the curve list. The PQC-pinned profile is an OpenSSL file with no Schannel counterpart: its 2 tests are about Linux only, and they skip here ([ADR-0006](docs/decisions/ADR-0006-os-scoped-skips-survive-pqc-required.md)) |
| [Hybrid key wrapping](src/KeyWrapping/README.md) | CI | CI |
| [ML-DSA-signed JWTs](src/MlDsaJwt/README.md) | CI | CI |
| [Crypto agility](src/CryptoAgility/README.md) | CI | CI |
| [`pqc-doctor`](src/PqcDoctor/README.md) | CI, with `--require MLKem,MLDsa` | CI, with `--require MLKem,MLDsa` |
| [`pqc-doctor-experimental`](src/PqcDoctor.Experimental/README.md) | CI, with `--require SlhDsa,CompositeMLDsa` | CI, as a report only, because the default CNG provider does not implement SLH-DSA ([research](docs/research/pqc-doctor-reasons.md)) |

Done by hand: the benchmarks, on one Linux laptop in the Alpine container. Each recipe's `RESULTS.md` under `benchmarks/` records the machine, OS, crypto library and .NET version.

Not verified yet:

- Windows 11 24H2 or 25H2. CI's Windows is Server 2025.
- The Docker route on a macOS host.
- Benchmarks on Windows.

To see what your machine supports:

```sh
dotnet run --project src/PqcDoctor
```

## Run the tests

On Linux or macOS, in the Alpine SDK image, from the repository root:

```sh
docker run --rm -e PQC_REQUIRED=1 -v "$PWD":/repo -w /repo mcr.microsoft.com/dotnet/sdk:10.0-alpine sh -c 'apk add --no-cache openssl && dotnet test'
```

On Windows, after doing once, as administrator, what the hybrid TLS tests need: `x25519_mlkem768` first in `Get-TlsEccCurve`, and an `openssl` 3.5 or newer on PATH ([On Windows](src/HybridTls/README.md#on-windows-schannel)):

```powershell
$env:PQC_REQUIRED = '1'; dotnet test
```

On a host without PQC support, the PQC tests skip and the run stays green, which proves nothing. `PQC_REQUIRED=1` turns every skip into a failure, so a green run with it set means the tests actually ran the algorithms. The one exception is a test about one OS's crypto library, such as the hybrid TLS recipe's OpenSSL-only pinned profile: on another OS it skips with its reason either way ([ADR-0006](docs/decisions/ADR-0006-os-scoped-skips-survive-pqc-required.md)).

On a Linux host the container writes `bin/` and `obj/` into your checkout as root. Delete them with `sudo` if a later build on the host complains.

## Research

Every claim a README makes about a platform or a standard comes from a findings file under [`docs/research/`](docs/research/), with its question, its primary sources and the date they were read:

- [PQC on macOS in .NET 10](docs/research/macos-pqc-dotnet10.md)
- [OpenSSL in Ubuntu 24.04 and the default .NET 10 image tags](docs/research/ubuntu-openssl-default-images.md)
- [OpenSSL groups through `OPENSSL_CONF` in the Alpine image](docs/research/openssl-conf-hybrid-tls-alpine.md)
- [Windows requirements for PQC in .NET 10](docs/research/windows-pqc-requirements.md)
- [Windows runner PQC capabilities](docs/research/windows-runner-pqc.md)
- [Windows Schannel X25519MLKEM768 on the hosted runner](docs/research/windows-schannel-hybrid-tls.md)
- [pqc-doctor reasons: CVE-2026-2673 and Windows CNG PQC](docs/research/pqc-doctor-reasons.md)
- [P-256 public point validation in the .NET 10 BCL](docs/research/p256-point-validation.md)
- [ML-DSA JWT snippet against Microsoft.IdentityModel](docs/research/ml-dsa-jwt-snippet.md)
- [ML-DSA JWT recipe: urgency, hybrid JOSE status, header size limits](docs/research/ml-dsa-jwt-recipe.md)

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) has the verify commands and the shape a recipe takes.
