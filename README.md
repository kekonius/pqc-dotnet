# pqc-dotnet

Recipes for making .NET 10 applications quantum-safe, using only the post-quantum types in `System.Security.Cryptography`: ML-KEM key wrapping, ML-DSA-signed JWTs, a crypto-agility layer, and hybrid TLS on Kestrel. Beside them sits `pqc-doctor`, a console probe that reports what the machine it runs on supports.

Each recipe is one small project under `src/`, with its own tests, benchmark and README. It references no other recipe, so you can copy it into your own code whole. Its README says what it protects against, what platform it needs, how to run it, what is experimental, and what it leaves out.

This code is educational and unaudited. Read it, test it and own it before you rely on it. [SECURITY.md](SECURITY.md) says more, and how to report a problem.

## Where PQC runs

.NET does not implement the post-quantum algorithms itself. It calls the operating system's crypto library, and every PQC type has a static `IsSupported` that the library answers.

- **Linux**: OpenSSL 3.5 or newer. Ubuntu 24.04 carries OpenSSL 3.0, and so do the default .NET image tags (`sdk:10.0`, `aspnet:10.0`), which are Ubuntu 24.04: PQC is unsupported there. The Alpine tags (`sdk:10.0-alpine`, `aspnet:10.0-alpine`) carry OpenSSL 3.5 ([research](docs/research/ubuntu-openssl-default-images.md), [research](docs/research/openssl-conf-hybrid-tls-alpine.md)).
- **Windows**: Windows 11 24H2 or later, or Windows Server 2025, patched to November 2025 or later ([research](docs/research/windows-pqc-requirements.md)). Post-quantum key exchange in TLS is a separate, machine-wide Schannel setting that ships switched off ([research](docs/research/windows-schannel-hybrid-tls.md)).
- **macOS**: .NET 10 has no post-quantum cryptography on macOS. `IsSupported` is false, and installing a newer OpenSSL with Homebrew does not change that, because .NET on macOS does not use OpenSSL ([research](docs/research/macos-pqc-dotnet10.md)). Run everything in the Alpine container instead.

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

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) has the verify commands and the shape a recipe takes.
