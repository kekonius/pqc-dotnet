# Contributing

Contributions are welcome as GitHub issues and pull requests against `main`. Open an issue first for anything larger than a fix, so the shape is agreed before the code is written. Commits follow conventional commits with an area scope, for example `fix(jwt): refuse a token with no kid`; the scopes are `tls`, `jwt`, `kem-wrap`, `agility`, `doctor`, `ci` and `docs`.

## Verify a change

Run these from the repository root. A change counts as verified when they pass on Linux and on Windows, both with `PQC_REQUIRED=1`.

```sh
dotnet build -warnaserror
dotnet format --verify-no-changes
```

Linux, and macOS through Docker, in the Alpine SDK image (OpenSSL 3.5: [research](docs/research/openssl-conf-hybrid-tls-alpine.md)):

```sh
docker run --rm -e PQC_REQUIRED=1 -v "$PWD":/repo -w /repo mcr.microsoft.com/dotnet/sdk:10.0-alpine sh -c 'apk add --no-cache openssl && dotnet test'
```

Windows (Windows 11 24H2 or later, or Windows Server 2025, patched to November 2025 or later: [research](docs/research/windows-pqc-requirements.md)). Once, as administrator, put `x25519_mlkem768` first in `Get-TlsEccCurve`, and put an `openssl` 3.5 or newer on PATH: the hybrid TLS tests need both ([On Windows](src/HybridTls/README.md#on-windows-schannel)).

```powershell
$env:PQC_REQUIRED = '1'; dotnet test
```

`PQC_REQUIRED=1` matters. On a host without PQC support the PQC tests skip and the run stays green, which proves nothing; with the variable set, every skip is a failure, except a test about one OS's crypto library on another OS, which skips with its reason ([ADR-0006](docs/decisions/ADR-0006-os-scoped-skips-survive-pqc-required.md)). The default .NET image tags (`sdk:10.0`) are such a host, because they carry OpenSSL 3.0 ([research](docs/research/ubuntu-openssl-default-images.md)), and so is macOS, which has no PQC in .NET 10 ([research](docs/research/macos-pqc-dotnet10.md)).

To run one test project, add `--project tests/<Name>.Tests` to `dotnet test`. CI runs the same steps on both platforms, starting with `pqc-doctor --require MLKem,MLDsa`.

## The shape of a recipe

A recipe is one piece of guidance a reader can copy into production code whole:

- `src/<Recipe>/`: one project. Its `public` types are the interface; everything else is `internal`.
- `tests/<Recipe>.Tests/`: its tests. A PQC test opens with the platform gate (`Pqc.RequireMLKem()` or `Pqc.RequireMLDsa()` from `tests/PlatformGate`, preceded by `Pqc.OnlyOnLinux(why)` for a test about one OS's crypto library), never with an early return or a skip of its own. Every control has a tamper test: flip one byte, and the operation must refuse.
- `benchmarks/<Recipe>.Benchmarks/`: a BenchmarkDotNet project, with figures recorded in `RESULTS.md` beside the machine, OS, crypto library version and .NET version that produced them.
- `src/<Recipe>/README.md` with five sections: what it protects against, what it needs, how to run it, what is experimental, and what it leaves out.

A recipe references no other recipe; `tests/Architecture.Tests` fails the build if one does.

## Rules every recipe keeps

- **Only `System.Security.Cryptography`.** No KEM, signature, cipher, hash or KDF is implemented here or taken from a package.
- **Hybrid first.** Where a classical algorithm protects something today, the recipe adds the post-quantum one beside it. A post-quantum-only variant is a separate, named option.
- **The algorithm travels with the output** as an identifier, so a recipe moves to another parameter set without a format change.
- **Experimental API is opted into per recipe.** .NET 10 marks unfinished PQC API `[Experimental]` under `SYSLIB5006`. A recipe that needs it opts in inside its own `.csproj`, beside a comment naming the member, and its README says so. `Directory.Build.props` never opts in.
- **No key material in git.** Tests generate their keys. Public known-answer vectors under `tests/**/Vectors/` are the one exception, each with its source beside it.
- **Every claim has a source.** A platform or standards claim in a README, this file or `SECURITY.md` links to a findings file under `docs/research/`. `tests/Architecture.Tests` fails on a paragraph that names an RFC, CVE, Windows KB or IETF draft without such a link.
- **No overclaiming.** The code is educational and unaudited ([SECURITY.md](SECURITY.md)), and no document says otherwise.

Changing one of these rules takes an architecture decision record under `docs/decisions/`.
