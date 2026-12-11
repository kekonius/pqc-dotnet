# pqc-doctor

A console probe that reports which post-quantum types the machine it runs on supports, and why a missing one is missing. It is a supporting tool, not a recipe: it protects nothing itself, and CI runs it first on every runner so that a runner without ML-KEM or ML-DSA fails before any test.

```sh
dotnet run --project src/PqcDoctor                             # text report
dotnet run --project src/PqcDoctor -- --json                   # the same fields as JSON
dotnet run --project src/PqcDoctor -- --require MLKem,MLDsa    # exit code 1 if either is missing
```

## What it probes

- `MLKem.IsSupported` and `MLDsa.IsSupported`, the operating system's own answers.
- The crypto library: the OpenSSL version .NET loaded, with its patch level, on Linux; Windows CNG on Windows. On Linux it flags an OpenSSL version that CVE-2026-2673 affects (3.5.0 to 3.5.5, and 3.6.0 to 3.6.1), where a TLS server group list built with `DEFAULT` can select an unexpected group ([research](../../docs/research/pqc-doctor-reasons.md)).
- The OS description and build, on Windows with the update build revision, which tells one cumulative update from another.

Each unsupported capability carries a reason: an OpenSSL older than 3.5, a Windows build without the November 2025 update, or macOS, where .NET 10 has no PQC ([research](../../docs/research/pqc-doctor-reasons.md), [research](../../docs/research/macos-pqc-dotnet10.md)).

Exit codes: 0 when every capability named in `--require` is supported (or none is named), 1 when one is missing, 2 for a usage error or an unknown capability name. The report is printed either way.

## What is experimental

Nothing. This project uses stable API only and never opts in to `SYSLIB5006`. The experimental types (`SlhDsa`, `CompositeMLDsa`) are probed by its sibling, [`pqc-doctor-experimental`](../PqcDoctor.Experimental/README.md).
