# pqc-doctor-experimental

The sibling of [`pqc-doctor`](../PqcDoctor/README.md) that probes the post-quantum types .NET 10 still marks experimental. Its report has the same shape, the same `--json` and `--require` options and the same exit codes; only the capabilities differ. It is a supporting tool, not a recipe.

> **Experimental API.** This project opts in to `SYSLIB5006` in its own `PqcDoctor.Experimental.csproj`, to call `SlhDsa.IsSupported` and `CompositeMLDsa.IsSupported`. Both are `[Experimental("SYSLIB5006")]`, like every member of `SlhDsa` and `CompositeMLDsa`, so their names, behaviour and availability can change in a later .NET release. `pqc-doctor` itself stays stable API only, which is why these probes live in a separate executable.

```sh
dotnet run --project src/PqcDoctor.Experimental                                     # text report
dotnet run --project src/PqcDoctor.Experimental -- --json                           # the same fields as JSON
dotnet run --project src/PqcDoctor.Experimental -- --require SlhDsa,CompositeMLDsa  # exit code 1 if either is missing
```

## What it probes

- `SlhDsa.IsSupported`: SLH-DSA, the hash-based signature. On Windows the default CNG provider does not implement it, so expect "not supported" there ([research](../../docs/research/pqc-doctor-reasons.md)).
- `CompositeMLDsa.IsSupported`: whether the platform supports any composite ML-DSA algorithm, ML-DSA paired with a classical signature in one key. It says nothing about a particular pairing; `CompositeMLDsa.IsAlgorithmSupported` answers that, and this tool does not call it.
- The same crypto library, OS and build fields as `pqc-doctor`.

CI runs it on both runners and publishes the report. On Linux, in the Alpine image, it runs with `--require SlhDsa,CompositeMLDsa`; on Windows it runs without `--require`, as a report only.

The project shares `pqc-doctor`'s record, renderers and command line by compiling the same source files, not through a project reference ([ADR-0007](../../docs/decisions/ADR-0007-pqc-doctor-is-two-executables-sharing-linked-source.md)).
