# ADR-0007 · pqc-doctor is two executables that share linked source files

- **Status**: Accepted
- **Date**: 2026-12-11
- **Area**: `pqc-doctor` (`src/PqcDoctor`) and the experimental probes (`src/PqcDoctor.Experimental`)

## Context

Spec #1 asks for two things that pull against each other. `pqc-doctor` uses stable API only, so it proves by building that it needs no `SYSLIB5006` opt-in. The probes for `SlhDsa` and `CompositeMLDsa`, whose every member is `[Experimental("SYSLIB5006")]`, ship as "a second executable with the same report shape and `--require` option", and `pqc-doctor` holds no `ProjectReference` to it, so the `Architecture.Tests` rule "no `ProjectReference` under `src/`" applies without exception.

The rule exists so that a reader can lift a recipe out whole. These two projects are supporting tools, not recipes: nobody copies `pqc-doctor` into production code. But the rule is written over every project under `src/`, and a carve-out for tools would weaken the one check that keeps recipes independent.

"The same report shape" means the capability record, its text and JSON renderers, the command line with `--require`, and the per-OS reasons: about six files.

## Options

| | Linked `<Compile Include>` | A shared library project under `src/` | Copy the files | One executable with a flag |
| --- | --- | --- | --- | --- |
| Keeps the no-`ProjectReference` rule whole | Yes | No: both executables reference it | Yes | Yes |
| `pqc-doctor` stays stable API only | Yes | Yes | Yes | No: it compiles the experimental calls |
| One copy of the report code | Yes | Yes | No: two copies drift | Yes |
| Visible in a diff | The experimental `.csproj` lists every shared file | A new project | Every change twice | – |

## Decision

Two executables. `src/PqcDoctor` (assembly `pqc-doctor`) probes `MLKem` and `MLDsa` and never opts in. `src/PqcDoctor.Experimental` (assembly `pqc-doctor-experimental`) opts in to `SYSLIB5006` in its own `.csproj`, beside a comment naming `SlhDsa.IsSupported` and `CompositeMLDsa.IsSupported`, and compiles `pqc-doctor`'s record, `Host`, renderers, command line and machine-reading files through `<Compile Include="../PqcDoctor/..." Link="Shared/..." />`. Its only source of its own is the probe list and `Program.cs`. The experimental test project links `tests/PqcDoctor.Tests/Records.cs` the same way.

## Rationale

Linking is the one option that keeps all three properties: the stable tool compiles no experimental call, the no-`ProjectReference` rule stays exceptionless, and the report code exists once. The shared files are compiled into each executable with its own opt-in state, so a shared file that called an experimental member would break `pqc-doctor`'s build, which is the boundary working as intended.

## Consequences

- A file added to `src/PqcDoctor` that the experimental executable needs must also be added to its `.csproj`'s linked list; the build fails until it is.
- Shared code does not name the experimental types, so it compiles in `pqc-doctor` without the opt-in. Capability names are plain constants (`CapabilityName`), and so are the tool names (`ToolName`).
- `src/PqcDoctor.Experimental/README.md` carries the "Experimental API" notice, and `Architecture.Tests` checks that every project opting in has a README with one beside it.
- The linking is a tool convention, not a recipe pattern: recipes still share nothing.

**Trade-off accepted:** a `.csproj` that lists source files from a sibling directory, an unusual MSBuild shape, in exchange for a stable `pqc-doctor`, an exceptionless project-reference rule, and one copy of the report code.

## Related

- Spec #1, "Supporting projects" and "pqc-doctor"
- `tests/Architecture.Tests/RecipeIndependenceTests.cs`, `tests/Architecture.Tests/ExperimentalBoundaryTests.cs`
- `src/PqcDoctor/README.md`, `src/PqcDoctor.Experimental/README.md`
