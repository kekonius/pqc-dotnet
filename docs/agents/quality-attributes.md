# Quality attributes

This repo's vital few quality attributes, highest importance first. `quality-attributes` works against them: a plan that weakens one surfaces the trade-off rather than absorbing it. Each is a six-part scenario whose response measure a check can fail on. Security is not ranked here: `threat-model` and `docs/agents/invariants.md` carry it.

## 1. Verifiability (importance High, difficulty High)

- **Source**: CI on any runner
- **Stimulus**: a PQC type is unsupported, or a PQC test would skip
- **Artifact**: the test suite and the CI matrix
- **Environment**: the Linux (Alpine SDK container) and Windows jobs
- **Response**: the build fails instead of passing
- **Response measure**: 0 skipped PQC tests in any CI run; every merged recipe has a green `PQC_REQUIRED=1` run on Linux and on Windows, apart from the CI exceptions in `docs/agents/issue-tracker.md`, a list that may only shrink, each entry naming the ticket that removes it
- **Guarded by**: the platform-gate self-test (`tests/PlatformGate.Tests`) and the CI matrix (`.github/workflows/ci.yml`: `linux-alpine` and `windows`, both with `PQC_REQUIRED=1`)

## 2. Crypto agility (importance High, difficulty Medium)

- **Source**: the maintainer or a reader
- **Stimulus**: a change to the default parameter set (ML-KEM-768 to ML-KEM-1024, hybrid to PQC-only)
- **Artifact**: the agility layer and hybrid key wrapping
- **Environment**: data already stored under the old default
- **Response**: new output uses the new default; old output still reads
- **Response measure**: the change touches only configuration or one algorithm-id registration; no format-version bump; no change to stored data
- **Guarded by**: the agility recipe's rotation test (not yet)

## 3. Liftability (importance High, difficulty Low)

- **Source**: a reader
- **Stimulus**: copies one recipe into their own solution
- **Artifact**: `src/<Recipe>/` and its tests
- **Environment**: a codebase with none of this repo's other projects
- **Response**: it builds and its tests pass
- **Response measure**: 0 `ProjectReference`s between recipes; the platform gate is one self-contained file in test-support, the only allowed shared dependency, copied along with the recipe; no package reference beyond the BCL except those the recipe's README names; library code at most about 300 lines, excluding tests (a soft limit, flagged in review, not enforced by CI)
- **Guarded by**: `Architecture.Tests` (no `ProjectReference` under `src/`; the platform gate stays one file with no project reference); the size limit by `code-review`

## 4. Claim traceability (importance High, difficulty Medium)

- **Source**: a reader or reviewer
- **Stimulus**: questions a platform or standards claim
- **Artifact**: the READMEs
- **Environment**: after the platforms and standards have moved on
- **Response**: the claim traces to a primary source
- **Response measure**: every README paragraph that mentions an RFC, CVE, KB or `draft-*` links to a file under `docs/research/`, and each research file carries a retrieval date
- **Guarded by**: the README-scan test in `Architecture.Tests`, which fails when such a paragraph has no `docs/research/` link; it reads the repo only, with no external link checker

## 5. Diagnosability (importance Medium, difficulty Low)

- **Source**: a developer or CI
- **Stimulus**: runs `pqc-doctor`
- **Artifact**: `pqc-doctor` and the experimental-probes executable
- **Environment**: a host that is missing a capability
- **Response**: it names each missing capability and why
- **Response measure**: every unsupported capability has a non-empty reason; `--require` exits non-zero when any named capability is missing; the report shows the OpenSSL patch level and flags a version CVE-2026-2673 affects (3.5.0 to 3.5.5, and 3.6.0 to 3.6.1)
- **Guarded by**: the reason, renderer, JSON, CVE-2026-2673 boundary and `--require` exit-code tests (`tests/PqcDoctor.Tests`), the `--require` test of the experimental executable (`tests/PqcDoctor.Experimental.Tests`), and the experimental-boundary test in `Architecture.Tests`; an unsupported capability cannot be recorded without a reason
