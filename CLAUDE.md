# pqc-dotnet

Open-source **recipes** for making .NET 10 applications quantum-safe: hybrid TLS on Kestrel, ML-KEM key wrapping, ML-DSA-signed JWTs, a crypto-agility layer, and `pqc-doctor`, a console probe that reports what the machine it runs on supports. Readers copy a recipe into production code, and the repo is the public proof of work for a .NET PQC consultancy. A wrong claim therefore costs more than a missing feature: every recipe is small, reads top-down, and states its limits.

## Where PQC runs

Every PQC type has a static `IsSupported`, and the operating system's crypto library answers it, not .NET:

- **Linux**: OpenSSL 3.5 or newer. Ubuntu 24.04 carries OpenSSL 3.0, and Ubuntu 24.04 is what the default .NET image tags (`sdk:10.0`, `aspnet:10.0`) and GitHub's `ubuntu-24.04` runner are. Build, test and ship on the Alpine tags (`10.0-alpine`), which carry OpenSSL 3.5.
- **Windows**: Windows 11 24H2 or later, or Windows Server 2025, patched to November 2025 or later. TLS key-exchange groups are a separate, machine-wide Schannel setting that ships switched off.
- **macOS**: unsupported in .NET 10. Work through Docker.

On an unsupported host the test suite skips its PQC tests and stays green, which proves nothing. A change counts as verified only after a run with `PQC_REQUIRED=1`, which turns every skip into a failure (the one exception, a test about one OS's crypto library skipping on the others, is ADR-0006), on Linux and on Windows. The commands are the Verify row of `docs/agents/packs/csharp-recipes.md`.

## Facts go stale here

The PQC API, the platforms under it, and the IETF formats around it all moved during 2026, and what a model remembers is often a preview-era name or a superseded draft. Before writing code against a PQC type, a TLS group setting, a certificate, or a token format, call the Skill tool with "dotnet-pqc". Where it is silent, the compiler and `pqc-doctor` are the witnesses. A claim that reaches a README comes from a primary source: call the Skill tool with "research", and keep the cited findings under `docs/research/`.

## Rules every recipe keeps

- **BCL only.** Primitives come from `System.Security.Cryptography`. The repo implements no KEM, signature, cipher, hash or KDF, and takes none from a package.
- **Hybrid first.** Where a classical algorithm protects something today, a recipe adds PQC beside it (X25519MLKEM768 in TLS, ML-KEM with ECDH in key wrapping). A PQC-only variant is a separate, named option.
- **The experimental boundary.** .NET marks unfinished PQC API `[Experimental]` under `SYSLIB5006`, a compile error until a project opts in. A recipe that needs such a member opts in inside its own `.csproj`, beside a comment naming the member, and its README carries an "Experimental API" notice. `Directory.Build.props` never opts in, so a recipe that builds without the opt-in is proven to use stable API only.
- **Algorithm as data.** Defaults are ML-KEM-768, ML-DSA-65, AES-256-GCM and HKDF-SHA-256. The algorithm is a parameter that travels with the output as an identifier, so a recipe moves to another parameter set without a format change.
- **No key material in git.** Tests generate their keys. The one exception is public known-answer vectors under `tests/**/Vectors/`, each with its source beside it.
- **No overclaiming.** `SECURITY.md` says the code is educational and unaudited. No README says production-ready, audited, or FIPS-validated.

Changing one of these rules is an ADR under `docs/decisions/`. The reviewer's form of them is `docs/agents/invariants.md`.

## The shape of a recipe

`src/<Recipe>/` (one project), `tests/<Recipe>.Tests/`, a benchmark under `benchmarks/`, and a `README.md` beside the code that says: what the recipe protects against, the platform it needs, how to run it, what is experimental, and what it leaves out. A recipe references no other recipe.

A recipe is done when its tests pass under `PQC_REQUIRED=1` on Linux and on Windows, its README has all five parts, and its benchmark numbers are recorded with the machine, OS, crypto library version and .NET version that produced them.

## Agent skills

### Issue tracker

GitHub Issues. Base `main`, squash merge, conventional commits scoped tls/jwt/kem-wrap/agility/doctor/ci/docs, no backlog file. See `docs/agents/issue-tracker.md`.

### Triage labels

Default roles; `bug`/`enhancement` as categories; area labels match the commit scopes. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `CONTEXT.md` at the root, ADRs in `docs/decisions/ADR-NNNN-<slug>.md`. See `docs/agents/domain.md`.

### Agent briefs

Tickets that are `ready-for-agent` carry a brief in the format in `docs/agents/agent-brief.md`.

### Stack

`src/`, `tests/`, `benchmarks/`: the repo-local pack `docs/agents/packs/csharp-recipes.md`. See `docs/agents/stack.md`.

### Invariants

Hand-rolled primitive, unguarded PQC call, silent downgrade, unlabelled output, unbound header, raw shared secret, nonce reuse, variable-time comparison, secret lifetime, experimental creep, unsourced vector, silent skip, overclaim. See `docs/agents/invariants.md`.

### Quality attributes

Verifiability, crypto agility, liftability, claim traceability, diagnosability. See `docs/agents/quality-attributes.md`.
