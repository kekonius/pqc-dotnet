# ADR-0006 · An OS-scoped test skips off its OS even under PQC_REQUIRED=1

- **Status**: Accepted
- **Date**: 2026-12-11
- **Area**: The platform gate (`tests/PlatformGate/Pqc.cs`), the hybrid TLS tests (`tests/HybridTls.Tests`)

## Context

CLAUDE.md says a change counts as verified only after a run with `PQC_REQUIRED=1`, "which turns every skip into a failure", on Linux and on Windows. The invariant "Silent skip" backs it: a PQC test goes through the platform gate, never an early return.

The hybrid TLS recipe has a half that exists on one OS only. Its PQC-pinned profile is an `OPENSSL_CONF` file, and the tests that prove it (`PinnedProfileTests`: the pinned profile refuses an X25519-only client, and negotiates X25519MLKEM768) are about OpenSSL alone. On Windows Kestrel's TLS is Schannel, which never reads an OpenSSL file, and Schannel has no pinned counterpart (`src/HybridTls/README.md`, "On Windows"). On Windows these tests have nothing to prove, and the Windows CI job runs the whole solution with `PQC_REQUIRED=1`.

The first version of those tests skipped with `Assert.SkipUnless(OperatingSystem.IsLinux(), ...)` ahead of the gate: correct, but a skip outside the gate, invisible to anyone reading the gate for the rule.

## Options

| | OS scope in the gate, a named skip | `Assert.SkipUnless` in the test | Fail under `PQC_REQUIRED=1` | Compile the tests out on Windows |
| --- | --- | --- | --- | --- |
| Windows job stays green for the right reason | Yes, with the reason in the log | Yes | No: red forever | Yes |
| The exception is visible where the rule lives | High: one named method in `Pqc.cs`, with tests | Low: a bare skip in a test file | n/a | Low: an MSBuild condition |
| A reviewer can tell it from a silent skip | Yes: `Pqc.OnlyOnLinux(why)` is the only form | Only by reading the reason | n/a | No: the tests just vanish |

## Decision

The platform gate carries the exception, and nothing else does. `Pqc.OnlyOnLinux(string why)` opens a test about Linux's crypto library alone. Off Linux it skips the test with "This test is about Linux only: <why>", and when `PQC_REQUIRED=1` is set it stays a skip and says so, naming this ADR. It is called before the capability gates, so on Linux the test still fails under `PQC_REQUIRED=1` when the capability or the `openssl` tool is missing.

The Windows proof of the hybrid TLS recipe is not the pinned profile but the gate's `Get-TlsEccCurve` check (`x25519_mlkem768` first) and `ProbeTests`, which run on Windows under `PQC_REQUIRED=1` and fail there.

## Rationale

`PQC_REQUIRED=1` exists so that a green run proves the algorithms ran. A test about an OpenSSL file run on Schannel proves nothing whether it passes, fails or skips, so failing it would only make the rule unusable on Windows. Keeping the exception inside the one-file gate, under one name, keeps "Silent skip" checkable: any other skip outside the gate is still a breach.

## Consequences

- CLAUDE.md's sentence on `PQC_REQUIRED=1` names this exception; README.md, CONTRIBUTING.md and the invariant "Silent skip" say the same.
- `PlatformGate.Tests` covers the method: it skips off its OS with and without `PQC_REQUIRED=1`, and lets the test run on its OS.
- A new OS-scoped method (a Windows-only one, say) is added to `Pqc.cs` beside this one, with its own tests, not as an `Assert.Skip` in a test file.

**Trade-off accepted:** the rule "every skip is a failure" gets one named exception, in exchange for a Windows run that is green for a stated reason instead of red for a test that cannot apply.

## Related

- `tests/PlatformGate/Pqc.cs`, `tests/HybridTls.Tests/PinnedProfileTests.cs`
- `src/HybridTls/README.md`, "On Windows (Schannel)" and "How to run it"
- `docs/agents/invariants.md`, "Silent skip"
- ADR-0005 (how the Windows job puts the hybrid group first)
