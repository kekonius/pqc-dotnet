# ADR-0005 · Windows CI enables the hybrid group through the ECC Curve Order policy

- **Status**: Accepted
- **Date**: 2026-12-11
- **Area**: Hybrid TLS recipe (`src/HybridTls`), the `windows` CI job (`.github/workflows/ci.yml`)

## Context

On Windows, Kestrel's TLS is Schannel, which offers `x25519_mlkem768` only when the group is in the machine's curve list. The documented way to put it there is the cmdlet `Enable-TlsEccCurve -Name x25519_mlkem768 -Position 0`, checked with `Get-TlsEccCurve`, and the recipe's README gives exactly that to readers.

The Schannel spike (#9, `docs/research/windows-schannel-hybrid-tls.md`) found that the cmdlet is not enough on GitHub's hosted `windows-2025` runner:

- The image ships an ECC Curve Order **policy**: an `EccCurves` value of `NistP384, NistP256` under `HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002`. A policy list takes precedence over the local list.
- `Enable-TlsEccCurve` returns without error and writes only the local list. `Get-TlsEccCurve` still reports `NistP384, NistP256`, and a client offering `X25519MLKEM768` alone is refused with a `protocol_version` alert.
- With `x25519_mlkem768` prepended to the policy value, `Get-TlsEccCurve` lists it first and Kestrel negotiates `X25519MLKEM768` with that client.

The CI job has to prove the Windows half of the recipe and fail when the hybrid handshake fails. Without a working configuration step it could not, and the repo would keep its "Windows hybrid TLS may be proven by hand" CI exception.

## Options

| | Write the policy value | `Enable-TlsEccCurve` | Remove the policy, then the cmdlet | Prove by hand |
| --- | --- | --- | --- | --- |
| Works on the runner | Yes (spike, two images) | No | Untested | Not CI |
| What it touches | The policy list, as a GPO would | The local list | Deletes the image's policy | Nothing |
| Matches the README | The README's "a policy is in force" branch | The README's main path | Neither | – |
| Fails loudly when wrong | Yes, with the `Get-TlsEccCurve` assertion | Silently does nothing | Yes, with the assertion | – |

## Decision

The `windows` job writes the ECC Curve Order policy directly: it reads the policy `EccCurves` value (or, where none exists, the list `Get-TlsEccCurve` reports), puts `x25519_mlkem768` first, keeps the rest in order, writes it back as a `REG_MULTI_SZ`, and then fails the step unless `Get-TlsEccCurve` reports `x25519_mlkem768` at position 0. The step runs before the tests, and the hybrid TLS tests run under `PQC_REQUIRED=1`, so a missing group fails the job rather than skipping.

The README keeps `Enable-TlsEccCurve` as the reader's first step, because on a machine without a policy it is the supported tool, and documents the policy case as what CI meets. The CI step is that documented branch, run on an ephemeral machine. It is not a recommendation to write policy values by hand on managed machines: there, the ECC Curve Order GPO is the place to change.

## Consequences

- The step changes a machine-wide setting. That is harmless on an ephemeral hosted runner, but the step must not be copied to a self-hosted or shared runner without that in mind: every Schannel client and server on the machine changes with it.
- It depends on the runner image. If a later `windows-2025` image drops the policy, the step falls back to prepending to the list in force, which writes a new policy value; if a later image changes how Schannel reads the list, the `Get-TlsEccCurve` assertion or the probe tests fail the job. Either way the job goes red rather than green by accident.
- On a domain-joined machine a domain GPO refresh can overwrite a value written this way. This doesn't arise on the hosted runner, and the README sends domain-joined readers to the GPO.
- The "Windows hybrid TLS may be proven by hand" CI exception is removed from `docs/agents/issue-tracker.md`.

**Trade-off accepted:** CI configures Schannel through a policy write that a reader on a plain machine doesn't need, in exchange for an automated, failing proof of the Windows hybrid handshake on the hosted runner.

## Related

- `docs/research/windows-schannel-hybrid-tls.md` (the spike, its runs and its limits)
- `.github/workflows/spike-schannel.yml` (the spike workflow)
- `src/HybridTls/README.md`, "On Windows (Schannel)"
- `docs/agents/issue-tracker.md`, "CI exceptions"
