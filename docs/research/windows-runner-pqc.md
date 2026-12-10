# Windows runner PQC capabilities

- **Question**: does the hosted GitHub Windows runner support `MLKem` and `MLDsa` in .NET 10? (#6)
- **Retrieved**: 2026-12-10
- **Source**: the first `windows-doctor` CI run, a primary observation of the runner:
  https://github.com/kekonius/pqc-dotnet/actions/runs/48651677856 (PR #23, 2026-12-10T21:28:13Z)

## Runner

| Field | Value |
| ----- | ----- |
| Workflow label | `windows-2025` |
| Runner image | `windows-2025-vs2026` |
| Image version | `20261207.335.1` |
| Image release | https://github.com/actions/runner-images/releases/tag/win25-vs2026%2F20261207.335 |
| Operating system | Microsoft Windows Server 2025 |
| OS build (`Environment.OSVersion.Version`) | `10.0.26100.0` |

The `windows-2025` label resolved to the `windows-2025-vs2026` image on this date. The OS build has no update revision (UBR), so the record doesn't say which cumulative update was installed.

## Report

`pqc-doctor`, published by the job as the `pqc-doctor-windows` artifact:

```
pqc-doctor capability record

OS:              Microsoft Windows 10.0.26100
OS build:        10.0.26100.0
Crypto library:  Windows CNG

MLKem            supported
MLDsa            supported
```

## Limits

- This is one run on one image version. Microsoft refreshes the image weekly, and a later image could change the answer. #7's Windows test job, run with `PQC_REQUIRED=1`, is the ongoing check.
- `pqc-doctor` reports `IsSupported` only. It doesn't name the Windows update that brought the support.
- TLS key-exchange groups in Schannel are a separate machine-wide setting and are not covered here (#9).

## Verdict

- `MLKem`: **supported** on the hosted `windows-2025` runner (`windows-2025-vs2026` `20261207.335.1`).
- `MLDsa`: **supported** on the hosted `windows-2025` runner (`windows-2025-vs2026` `20261207.335.1`).
