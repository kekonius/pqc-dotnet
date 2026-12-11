# Windows Schannel X25519MLKEM768 on the hosted runner

- **Question**: can the hosted GitHub Windows runner enable the `x25519_mlkem768` key-exchange group in Schannel, and can CI prove that a Kestrel endpoint negotiates it? (#9)
- **Retrieved**: 2026-12-11
- **Source**: a run of `.github/workflows/spike-schannel.yml`, a primary observation of the runner:
  https://github.com/kekonius/pqc-dotnet/actions/runs/48702291419 (PR #30, commit `f20ed49`, 2026-12-11T02:58:38Z). The files quoted below are from its `schannel-spike` artifact. Two earlier runs on the same PR had probes that failed for workflow reasons, since fixed: Kestrel ran in a step of its own, and the step took s_client's exit code as its own. Their records still count for the curve configuration:
  - https://github.com/kekonius/pqc-dotnet/actions/runs/48701408371 ran on the newer image `20261207.335.1`, with the same OS build and update list. `Get-TlsEccCurve` showed `NistP384, NistP256` both before and after `Enable-TlsEccCurve`.
  - https://github.com/kekonius/pqc-dotnet/actions/runs/48701905903 ran on `20261129.326.1` and recorded the same policy and local lists as below.
  - https://github.com/kekonius/pqc-dotnet/actions/runs/48703115138, on the final workflow (commit `945e340`) and image `20261129.326.1`, reproduced the outcome: the cmdlet route failed and the policy route negotiated `X25519MLKEM768`.

## Runner

| Field | Value |
| ----- | ----- |
| Workflow label | `windows-2025` |
| Runner image (`ImageOS`) | `win25-vs2026` |
| Image version | `20261129.326.1` |
| Image release | https://github.com/actions/runner-images/releases/tag/win25-vs2026/20261129.326 |
| Operating system | Windows Server 2025 Datacenter, 24H2 |
| OS build (`CurrentBuild.UBR`) | `26100.33828` |
| `Get-HotFix -Id KB5099536` | not listed |
| `Get-HotFix` (all) | `KB5127690` Update, `KB5136489` Update, `KB5131079` Security Update, each installed 2026-11-12 |
| TLS 1.3 server registry key | absent; the P-256 control below negotiated TLS 1.3 |
| OpenSSL client | `C:\Program Files\OpenSSL\bin\openssl.exe`, `OpenSSL 4.1.1 1 Dec 2026`, from `choco upgrade openssl` |

KB5099536, the Server 2025 update that the `dotnet-pqc` skill names as the one that brings the hybrid groups, is not listed by `Get-HotFix`. The image's November 2026 updates may carry its content, but this run doesn't establish which update brought the groups to this image, only that the image has them (see the verdict).

## The image pins the curve list by policy

Before any change, `Get-TlsEccCurve` and the two registry locations Schannel reads:

```
Get-TlsEccCurve:
NistP384
NistP256

HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002:
Functions : TLS_AES_256_GCM_SHA384,TLS_AES_128_GCM_SHA256,TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,...
EccCurves : {NistP384, NistP256}

HKLM:\SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002:
(default) : NCRYPT_SCHANNEL_INTERFACE
EccCurves : {curve25519, NistP256, NistP384}
```

The runner image ships with a Group Policy curve order (`EccCurves` under `HKLM:\SOFTWARE\Policies\...`) that allows only P-384 and P-256, and `Get-TlsEccCurve` reports that policy list rather than the local one. That's why X25519 isn't on offer either, and why the probe's control group is P-256.

## Attempt 1: `Enable-TlsEccCurve`

The command the issue named:

```
Enable-TlsEccCurve -Name x25519_mlkem768 -Position 0
  returned

Get-TlsEccCurve (after):
NistP384
NistP256

HKLM:\SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002:
EccCurves : {x25519_mlkem768, curve25519, NistP256, NistP384}
```

The cmdlet raised no error and wrote the group first into the **local** list, but the policy list still governs. Probing a Kestrel endpoint (`dotnet new web`, development certificate, `https://127.0.0.1:5001`) gave:

```
openssl s_client -connect 127.0.0.1:5001 -tls1_3 -groups P-256
Peer Temp Key: ECDH, prime256v1, 256 bits
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
exit code: 0

openssl s_client -connect 127.0.0.1:5001 -tls1_3 -groups X25519MLKEM768
error:0A00042E:SSL routines:ssl3_read_bytes:tlsv1 alert protocol version:...:SSL alert number 70
Negotiated TLS1.3 group NID: 0
New, (NONE), Cipher is (NONE)
exit code: 1
```

The control completed. The hybrid-only client, offering no group in the policy list, was refused with a `protocol_version` alert (70).

## Attempt 2: the ECC Curve Order policy

The fleet route the skill names (Group Policy, Computer Configuration > Administrative Templates > Network > SSL Configuration Settings > ECC Curve Order) is stored in the policy `EccCurves` value. The job prepended the group to the image's policy list:

```
Set HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002\EccCurves = x25519_mlkem768, NistP384, NistP256

Get-TlsEccCurve (after):
x25519_mlkem768
NistP384
NistP256
```

A fresh Kestrel process, the same probes:

```
openssl s_client -connect 127.0.0.1:5001 -tls1_3 -groups P-256
Peer Temp Key: ECDH, prime256v1, 256 bits
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
exit code: 0

openssl s_client -connect 127.0.0.1:5001 -tls1_3 -groups X25519MLKEM768
Negotiated TLS1.3 group: X25519MLKEM768
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
exit code: 0
```

The client offered `X25519MLKEM768` alone, so the completed handshake proves Schannel negotiated it, and OpenSSL names the group.

## Limits

- This is one complete run on one image version (`20261129.326.1`), plus the partial record from `20261207.335.1`. The `windows-2025` label resolved to both images on the same day, and a later image could change the policy list or the updates installed.
- Kestrel was restarted after each change, so this run doesn't test the claim that Schannel reads the list per connection without a restart.
- The policy value was written directly to the registry, as Group Policy would, on a single ephemeral machine. On a domain-joined server, a refresh from a domain GPO can overwrite a hand-written value.
- The probe ran from OpenSSL 4.1.1 on the same machine, over loopback. It doesn't exercise a Windows client.
- Outcome (a) covers the proof only. The recipe and its own CI check are #12.

## Addendum: the certificate type, from #12's CI (2026-12-11)

#12's `windows` CI job probes the recipe's own Kestrel host (`HybridTls.dll`, PEM certificate from configuration) instead of the spike's `dotnet new web` app with the development certificate. Each run below was on `win25-vs2026` with OS build `26100.33828`, and the probe client was `OpenSSL 4.1.1 1 Dec 2026` from `choco upgrade openssl`.

- https://github.com/kekonius/pqc-dotnet/actions/runs/48711496882 (image `20261207.335`): the job wrote only the policy value (`x25519_mlkem768, NistP384, NistP256`), not the cmdlet. `Get-TlsEccCurve` listed `x25519_mlkem768` first. Kestrel served a throwaway **ECDSA P-256** certificate. `-groups P-256` negotiated `prime256v1`; `-groups X25519MLKEM768` was refused, `tlsv1 alert protocol version ... SSL alert number 70`, `Negotiated TLS1.3 group NID: 0`.
- https://github.com/kekonius/pqc-dotnet/actions/runs/48711981570 (image `20261129.326.1`, the spike's image): `Enable-TlsEccCurve -Name x25519_mlkem768 -Position 0` first (local list `x25519_mlkem768, curve25519, NistP256, NistP384`), then the policy value as above. Same ECDSA certificate, same refusal with alert 70. So the image and the missing cmdlet step don't explain the first run's refusal.
- https://github.com/kekonius/pqc-dotnet/actions/runs/48712527270 and https://github.com/kekonius/pqc-dotnet/actions/runs/48713093467 (image `20261129.326.1`, cmdlet then policy): one machine, one curve list, the same `HybridTls.dll`, three certificates:

```
[dev-cert] -groups P-256 exit 0 : Peer Temp Key: ECDH, prime256v1, 256 bits
[dev-cert] -groups X25519MLKEM768 exit 0 : Negotiated TLS1.3 group: X25519MLKEM768
[ec-pem] -groups P-256 exit 0 : Peer Temp Key: ECDH, prime256v1, 256 bits
[ec-pem] -groups X25519MLKEM768 exit 1 : ...:tlsv1 alert protocol version:...:SSL alert number 70
[ec-pem] -groups X25519MLKEM768:P-256 exit 0 : Negotiated TLS1.3 group: X25519MLKEM768
[ec-pem] -groups X25519MLKEM768:P-384 exit 0 : Negotiated TLS1.3 group: X25519MLKEM768
[rsa-pem] -groups P-256 exit 0 : Peer Temp Key: ECDH, prime256v1, 256 bits
[rsa-pem] -groups X25519MLKEM768 exit 0 : Negotiated TLS1.3 group: X25519MLKEM768
```

`dev-cert` is `dotnet dev-certs https` (RSA) with `ASPNETCORE_ENVIRONMENT=Development`; `ec-pem` and `rsa-pem` are throwaway self-signed PEM certificates (ECDSA P-256, RSA-2048) given through `Kestrel__Certificates__Default__Path` and `KeyPath`.

What this shows, on this runner: with an **ECDSA** server certificate, Schannel refuses a client whose only offered group is `X25519MLKEM768`, and negotiates `X25519MLKEM768` once the client also offers a classical ECDHE group: P-256, the certificate's curve, or P-384, which is not. With an **RSA** certificate the hybrid-only client succeeds. These runs don't establish why, and don't cover the policy write without the cmdlet when the certificate is RSA. Since then the CI job runs the cmdlet, then the policy write, and the Windows tests serve an RSA-2048 certificate. That configuration passed on the newer image as well: https://github.com/kekonius/pqc-dotnet/actions/runs/48713975565 (image `20261207.335`) logged `Get-TlsEccCurve (after): x25519_mlkem768, NistP384, NistP256`, and its test `Kestrel_negotiates_X25519MLKEM768_with_a_client_that_offers_it_alone` printed `openssl s_client -tls1_3 -groups X25519MLKEM768: exit code 0, negotiated X25519MLKEM768`.

## Verdict

- **Outcome (a): the automated proof works** on the hosted `windows-2025` runner (`win25-vs2026` `20261129.326.1`, build `26100.33828`). Schannel under Kestrel negotiates `X25519MLKEM768` with an OpenSSL client pinned to that group.
- **`Enable-TlsEccCurve` alone is not enough on this runner.** The image sets an ECC Curve Order policy, which takes precedence over the local list the cmdlet edits. The cmdlet doesn't report this: it returns without error, and only `Get-TlsEccCurve` shows that nothing changed. The group has to go first in the policy list.
- The "Windows hybrid TLS may be proven by hand" CI exception is therefore marked for removal in #12.
