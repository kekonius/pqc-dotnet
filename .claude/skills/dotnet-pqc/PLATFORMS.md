# Platforms

The disclosed half of [`dotnet-pqc`](SKILL.md) for where PQC runs. Two separate questions: whether the primitives exist (`IsSupported`), and which key-exchange group TLS negotiates. Both belong to the operating system, and `pqc-doctor` is how this repo asks.

## Primitives

| Host | ML-KEM and ML-DSA | Needs |
| ---- | ----------------- | ----- |
| Linux | Yes | OpenSSL 3.5 or newer on the machine |
| Windows | Yes | Windows 11 24H2 or 25H2, or Windows Server 2025, with the November 2025 update or later (CNG) |
| macOS, iOS, tvOS, Android, browser | No | Nothing helps in .NET 10; a Homebrew OpenSSL is not used. Work in a Linux container |

`SlhDsa.IsSupported`, `CompositeMLDsa.IsSupported` and `CompositeMLDsa.IsAlgorithmSupported(algorithm)` answer separately and are narrower: check them where they are used.

## Images and runners

| Environment | Crypto library | PQC |
| ----------- | -------------- | --- |
| `mcr.microsoft.com/dotnet/*:10.0`, `10.0-noble` (Ubuntu 24.04) | OpenSSL 3.0 | No |
| `mcr.microsoft.com/dotnet/*:10.0-alpine` (Alpine 3.24.4 on 2026-12-11) | OpenSSL 3.5.10 | Yes. The SDK tag has no `openssl` CLI: `apk add openssl`. `docs/research/openssl-conf-hybrid-tls-alpine.md` |
| GitHub `ubuntu-24.04` runner, native | OpenSSL 3.0 | No: run the tests inside the Alpine SDK container |
| GitHub `windows-2025` runner | CNG | Yes: `pqc-doctor` reported `MLKem` and `MLDsa` supported on image `windows-2025-vs2026` `20261207.335.1`. `docs/research/windows-runner-pqc.md` |
| Debian 13 | OpenSSL 3.5 | Yes, but Microsoft ships no Debian image for .NET 10: install .NET yourself |

Microsoft adds OS versions to the .NET 10 tags over time. Run `openssl version` in a new tag before trusting it.

## TLS key exchange

`SslStream` hands TLS to the OS stack, so Kestrel, `HttpClient`, HTTP.sys and IIS all inherit the machine's setting. Post-quantum key exchange exists in TLS 1.3 only. The hybrid group is X25519MLKEM768 (RFC 10024).

### OpenSSL (Linux)

From 3.5 the default group list prefers the hybrid groups and a client offers X25519MLKEM768 and X25519 key shares. Two OpenSSL 3.5 peers therefore negotiate the hybrid group with no configuration. To pin the list, give OpenSSL a system default:

```ini
openssl_conf = openssl_init

[openssl_init]
ssl_conf = ssl_configuration

[ssl_configuration]
system_default = tls_system_default

[tls_system_default]
Groups = X25519MLKEM768:X25519
```

- Public write-ups prove this by patching the image's `/etc/ssl/openssl.cnf`. A repo-local file named by the `OPENSSL_CONF` environment variable is the tidier form, and it works: in `sdk:10.0-alpine`, Kestrel run with such a file pinned to `X25519MLKEM768` refuses an X25519-only client, and with the variable unset accepts one (`docs/research/openssl-conf-hybrid-tls-alpine.md`, 2026-12-11). The file replaces the system config rather than extending it. Set it before the process starts: the spike did not test changing it under a running server.
- Write the group list out in full. On OpenSSL 3.5.0 to 3.5.5 and 3.6.0 to 3.6.1 a server list built with the `DEFAULT` keyword can select an unexpected group (CVE-2026-2673, fixed in 3.5.6 and 3.6.2).
- Probe: `openssl s_client -connect host:443 -tls1_3 -groups X25519MLKEM768 </dev/null`. The client offers that group alone, so a completed handshake proves it was negotiated. The probing side needs OpenSSL 3.5 too.

### Schannel (Windows)

- Group strings: `x25519_mlkem768`, `secp256r1_mlkem768`, `secp384r1_mlkem1024`, and the PQC-only `mlkem512`, `mlkem768`, `mlkem1024`. All are TLS 1.3 only and all ship disabled. Microsoft's own posts vary the casing.
- Updates that bring them: Windows 11 24H2 and 25H2, KB5089573; Windows 11 26H1, KB5095091; Windows Server 2025, KB5099536 (14 July 2026).
- Enable, as administrator: `Enable-TlsEccCurve -Name x25519_mlkem768 -Position 0`. Inspect with `Get-TlsEccCurve`. Across a fleet: Group Policy, Computer Configuration > Administrative Templates > Network > SSL Configuration Settings > ECC Curve Order.
- Position 0 matters: lower in the list, a classical group can still win.
- A policy list beats the local one. Where an ECC Curve Order policy is set (an `EccCurves` value under `HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002`), `Enable-TlsEccCurve` edits only the local list, returns without error, and changes nothing in force. `Get-TlsEccCurve` shows the list in force. GitHub's hosted `windows-2025` runner ships such a policy (P-384 and P-256 only), and the group must go first in it: `docs/research/windows-schannel-hybrid-tls.md`, 2026-12-11.
- The setting is machine-wide, so every Schannel client and server on the box changes at once. Microsoft's RDP write-up reports that it is read per connection, with no service restart.
- A browser is no probe: Edge, Chrome and Firefox carry their own TLS stacks. Probe a Windows server from a Linux container with the `s_client` line above. Probe a Windows client by calling a server pinned to the hybrid group alone.
- Behind an ECDSA server certificate, Schannel refused a client offering `X25519MLKEM768` alone (alert 70) and negotiated it once the client also offered P-256 or P-384; behind an RSA certificate the hybrid-only probe succeeded. Probe an ECDSA endpoint with `-groups X25519MLKEM768:P-256` and read the `Negotiated TLS1.3 group:` line. Also: `Enable-TlsEccCurve` first, then the policy, is the route proven on the runner. `docs/research/windows-schannel-hybrid-tls.md` (addendum), 2026-12-11.

## ML-DSA certificates in TLS

- OpenSSL 3.5: works. `openssl req -x509 -new -newkey mldsa65 ...` makes one, and Kestrel loads it with `X509Certificate2.CreateFromPemFile`.
- Windows: ML-DSA certificate authentication in TLS 1.3 reached Windows 11 in the optional updates of 28 July 2026 (KB5101684, KB5101681). Microsoft's statements on Windows Server 2025 conflict, so test there before claiming it.
- An ML-KEM certificate cannot authenticate TLS.
- This is for private PKI. Browser root programs do not accept ML-DSA certificates, and browsers negotiate hybrid groups, not PQC-only ones.

## Sources

- `dotnet/runtime`, `release/10.0`: `System.Security.Cryptography.csproj` (which targets compile the not-supported implementation), `System.Net.Security` reference source (no group API).
- "Post-Quantum Cryptography in .NET", .NET Blog, 18 November 2025 (OpenSSL 3.5, certificates in `SslStream`).
- "Post-Quantum Cryptography APIs Now Generally Available on Microsoft Platforms", Microsoft Security Community Blog, 18 November 2025.
- `dotnet/dotnet-docker` issue 6860 (the .NET 10 image matrix).
- OpenSSL 3.5 release notes; OpenSSL Security Advisory of 13 March 2026.
- Microsoft Learn, "TLS supported groups in Windows 11 24H2 and later"; "Windows, TLS 1.3 and Post Quantum Crypto FAQ" and "Remote Desktop Protocol and PQC TLS 1.3 Hybrid", Microsoft Tech Community, 2026.
- Strathweb, "Pure Post Quantum Cryptography TLS with ASP.NET Core", March 2026; Duende, "Post-Quantum Cryptography in .NET 10: A Practical Guide", May 2026; PostQuantum.com on Windows post-quantum TLS, November 2026.
