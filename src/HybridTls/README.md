# Hybrid TLS on Kestrel

This recipe makes Kestrel negotiate **X25519MLKEM768**, the hybrid of the classical X25519 and the post-quantum ML-KEM-768, as its TLS 1.3 key exchange, **without changing application code**. Kestrel's TLS is the operating system's, and so is the choice of group: on Linux, OpenSSL takes it from its configuration; on Windows, Schannel takes it from a machine-wide curve list ([On Windows](#on-windows-schannel) below). On Linux the recipe is two OpenSSL config files, and the environment variable `OPENSSL_CONF` names one of them when the process starts:

| Profile | File | `Groups` | Use it when |
| ------- | ---- | -------- | ----------- |
| Default | [`openssl/hybrid.cnf`](openssl/hybrid.cnf) | `X25519MLKEM768:X25519` | Clients are mixed: those offering the hybrid get it, the rest fall back to X25519. |
| PQC-pinned | [`openssl/pqc-pinned.cnf`](openssl/pqc-pinned.cnf) | `X25519MLKEM768` | Every client is known to offer the hybrid; anything else is refused. |

This code is educational and unaudited. Read it, test it and own it before you rely on it.

```sh
OPENSSL_CONF=/app/openssl/hybrid.cnf \
Kestrel__Certificates__Default__Path=/certs/cert.pem \
Kestrel__Certificates__Default__KeyPath=/certs/key.pem \
dotnet HybridTls.dll --urls https://0.0.0.0:5001
```

[`Program.cs`](Program.cs) is an ordinary minimal API and names no group: .NET has no API that selects or reports one. That is also why the proof comes from outside the process. Run these against your own deployment:

```sh
# Must complete, and print "Negotiated TLS1.3 group: X25519MLKEM768".
openssl s_client -connect your-host:443 -tls1_3 -groups X25519MLKEM768 </dev/null

# Against the PQC-pinned profile: must be refused ("alert handshake failure", exit code 1).
# Against the default profile it completes with "Peer Temp Key: X25519".
openssl s_client -connect your-host:443 -tls1_3 -groups X25519 </dev/null
```

The client offers exactly the group named by `-groups`, so a completed first probe proves the hybrid was negotiated. The probing side needs OpenSSL 3.5 or newer too.

**Run the second probe against the pinned profile at least once.** OpenSSL 3.5 already prefers X25519MLKEM768 with no configuration at all, so the first probe passes whether or not your process read the file. Only the refusal proves it did. A misspelt path, or a file OpenSSL can't parse, may leave the defaults in force without an error ([research](../../docs/research/openssl-conf-hybrid-tls-alpine.md)).

### On Windows (Schannel)

On Windows Kestrel runs on Schannel, which ignores `OPENSSL_CONF`. Schannel offers `x25519_mlkem768` only when it is in the machine's curve list, and it ships switched off. In PowerShell, **as administrator**:

```powershell
Enable-TlsEccCurve -Name x25519_mlkem768 -Position 0
Get-TlsEccCurve   # x25519_mlkem768 must be the first line
```

Position 0 matters: further down the list, a classical group the client also offers can win. Restart Kestrel afterwards; this repo has only tested a fresh process after a change.

**If `Get-TlsEccCurve` doesn't list it first, a policy is in force.** An ECC Curve Order policy (Group Policy: Computer Configuration > Administrative Templates > Network > SSL Configuration Settings > ECC Curve Order, stored as the `EccCurves` value under `HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002`) takes precedence over the local list that `Enable-TlsEccCurve` edits. The cmdlet still returns without an error, and nothing changes. Keep the cmdlet's step, and put `x25519_mlkem768` first in that policy as well (this repo's CI does both; the policy alone is untested with a certificate that works): on a domain-joined machine through the GPO itself, because a domain policy refresh can overwrite a value written by hand. GitHub's hosted `windows-2025` runner ships such a policy (P-384 and P-256 only), and this repo's CI runs the cmdlet and then writes the policy value directly ([research](../../docs/research/windows-schannel-hybrid-tls.md), [ADR-0005](../../docs/decisions/ADR-0005-windows-ci-writes-the-ecc-curve-order-policy.md)).

**The setting is machine-wide**: every Schannel server and client on the machine changes at once, not only Kestrel ([research](../../docs/research/windows-pqc-requirements.md)). The application, again, names no group.

**A browser can't serve as the probe.** Edge, Chrome and Firefox carry their own TLS stacks, so a browser that shows a hybrid connection says nothing about the Schannel list, and one that doesn't says nothing either. Probe with OpenSSL 3.5 or newer, from a Linux container or on the machine itself (for example after `choco install openssl`), offering the hybrid alone:

```sh
# Must complete, and print "Negotiated TLS1.3 group: X25519MLKEM768".
openssl s_client -connect your-host:443 -tls1_3 -groups X25519MLKEM768 </dev/null
```

In PowerShell, `</dev/null` becomes `'' | openssl s_client ...`.

**With an ECDSA certificate, that probe is refused.** On the hosted runner, Kestrel serving an ECDSA P-256 certificate refused a client offering `X25519MLKEM768` alone (`alert protocol version`, alert 70). It negotiated `X25519MLKEM768` with a client that also offered P-256 or P-384, and an RSA certificate negotiated it with the hybrid-only client. Why isn't established ([research](../../docs/research/windows-schannel-hybrid-tls.md)). Real clients offer classical groups beside the hybrid, so this is mainly a trap for the probe: behind an ECDSA certificate, probe with `-groups X25519MLKEM768:P-256` and read the `Negotiated TLS1.3 group:` line instead of the exit code. The tests here serve an RSA-2048 certificate on Windows. Schannel has no counterpart to the PQC-pinned profile here: the list keeps its classical groups after the hybrid, so a client without the hybrid still gets a classical group. Leaving them out would refuse those clients and, the list being machine-wide, can be expected to cut every Schannel client on the machine off from servers without the hybrid. That is untested here.

## What it protects against

- **Harvest now, decrypt later.** Traffic recorded today can be decrypted later by whoever breaks its key exchange. With X25519MLKEM768 the session keys come from both X25519 and ML-KEM-768, so a recording stays protected as long as either holds: a quantum computer that breaks X25519 still faces ML-KEM-768, and a flaw found later in ML-KEM-768 still leaves X25519.
- **A silent fall back to classical key exchange,** with the PQC-pinned profile: a client that offers only X25519 is refused rather than served. The default profile does fall back to X25519, by design and in the open: it is listed second in the file.

What it doesn't change: authentication. The server's certificate and its signature stay classical (the tests use P-256 on Linux, RSA-2048 on Windows). Authentication is not exposed to harvest now, decrypt later: it only has to hold at the moment of the handshake ([research](../../docs/research/ml-dsa-jwt-recipe.md)).

## What it needs

- **Linux**: OpenSSL **3.5 or newer, outside the CVE-2026-2673 ranges**: 3.5.6 or later in the 3.5 series, 3.6.2 or later in the 3.6 series. 3.5 brings X25519MLKEM768; CVE-2026-2673, where a server group list built with `DEFAULT` can select an unexpected group, affects 3.5.0 to 3.5.5 and 3.6.0 to 3.6.1 ([research](../../docs/research/pqc-doctor-reasons.md)). The profiles write their lists out in full, so they never use `DEFAULT`, and `ProfileTests` keeps it that way. The `10.0-alpine` tags carry OpenSSL 3.5.10: `sdk:10.0-alpine` and `aspnet:10.0-alpine` at the digests recorded on 2026-12-11, both Alpine 3.24.4 with `libssl3-3.5.10-r0` ([research](../../docs/research/openssl-conf-hybrid-tls-alpine.md)). The default tags (`sdk:10.0`, `aspnet:10.0`) are Ubuntu 24.04 with OpenSSL 3.0, which has no ML-KEM. Check what your image carries with `pqc-doctor` (`dotnet run --project src/PqcDoctor`), which reports the OpenSSL version with its patch level and whether CVE-2026-2673 affects it, and record it again whenever the tag moves.
- **The `openssl` command-line tool** for the probes, 3.5 or newer, on PATH. The .NET Alpine images don't ship it: `apk add --no-cache openssl` installs the CLI at the library's version and leaves the library alone ([research](../../docs/research/openssl-conf-hybrid-tls-alpine.md)). On Windows CI installs it with `choco upgrade openssl`, which gave OpenSSL 4.1.1 on the runner ([research](../../docs/research/windows-schannel-hybrid-tls.md)).
- **Windows**: a version whose Schannel offers `x25519_mlkem768`, configured as in [On Windows](#on-windows-schannel). CI proves it on GitHub's `windows-2025` runner: Windows Server 2025, build 26100.33828, images `20261129.326.1` and `20261207.335` ([research](../../docs/research/windows-schannel-hybrid-tls.md)). That record doesn't establish which update brought the group to that image, so this README names none; on your machine, `Get-TlsEccCurve` and the probe are the check. The PQC API itself (`MLKem.IsSupported`) needs Windows 11 24H2 or 25H2, or Windows Server 2025, with KB5068861 or later ([research](../../docs/research/windows-pqc-requirements.md)); the tests require it before they probe.
- **macOS**: unsupported in .NET 10. Run it in Docker.
- **Packages**: none. The project is `Microsoft.NET.Sdk.Web` and nothing else.

CI runs the tests with `PQC_REQUIRED=1` on both platforms: in the Alpine SDK image after `apk add --no-cache openssl`, and on the `windows-2025` runner after putting `x25519_mlkem768` first in the curve list (the step fails unless `Get-TlsEccCurve` reports it at position 0) and installing the OpenSSL client. Under `PQC_REQUIRED=1` a probe test fails, rather than skips, when ML-KEM, the `openssl` tool, or on Windows the curve list, is missing.

## How to run it

```sh
# Linux or macOS, in the Alpine SDK image (OpenSSL 3.5); PQC_REQUIRED=1 turns a skipped test into a failure
docker run --rm -e PQC_REQUIRED=1 -v "$PWD":/repo -w /repo mcr.microsoft.com/dotnet/sdk:10.0-alpine \
  sh -c 'apk add --no-cache openssl && dotnet test --project tests/HybridTls.Tests'
```

```powershell
# Windows, after the steps in "On Windows" and with openssl 3.5+ on PATH
$env:PQC_REQUIRED = '1'; dotnet test --project tests/HybridTls.Tests
```

Each test starts the recipe as its own process (`dotnet HybridTls.dll`) with a throwaway certificate generated for that test (P-256 on Linux, RSA-2048 on Windows), on Linux with `OPENSSL_CONF` naming a profile, then probes it with the `s_client` lines above. No `WebApplicationFactory`: its TestServer has no real TLS. The tests:

- on Linux and Windows, Kestrel negotiates X25519MLKEM768 with a client that offers it alone, and a classical group with a client that doesn't offer the hybrid (X25519 from the default profile on Linux, P-256 on Windows, where the runner's list has no X25519);
- on Linux, the PQC-pinned profile refuses an X25519-only client, and negotiates X25519MLKEM768;
- each profile lists its groups in full, without `DEFAULT`.

On Linux the refusal is the control: OpenSSL's defaults accept X25519, so that test fails as soon as the server stops reading the pinned profile. The pinned-profile tests skip on Windows, with a reason in the test output, and stay skipped under `PQC_REQUIRED=1`: Schannel never reads an OpenSSL file, and there is no pinned Windows variant to test ([ADR-0006](../../docs/decisions/ADR-0006-os-scoped-skips-survive-pqc-required.md)). On Windows the control is the platform gate, which reads `Get-TlsEccCurve` before any probe, and the classical probe, which shows the endpoint itself works.

Benchmark figures, with the machine that produced them, are in [`benchmarks/HybridTls.Benchmarks/RESULTS.md`](../../benchmarks/HybridTls.Benchmarks/RESULTS.md). On a laptop, in the Alpine image over loopback, a full handshake took about 2.6 ms with X25519MLKEM768 against 2.1 ms with X25519 alone. The client sent 1501 bytes against 325, and received 1747 against 670.

## What is experimental

Nothing. The recipe calls no PQC API at all, stable or experimental: OpenSSL does the key exchange. Its project does not opt in to `SYSLIB5006`.

## What it leaves out

- **A PQC-pinned Windows variant.** See [On Windows](#on-windows-schannel).
- **Windows clients, and Schannel's reading of the list without a restart.** The Windows probe is OpenSSL's client against Kestrel on the same machine, over loopback, after a fresh start of the server.
- **The rest of the system `openssl.cnf`.** `OPENSSL_CONF` replaces `/etc/ssl/openssl.cnf` for the process; it doesn't extend it. Carry anything else your system file sets (another provider, FIPS settings) into your copy of the profile.
- **Outbound connections.** `OPENSSL_CONF` governs every OpenSSL use in the process, `HttpClient` and `SslStream` included. Under the pinned profile, calls to servers that don't offer X25519MLKEM768 can be expected to fail too. Only the inbound Kestrel side is tested.
- **TLS 1.2 clients.** X25519MLKEM768 exists only in TLS 1.3. Under the default profile a TLS 1.2 client gets classical X25519. Restrict Kestrel to TLS 1.3 (`SslProtocols`) if you need to rule that out; the recipe leaves Kestrel's protocol defaults alone.
- **Changing the file under a running server.** OpenSSL reads it at start-up. Restart the process after a change.
- **Other peers.** The probes use OpenSSL's own client (3.5.10 on Linux, the version `choco` installs on Windows), over loopback. Browsers carry their own TLS stacks and are not tested here.
- **ML-DSA certificates.** The certificate is classical; see the note under "What it protects against".
- **Certificate management.** Your certificate and key come from your own store; the tests make a throwaway one and never write it to the repo.
