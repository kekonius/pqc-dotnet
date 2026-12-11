# OpenSSL groups through `OPENSSL_CONF` in the Alpine image

- **Question**: does a repo-local OpenSSL config, named by the `OPENSSL_CONF` environment variable, set the TLS key-exchange groups that Kestrel offers in the .NET 10 Alpine image? (#8)
- **Retrieved**: 2026-12-11 (the run finished before 03:27Z)
- **Source**: a local run in the pinned image below, a primary observation, on Docker 29.10.1 (`docker version`) on a Fedora 44 x86-64 host (kernel `7.3.6-200.fc44`). The throwaway Kestrel app and its run script lived outside the repo and aren't kept. This file records the commands that reproduce the run (under Setup). Output blocks are excerpts: the lines shown are verbatim, except that `s_client`'s thread-id prefix is cut from error lines, and lines that don't bear on the result are left out.

## Image

| Field | Value |
| ----- | ----- |
| Tag | `mcr.microsoft.com/dotnet/sdk:10.0-alpine` |
| Digest | `sha256:044eb0d119adb0b9f8a2a9ad039742d61aa70ff17a8e9d67648464250da0193e` |
| Alpine | `3.24.4` |
| .NET SDK / runtime | `10.0.405` / `Microsoft.NETCore.App 10.0.16`, `Microsoft.AspNetCore.App 10.0.16` |
| Library packages, as shipped | `libcrypto3-3.5.10-r0`, `libssl3-3.5.10-r0` |
| `OPENSSL_CONF` in the image | unset |
| `/etc/ssl/openssl.cnf` | sets `config_diagnostics = 1` and names the default provider in `[provider_sect]` (with `activate = 1` commented out); no `ssl_conf`, `system_default` or `Groups` lines |

The runtime image a recipe would ship on carries the same library:

| Field | Value |
| ----- | ----- |
| Tag | `mcr.microsoft.com/dotnet/aspnet:10.0-alpine` |
| Digest | `sha256:9dd98219c969bce690111b002347724bbcb903c4604ec3bd09b452ed640b816a` |
| Alpine | `3.24.4` |
| Runtime | `Microsoft.NETCore.App 10.0.16`, `Microsoft.AspNetCore.App 10.0.16` |
| Library packages | `libcrypto3-3.5.10-r0`, `libssl3-3.5.10-r0` |

### Is it at least 3.5.6?

Yes. OpenSSL 3.5.10 is past 3.5.6, the release that fixed CVE-2026-2673 (a server group list built with `DEFAULT` can select an unexpected group). The configs below write the list out in full anyway. No newer tag is needed.

### The CLI matches the library .NET loads

The SDK image has no `openssl` command-line tool, so the probe installs it. That install leaves the library where it was:

```
## libssl before apk add
libcrypto3-3.5.10-r0
libssl3-3.5.10-r0
## apk add --no-cache openssl
(1/1) Installing openssl (3.5.10-r0)
## libssl after apk add
libcrypto3-3.5.10-r0
libssl3-3.5.10-r0
openssl-3.5.10-r0
## openssl version -a
OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)
OPENSSLDIR: "/etc/ssl"
MODULESDIR: "/usr/lib/ossl-modules"
```

`pqc-doctor`, run in the same container after the install, from the repo mounted read-only at `/repo` (`dotnet run --project /repo/src/PqcDoctor --artifacts-path /tmp/doctor`):

```
OS:              Alpine Linux v3.24
Crypto library:  OpenSSL 3.5.10

MLKem            supported
MLDsa            supported
```

The CLI, its library and the library .NET loads are all 3.5.10. `apk add` only pulls a newer `libssl3` when the index holds one newer than the image's, so a test image should record both versions again whenever the tag moves.

## Setup

Two configs, each a complete file. The second differs only in its `Groups` line.

`hybrid.cnf`:

```ini
openssl_conf = openssl_init

[openssl_init]
ssl_conf = ssl_configuration

[ssl_configuration]
system_default = tls_system_default

[tls_system_default]
Groups = X25519MLKEM768:X25519
```

`pinned.cnf`: the same, with `Groups = X25519MLKEM768`.

The server is a minimal Kestrel app (`Microsoft.NET.Sdk.Web`, `net10.0`), with no TLS settings beyond its certificate:

```csharp
builder.WebHost.ConfigureKestrel(kestrel =>
    kestrel.ListenAnyIP(5001, listen =>
        listen.UseHttps(X509Certificate2.CreateFromPemFile("/work/cert.pem", "/work/key.pem"))));
```

The certificate is a throwaway P-256 self-signed one, made in the container (`openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=localhost`). It is never written to the repo.

The run, with the configs and app at `/spike` and this repo at `/repo`:

```sh
docker run --rm -v "$PWD":/repo:ro -v "$SPIKE":/spike:ro \
  mcr.microsoft.com/dotnet/sdk:10.0-alpine@sha256:044eb0d119adb0b9f8a2a9ad039742d61aa70ff17a8e9d67648464250da0193e /spike/run.sh
# inside run.sh, after apk add --no-cache openssl and the certificate:
dotnet build /spike/app --artifacts-path /tmp/app -c Release
OPENSSL_CONF=/spike/conf/hybrid.cnf dotnet /tmp/app/bin/Spike/release/Spike.dll &   # Probe 1
OPENSSL_CONF=/spike/conf/pinned.cnf dotnet /tmp/app/bin/Spike/release/Spike.dll &   # Probe 2
env -u OPENSSL_CONF dotnet /tmp/app/bin/Spike/release/Spike.dll &                   # Control
```

Each run starts a fresh Kestrel process with `OPENSSL_CONF` set (or unset) for that process only, waits for port 5001, runs the two `s_client` lines shown, and stops the process. The probing `s_client` runs without `OPENSSL_CONF` and offers exactly the group named by `-groups`, so a refusal comes from the server's config. `s_client` prints `self-signed certificate` verification errors, expected here, which aren't shown below.

## Probe 1: the hybrid config

Kestrel with `OPENSSL_CONF=/spike/conf/hybrid.cnf`:

```
$ openssl s_client -connect 127.0.0.1:5001 -tls1_3 -groups X25519MLKEM768 </dev/null
Negotiated TLS1.3 group: X25519MLKEM768
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
exit code: 0

$ openssl s_client -connect 127.0.0.1:5001 -tls1_3 -groups X25519 </dev/null
Peer Temp Key: X25519, 253 bits
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
exit code: 0
```

The client offered `X25519MLKEM768` alone and the handshake completed, so Kestrel negotiated the hybrid group. The classical fallback in the list also works.

## Probe 2: the PQC-pinned config

Kestrel with `OPENSSL_CONF=/spike/conf/pinned.cnf`:

```
$ openssl s_client -connect 127.0.0.1:5001 -tls1_3 -groups X25519 </dev/null
error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:ssl/record/rec_layer_s3.c:918:SSL alert number 40
Negotiated TLS1.3 group: <NULL>
New, (NONE), Cipher is (NONE)
exit code: 1

$ openssl s_client -connect 127.0.0.1:5001 -tls1_3 -groups X25519MLKEM768 </dev/null
Negotiated TLS1.3 group: X25519MLKEM768
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
exit code: 0
```

The X25519-only client was refused with a `handshake_failure` alert (40), and the hybrid client still got through.

## Control: no `OPENSSL_CONF`

Kestrel with the variable unset, which leaves the image's `/etc/ssl/openssl.cnf`:

```
$ openssl s_client -connect 127.0.0.1:5001 -tls1_3 -groups X25519 </dev/null
Peer Temp Key: X25519, 253 bits
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
exit code: 0

$ openssl s_client -connect 127.0.0.1:5001 -tls1_3 -groups X25519MLKEM768 </dev/null
Negotiated TLS1.3 group: X25519MLKEM768
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
exit code: 0
```

Without the pinned config, X25519 is accepted, so Probe 2's refusal comes from Kestrel's process reading `pinned.cnf`. The control also shows that, in this image, OpenSSL's defaults already negotiate the hybrid group with a client that offers it. The config is what makes the list explicit and what removes a fallback.

## Limits

- One run, on one image digest, over loopback, on an x86-64 host. A later digest under the same tag can carry a different Alpine release and OpenSSL version. Record both again when the tag moves.
- `OPENSSL_CONF` replaces `/etc/ssl/openssl.cnf`; it doesn't extend it. The repo-local file is the process's whole OpenSSL config. Here that drops the image's `config_diagnostics = 1` and its provider section. The handshakes above show the default provider's algorithms were still available, ML-KEM included. A deployment that relies on other settings in the system file (another provider, FIPS) has to carry them in its own.
- What happens when `OPENSSL_CONF` names a missing or malformed file was not tested. Without `config_diagnostics = 1`, OpenSSL may skip a bad config instead of failing, which would leave the default groups in force and X25519 accepted. The pinned-config refusal in Probe 2 is the check that catches this, so it belongs in any deployment's own verification.
- `OPENSSL_CONF` governs every OpenSSL use in the process, outbound `HttpClient` and `SslStream` connections included. Only the inbound Kestrel side was probed. Under the pinned config, outbound calls to servers without `X25519MLKEM768` would be expected to fail too, but this was not tested.
- Each probe used a fresh Kestrel process, and changing the file under a running server wasn't tested.
- The probing client was OpenSSL 3.5.10 in the same container. No .NET client, browser or other TLS stack was tested as the peer.
- The certificate was P-256. An ML-DSA certificate was out of scope.
- The `aspnet:10.0-alpine` row comes from its package list. The probes ran in the SDK image only.

## Verdict

- **Confirmed.** In `sdk:10.0-alpine` (digest above, Alpine 3.24.4, OpenSSL 3.5.10), a repo-local config named by `OPENSSL_CONF` sets the groups Kestrel offers. With `Groups = X25519MLKEM768:X25519`, a client pinned to `X25519MLKEM768` negotiates it. With `Groups = X25519MLKEM768` alone, an X25519-only client is refused, which proves the config was read.
- **No newer tag is needed.** The image ships OpenSSL 3.5.10, at or above 3.5.6, and `apk add openssl` installs a CLI of the same version without touching the library .NET loads.
- **For #11**: the recipe can carry its own config file and set `OPENSSL_CONF` for the server process. Its test image needs `apk add openssl` for the `s_client` probe, and the pinned-config refusal is the check that proves the file was read.
