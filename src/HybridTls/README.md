# Hybrid TLS on Kestrel (Linux)

This recipe makes Kestrel negotiate **X25519MLKEM768**, the hybrid of the classical X25519 and the post-quantum ML-KEM-768, as its TLS 1.3 key exchange, **without changing application code**. On Linux, Kestrel's TLS is OpenSSL, and OpenSSL takes its key-exchange groups from its configuration. The recipe is two OpenSSL config files, and the environment variable `OPENSSL_CONF` names one of them when the process starts:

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

## What it protects against

- **Harvest now, decrypt later.** Traffic recorded today can be decrypted later by whoever breaks its key exchange. With X25519MLKEM768 the session keys come from both X25519 and ML-KEM-768, so a recording stays protected as long as either holds: a quantum computer that breaks X25519 still faces ML-KEM-768, and a flaw found later in ML-KEM-768 still leaves X25519.
- **A silent fall back to classical key exchange,** with the PQC-pinned profile: a client that offers only X25519 is refused rather than served. The default profile does fall back to X25519, by design and in the open: it is listed second in the file.

What it doesn't change: authentication. The server's certificate and its signature stay classical (the tests use P-256). Authentication is not exposed to harvest now, decrypt later: it only has to hold at the moment of the handshake ([research](../../docs/research/ml-dsa-jwt-recipe.md)).

## What it needs

- **Linux**: OpenSSL **3.5.6 or newer**. 3.5 brings X25519MLKEM768; 3.5.6 fixes CVE-2026-2673, where a server group list built with `DEFAULT` can select an unexpected group. The profiles write their lists out in full, so they never use `DEFAULT`, and `ProfileTests` keeps it that way. The `10.0-alpine` tags carry OpenSSL 3.5.10: `sdk:10.0-alpine` and `aspnet:10.0-alpine` at the digests recorded on 2026-12-11, both Alpine 3.24.4 with `libssl3-3.5.10-r0` ([research](../../docs/research/openssl-conf-hybrid-tls-alpine.md)). The default tags (`sdk:10.0`, `aspnet:10.0`) are Ubuntu 24.04 with OpenSSL 3.0, which has no ML-KEM. Check what your image carries with `pqc-doctor` (`dotnet run --project src/PqcDoctor`), which reports the OpenSSL version with its patch level, and record it again whenever the tag moves.
- **The `openssl` command-line tool** for the probes, 3.5 or newer. The .NET Alpine images don't ship it: `apk add --no-cache openssl` installs the CLI at the library's version and leaves the library alone ([research](../../docs/research/openssl-conf-hybrid-tls-alpine.md)).
- **Windows**: Kestrel runs on Schannel there, which ignores `OPENSSL_CONF`; the group is a machine-wide setting instead. The Windows half of this recipe, and its CI proof, is [#12](https://github.com/kekonius/pqc-dotnet/issues/12). Until it lands, the probe tests skip on Windows with a reason that names #12 and is printed in the test output. That skip is about the operating system, not a missing PQC capability, so it stands even under `PQC_REQUIRED=1`.
- **macOS**: unsupported in .NET 10. Run it in Docker.
- **Packages**: none. The project is `Microsoft.NET.Sdk.Web` and nothing else.

CI runs the tests with `PQC_REQUIRED=1` in the Alpine SDK image, after `apk add --no-cache openssl`.

## How to run it

```sh
# Linux or macOS, in the Alpine SDK image (OpenSSL 3.5); PQC_REQUIRED=1 turns a skipped test into a failure
docker run --rm -e PQC_REQUIRED=1 -v "$PWD":/repo -w /repo mcr.microsoft.com/dotnet/sdk:10.0-alpine \
  sh -c 'apk add --no-cache openssl && dotnet test --project tests/HybridTls.Tests'
```

Each test starts the recipe as its own process (`dotnet HybridTls.dll`) with `OPENSSL_CONF` naming a profile and a throwaway P-256 certificate generated for that test, then probes it with the `s_client` lines above. No `WebApplicationFactory`: its TestServer has no real TLS. The tests:

- the default profile negotiates X25519MLKEM768 with a client that offers it alone, and X25519 with a client that offers only that;
- the PQC-pinned profile refuses an X25519-only client, and negotiates X25519MLKEM768;
- each profile lists its groups in full, without `DEFAULT`.

The refusal is the control: OpenSSL's defaults accept X25519, so that test fails as soon as the server stops reading the pinned profile.

Benchmark figures, with the machine that produced them, are in [`benchmarks/HybridTls.Benchmarks/RESULTS.md`](../../benchmarks/HybridTls.Benchmarks/RESULTS.md). On a laptop, in the Alpine image over loopback, a full handshake took about 2.6 ms with X25519MLKEM768 against 2.1 ms with X25519 alone. The client sent 1501 bytes against 325, and received 1747 against 670.

## What is experimental

Nothing. The recipe calls no PQC API at all, stable or experimental: OpenSSL does the key exchange. Its project does not opt in to `SYSLIB5006`.

## What it leaves out

- **Windows and Schannel.** See [#12](https://github.com/kekonius/pqc-dotnet/issues/12).
- **The rest of the system `openssl.cnf`.** `OPENSSL_CONF` replaces `/etc/ssl/openssl.cnf` for the process; it doesn't extend it. Carry anything else your system file sets (another provider, FIPS settings) into your copy of the profile.
- **Outbound connections.** `OPENSSL_CONF` governs every OpenSSL use in the process, `HttpClient` and `SslStream` included. Under the pinned profile, calls to servers that don't offer X25519MLKEM768 can be expected to fail too. Only the inbound Kestrel side is tested.
- **TLS 1.2 clients.** X25519MLKEM768 exists only in TLS 1.3. Under the default profile a TLS 1.2 client gets classical X25519. Restrict Kestrel to TLS 1.3 (`SslProtocols`) if you need to rule that out; the recipe leaves Kestrel's protocol defaults alone.
- **Changing the file under a running server.** OpenSSL reads it at start-up. Restart the process after a change.
- **Other peers.** The probes use OpenSSL's own client (3.5.10), over loopback. Browsers carry their own TLS stacks and are not tested here.
- **ML-DSA certificates.** The certificate is classical; see the note under "What it protects against".
- **Certificate management.** Your certificate and key come from your own store; the tests make a throwaway one and never write it to the repo.
