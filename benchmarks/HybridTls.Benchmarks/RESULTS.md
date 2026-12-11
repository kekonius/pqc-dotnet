# Hybrid TLS benchmark results

One run, on one laptop, in a container, over loopback. Treat the figures as an order of magnitude for your own hardware, not a promise.

## Machine

| Field | Value |
| ----- | ----- |
| Recorded | 2026-12-11 |
| CPU | Intel Core i7-1065G7 @ 1.30 GHz, 4 cores / 8 threads (a laptop, not a server) |
| Host OS | Fedora 44, Linux kernel 7.3.6-200.fc44.x86_64, Docker 29.10.1 |
| Container image | `mcr.microsoft.com/dotnet/sdk:10.0-alpine` (`sha256:044eb0d119adb0b9f8a2a9ad039742d61aa70ff17a8e9d67648464250da0193e`, Alpine Linux 3.24.4) |
| Crypto library | OpenSSL 3.5.10 (`libssl3-3.5.10-r0`, `libcrypto3-3.5.10-r0`), on both ends of the connection |
| .NET | SDK 10.0.405, runtime 10.0.16, X64 RyuJIT x86-64-v4 |
| Tool | BenchmarkDotNet 0.15.8, default job, `MemoryDiagnoser` |

## Inputs

- **Server**: the recipe as shipped, `dotnet HybridTls.dll` in its own process, with `OPENSSL_CONF` naming the default profile (`X25519MLKEM768:X25519`) and a throwaway self-signed P-256 certificate. It is warmed with 2000 handshakes before timing, so the first job doesn't pay for the server's JIT.
- **Client**: .NET's `SslStream`, TLS 1.3 only, session resumption off (`AllowTlsResume = false`), so every handshake is a full one. It pins the certificate's SHA-256 hash. Each job runs in its own process with `OPENSSL_CONF` naming a client profile that offers one group alone ([`client/`](client/)), so the server negotiates exactly that group.
- **One operation**: a TCP connect over loopback, then the handshake, until the client has sent its `Finished`. No HTTP request.

## Time

| Client offers | Mean | Error | StdDev | Ratio | Allocated (managed, client) |
| ------------- | ---: | ----: | -----: | ----: | --------------------------: |
| X25519 alone | 2.134 ms | 0.036 ms | 0.065 ms | 1.00 | 6.2 KB |
| X25519MLKEM768 alone | 2.569 ms | 0.051 ms | 0.088 ms | 1.20 | 6.2 KB |

BenchmarkDotNet removed 7 (X25519) and 4 (X25519MLKEM768) high outliers.

The hybrid adds about 0.44 ms to a full handshake on this machine, client and server together, about 20%. Most of a handshake here is TCP, the certificate signature, and .NET and Kestrel overhead, which both cases share. A resumed session, or a request on a connection already open, pays none of it again.

An earlier run without the server warm-up put X25519 at 5.3 ms, bimodal, against 2.5 ms for the hybrid: the first job paid for the fresh server's JIT. The warm-up is in `Program.cs` for that reason.

## Size

Printed by `Program.cs` before the timed runs: one full handshake per client profile, every byte the client's socket sent and received until the handshake completed, TCP payload only (TLS record headers included; TCP/IP headers not).

| Client offers | Client sent | Client received |
| ------------- | ----------: | --------------: |
| X25519 alone | 325 B | 670 B |
| X25519MLKEM768 alone | 1501 B | 1747 B |
| OpenSSL 3.5's own defaults (X25519MLKEM768 and X25519 key shares) | 1559 B | 1748 B |

The hybrid costs 1176 bytes more from the client and 1077 bytes more from the server. The key shares account for it: the client's carries an ML-KEM-768 encapsulation key (1184 bytes) beside its X25519 key, and the server's an ML-KEM-768 ciphertext (1088 bytes) beside its own (sizes from .NET's `MLKemAlgorithm.MLKem768`). The few bytes either way come from other extensions, which this run did not dissect. OpenSSL 3.5's default client sends both key shares, so it pays the hybrid's size whichever group the server picks. The received figure moves by a byte or two between runs, because an ECDSA signature's DER encoding varies in length.

At 1501 bytes, the client's first flight no longer fits in one TCP segment on a 1500-byte Ethernet path. Network paths that mishandle a `ClientHello` split across segments were not tested.

## Reproduce

```sh
docker run --rm -v "$PWD":/src:ro mcr.microsoft.com/dotnet/sdk:10.0-alpine sh -c \
  'cp -r /src /work && cd /work && dotnet run -c Release --project benchmarks/HybridTls.Benchmarks -- --filter "*"'
```

The benchmark needs no `openssl` CLI: the client is .NET's `SslStream`.
