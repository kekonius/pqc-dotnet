# Crypto-agility benchmark results

One run, on one laptop, in a container. Treat the figures as an order of magnitude for your own hardware, not a promise. This run was noisy: the laptop was thermally throttled (BenchmarkDotNet reports a 0.74 GHz maximum clock), and the standard deviations are high, so compare members by their medians.

## Machine

| Field | Value |
| ----- | ----- |
| Recorded | 2026-12-10 |
| CPU | Intel Core i7-1065G7 @ 1.30 GHz, 4 cores / 8 threads (a laptop, not a server), throttled to 0.74 GHz during the run |
| Host OS | Fedora 44, Linux kernel 7.3.6-200.fc44.x86_64, Docker 29.10.1 |
| Container image | `mcr.microsoft.com/dotnet/sdk:10.0-alpine` (Alpine Linux 3.24.4) |
| Crypto library | OpenSSL 3.5.10 (`libcrypto3-3.5.10-r0`) |
| .NET | SDK 10.0.405, runtime 10.0.16, X64 RyuJIT x86-64-v4 |
| Tool | BenchmarkDotNet 0.15.8, default job, `MemoryDiagnoser` |

## Inputs

A 1024-byte payload, a 16-byte key id (`benchmark-key-01`) and an 18-byte context. Keys are generated per run. The benchmark's key store imports fresh key objects on every call, as an adapter must ([ADR-0002](../../docs/decisions/ADR-0002-agility-recipe-disposes-key-records.md)), so `Write` and `Read` include one key import.

## Figures

| Member | Operation | Mean | Median | StdDev | Allocated (managed) |
| ------ | --------- | ---: | -----: | -----: | ------------------: |
| `0x0001` classical | `Write` | 312.0 µs | 278.3 µs | 88.4 µs | 3.95 KB |
| `0x0001` classical | `Read` | 383.5 µs | 332.9 µs | 165.2 µs | 3.92 KB |
| `0x0001` classical | `GetPayloadLength` | 1.52 µs | 1.38 µs | 0.35 µs | 608 B |
| `0x0002` hybrid | `Write` | 479.8 µs | 457.8 µs | 73.2 µs | 6.16 KB |
| `0x0002` hybrid | `Read` | 611.2 µs | 503.9 µs | 211.0 µs | 5.05 KB |
| `0x0002` hybrid | `GetPayloadLength` | 1.28 µs | 1.26 µs | 0.12 µs | 616 B |
| `0x0003` PQC-only | `Write` | 183.5 µs | 182.5 µs | 20.3 µs | 3.91 KB |
| `0x0003` PQC-only | `Read` | 204.4 µs | 198.0 µs | 24.0 µs | 1.90 KB |
| `0x0003` PQC-only | `GetPayloadLength` | 0.04 µs | 0.04 µs | 0.01 µs | 88 B |

`Write` covers the key lookup and import, the record checks, ephemeral P-256 key generation and ECDH and/or ML-KEM-768 encapsulation, the combiner and AES-256-GCM. `Read` covers the parse, the lookup and import, the record checks, ECDH and/or decapsulation, the combiner and AES-256-GCM. `GetPayloadLength` is the parse alone; for the two members with a P-256 point, most of it is the explicit on-curve check.

## Envelope sizes

Sizes are fixed by the algorithm id, not measured: the member's fixed overhead, plus the key id, plus the payload. The benchmark prints them before it runs:

| Member | 0-byte payload | 1024-byte payload |
| ------ | -------------: | ----------------: |
| `0x0001` classical | 117 bytes | 1141 bytes |
| `0x0002` hybrid | 1205 bytes | 2229 bytes |
| `0x0003` PQC-only | 1140 bytes | 2164 bytes |

That is 101, 1189 and 1124 bytes of fixed overhead with the 16-byte key id above; the README's overhead table holds the same figures, and `ParseTests.Members_EnvelopeOverhead_MatchesDocumentedTable` checks them.

## Reproduce

```sh
docker run --rm -v "$PWD":/src:ro mcr.microsoft.com/dotnet/sdk:10.0-alpine sh -c \
  'cp -r /src /work && cd /work && dotnet run -c Release --project benchmarks/CryptoAgility.Benchmarks -- --filter "*"'
```
