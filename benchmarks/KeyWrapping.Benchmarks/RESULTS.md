# Key-wrapping benchmark results

One run, on one laptop, in a container. Treat the figures as an order of magnitude for your own hardware, not a promise.

## Machine

| Field | Value |
| ----- | ----- |
| Recorded | 2026-12-10 |
| CPU | Intel Core i7-1065G7 @ 1.30 GHz, 4 cores / 8 threads (a laptop, not a server) |
| Host OS | Fedora 44, Linux kernel 7.3.6-200.fc44.x86_64, Docker 29.10.1 |
| Container image | `mcr.microsoft.com/dotnet/sdk:10.0-alpine` (Alpine Linux 3.24.4) |
| Crypto library | OpenSSL 3.5.10 (`libcrypto3-3.5.10-r0`) |
| .NET | SDK 10.0.405, runtime 10.0.16, X64 RyuJIT x86-64-v4 |
| Tool | BenchmarkDotNet 0.15.8, default job, `MemoryDiagnoser` |

## Inputs

A 32-byte data key, a 16-byte key id (`benchmark-key-01`) and an 18-byte context. Keys are generated per run.

## Figures

| Operation | Mean | Error | StdDev | Allocated (managed) |
| --------- | ---: | ----: | -----: | ------------------: |
| `Wrap` (ephemeral P-256 key generation, ECDH, ML-KEM-768 encapsulation, combiner, AES-256-GCM) | 322.0 µs | 7.6 µs | 21.0 µs | 6.09 KB |
| `Unwrap` (point check, ECDH, ML-KEM-768 decapsulation, combiner, AES-256-GCM) | 261.7 µs | 6.5 µs | 17.9 µs | 2.64 KB |
| `Parse` (length and point checks, field copies) | 1.43 µs | 0.03 µs | 0.06 µs | 1.94 KB |

BenchmarkDotNet removed 12, 12 and 9 high outliers respectively; the laptop runs at a 1.33 GHz maximum clock in this configuration.

## Wrapped-key size

The size is fixed by algorithm id 1, not measured: **1216 bytes plus the key id**, so 1232 bytes for the 16-byte key id above. Of that, the ML-KEM-768 ciphertext is 1088 bytes and the P-256 ephemeral point 65. `ParseTests.The_byte_form_is_1216_bytes_plus_the_key_id` asserts it.

## Reproduce

```sh
docker run --rm -v "$PWD":/src:ro mcr.microsoft.com/dotnet/sdk:10.0-alpine sh -c \
  'cp -r /src /work && cd /work && dotnet run -c Release --project benchmarks/KeyWrapping.Benchmarks -- --filter "*"'
```
