# OpenSSL in Ubuntu 24.04 and the default .NET 10 image tags

- **Question**: which OpenSSL do Ubuntu 24.04 and the default .NET 10 tags (`sdk:10.0`, `aspnet:10.0`, `10.0-noble`) carry, and is it below the OpenSSL 3.5 that .NET needs for PQC on Linux?
- **Retrieved**: 2026-12-11
- **Sources**:
  - A local run of the images below, a primary observation, on Docker 29.10.1 on a Fedora 44 x86-64 host.
  - Microsoft Learn, "What's new in .NET libraries for .NET 10" (updated 2026-12-01): https://learn.microsoft.com/en-us/dotnet/core/whats-new/dotnet-10/libraries#post-quantum-cryptography-pqc
  - .NET Blog, "Post-Quantum Cryptography in .NET", 2025-11-18: https://devblogs.microsoft.com/dotnet/post-quantum-cryptography-in-dotnet/
  - dotnet/dotnet-docker `README.sdk.md` and `README.aspnet.md` (`main`, last changed 2026-12-08, commit `f68f8267`): https://github.com/dotnet/dotnet-docker/blob/main/README.sdk.md
  - Launchpad, openssl in Ubuntu noble: https://launchpad.net/ubuntu/noble/+source/openssl
  - actions/runner-images `images/ubuntu/Ubuntu2404-Readme.md` (last changed 2026-12-04, commit `ab6736e9`): https://github.com/actions/runner-images/blob/main/images/ubuntu/Ubuntu2404-Readme.md

## What .NET needs

- Learn: "The PQC algorithms are available on systems where the system cryptographic libraries are OpenSSL 3.5 (or newer) or Windows CNG with PQC support."
- Blog: "For Linux, you need OpenSSL 3.5 or newer".

## Which tags are Ubuntu 24.04

dotnet-docker's tag tables list `10.0.405-noble, 10.0-noble, 10.0.405, 10.0` (SDK) and `10.0.16-noble, 10.0-noble, 10.0.16, 10.0` (ASP.NET Core) under OS "Ubuntu 24.04". The bare `10.0` tag is the noble image.

## Observation

`docker run --rm <image> sh -c 'cat /etc/os-release; openssl version; dpkg -l libssl3t64'`, digest from `docker image inspect --format '{{index .RepoDigests 0}}'`:

| Tag | Digest | OS | `openssl version` | `libssl3t64` |
| --- | ------ | -- | ----------------- | ------------ |
| `sdk:10.0` | `sha256:aff8e56307cc2389d1b07d60a2d9512402361d445be6e24630e1edf89ae50bcd` | Ubuntu 24.04.5 LTS (noble) | `OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)` | `3.0.13-0ubuntu3.18` |
| `sdk:10.0-noble` | same digest as `sdk:10.0` | same | same | same |
| `aspnet:10.0` | `sha256:e4f02c02f087efd118ac2d279306df7ef2c686945dd9e42e53a5666564830cd7` | Ubuntu 24.04.5 LTS (noble) | `OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)` | `3.0.13-0ubuntu3.18` |

A console app (`net10.0`, SDK 10.0.405) printed `SafeEvpPKeyHandle.OpenSslVersion` and the `IsSupported` flags. It was run with `docker run --rm -v "$PWD":/src -w /src <image> dotnet run`:

```
== sdk:10.0
Runtime: .NET 10.0.16
OpenSSL: 0x300000D0
MLKem.IsSupported:  False
MLDsa.IsSupported:  False
SlhDsa.IsSupported: False
== sdk:10.0-alpine   (sha256:044eb0d119adb0b9f8a2a9ad039742d61aa70ff17a8e9d67648464250da0193e)
Runtime: .NET 10.0.16
OpenSSL: 0x305000A0
MLKem.IsSupported:  True
MLDsa.IsSupported:  True
SlhDsa.IsSupported: True
```

`0x300000D0` is OpenSSL 3.0.13, the library .NET loaded. `0x305000A0` is 3.5.10. The probe needed `<NoWarn>SYSLIB5006</NoWarn>` only for `SlhDsa`. `MLKem` and `MLDsa` compiled without it.

## Ubuntu archive and the GitHub runner

- Launchpad, noble: Release `3.0.13-0ubuntu3`, Security `3.0.13-0ubuntu3.18`, Updates `3.0.13-0ubuntu3.18`, Proposed `3.0.13-0ubuntu3.19`. All are 3.0.13 builds.
- runner-images `Ubuntu2404-Readme.md` (Image Version `20261129.29.1`, OS Version `24.04.5 LTS`) lists `OpenSSL 3.0.13-0ubuntu3.16`.

## Limits

- One pull of each tag on 2026-12-11, `amd64` only. The tags move, and the digests above pin what was run.
- packages.ubuntu.com did not answer during the session. Launchpad was used instead.
- The runner readme is the image's own manifest, not a run on the runner. It lags the archive (`ubuntu3.16` vs `ubuntu3.18`), but both are 3.0.13.
- `aspnet:10.0` was checked for the package only, not with the console app. It carries the same `libssl3t64` as `sdk:10.0`.

## Verdict

- `sdk:10.0`, `sdk:10.0-noble` and `aspnet:10.0` are Ubuntu 24.04.5 with **OpenSSL 3.0.13**, which is below the 3.5 that .NET requires. In `sdk:10.0`, `MLKem`, `MLDsa` and `SlhDsa` all report `IsSupported == False`.
- Ubuntu noble's archive carries only 3.0.13 builds in every pocket, and GitHub's `ubuntu-24.04` runner image lists OpenSSL `3.0.13-0ubuntu3.16`.
- `sdk:10.0-alpine` (OpenSSL 3.5.10) reports all three as `True`. Build, test and ship on the Alpine tags.
