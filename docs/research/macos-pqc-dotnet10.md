# PQC on macOS in .NET 10

- **Question**: does .NET 10 support `MLKem`, `MLDsa`, `SlhDsa` and `CompositeMLDsa` on macOS, or does `IsSupported` return `false`? Does .NET use a Homebrew OpenSSL on macOS?
- **Retrieved**: 2026-12-11
- **Sources**:
  - dotnet/runtime `release/10.0` at commit `107933a553cffec482783cc6b83c894aa493606b` (2026-12-09), read through `gh api`:
    - https://github.com/dotnet/runtime/blob/107933a553cffec482783cc6b83c894aa493606b/src/libraries/System.Security.Cryptography/src/System.Security.Cryptography.csproj
    - https://github.com/dotnet/runtime/tree/107933a553cffec482783cc6b83c894aa493606b/src/libraries/Common/src/System/Security/Cryptography (`MLKem.cs`, `MLDsa.cs`, `SlhDsa.cs`, `CompositeMLDsa.cs` and their `*Implementation.NotSupported.cs`)
  - .NET Blog, Jeremy Barton, "Post-Quantum Cryptography in .NET", 2025-11-18: https://devblogs.microsoft.com/dotnet/post-quantum-cryptography-in-dotnet/
  - Microsoft Learn, "What's new in .NET libraries for .NET 10" (updated 2026-12-01): https://learn.microsoft.com/en-us/dotnet/core/whats-new/dotnet-10/libraries#post-quantum-cryptography-pqc

## How the build picks a crypto backend

`System.Security.Cryptography.csproj` sets the backend per target platform:

```xml
<UseAppleCrypto Condition="'$(TargetPlatformIdentifier)' == 'osx' or '$(TargetPlatformIdentifier)' == 'ios' or '$(TargetPlatformIdentifier)' == 'tvos'">true</UseAppleCrypto>
<UseOpenSsl Condition="'$(TargetPlatformIdentifier)' == 'unix'">true</UseOpenSsl>
```

So the `osx` build is an Apple-crypto build, not an OpenSSL build. The `<ItemGroup Condition="'$(UseOpenSsl)' == 'true'">` group, which compiles `MLKemImplementation.OpenSsl.cs`, `MLDsaImplementation.OpenSsl.cs`, `SlhDsaImplementation.OpenSsl.cs` and `CompositeMLDsaImplementation.OpenSsl.cs`, is not part of it.

The `<ItemGroup Condition="'$(UseAppleCrypto)' == 'true'">` group (csproj lines 1308 to 1443) compiles the stubs instead:

- `CompositeMLDsaImplementation.NotSupported.cs`, `MLDsaImplementation.NotSupported.cs`, `MLKemImplementation.NotSupported.cs`, `SlhDsaImplementation.NotSupported.cs`
- `MLDsaOpenSsl.NotSupported.cs`, `MLKemOpenSsl.NotSupported.cs`, `SlhDsaOpenSsl.NotSupported.cs`

The `osx`-only group (`'$(TargetPlatformIdentifier)' == 'osx'`) adds `OpenSsl.NotSupported.cs`.

## What the stubs return

- `MLKem.IsSupported => MLKemImplementation.IsSupported;` and the stub has `internal static new bool IsSupported => false;`
- `MLDsa.IsSupported { get; } = MLDsaImplementation.SupportsAny();` and the stub has `internal static partial bool SupportsAny() => false;`
- `SlhDsa.IsSupported { get; } = SlhDsaImplementation.SupportsAny();` and the stub has `SupportsAny() => false;`
- `CompositeMLDsa.IsSupported { get; } = CompositeMLDsaImplementation.SupportsAny();` and the stub has `SupportsAny() => false;`
- The stub constructors and `GenerateKeyCore` throw `PlatformNotSupportedException`. `MLKemOpenSsl.NotSupported.cs` throws `PlatformNotSupportedException` too.

## What Microsoft says

- Learn: "The PQC algorithms are available on systems where the system cryptographic libraries are OpenSSL 3.5 (or newer) or Windows CNG with PQC support." macOS is not in that list.
- Blog: "we don't (usually) add an algorithm unless two (or more) of our supported OSes offer it", and "if an algorithm feature is exposed by any two of Windows, OpenSSL, or macOS". The post gives Linux ("OpenSSL 3.5 or newer") and Windows setup steps and none for macOS.

## Limits

- No Microsoft document read this session says in words "macOS is unsupported". The verdict rests on the source code above plus the Learn sentence, which names only OpenSSL and CNG.
- No macOS machine was run. `IsSupported` on macOS was read from source, not observed.
- The source is `release/10.0` on 2026-12-09. A later servicing release could change it, though the item groups would have to change for that to happen.

## Verdict

- `MLKem`, `MLDsa`, `SlhDsa`, `CompositeMLDsa`: **not supported on macOS in .NET 10**. The `osx` build compiles the `*.NotSupported.cs` implementations, so `IsSupported` is `false` and constructing a key throws `PlatformNotSupportedException`.
- **No Homebrew OpenSSL is used.** `UseOpenSsl` is set only for the `unix` target. The `osx` build uses Apple crypto and compiles `OpenSsl.NotSupported.cs`, so installing OpenSSL 3.5 through Homebrew does not enable PQC. Work through Docker on an Alpine image (see `ubuntu-openssl-default-images.md`).
