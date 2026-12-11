# C# recipes pack

## Concept map

- **Module interface**: a recipe's `public` types in `src/<Recipe>/`; everything else is `internal`. The interface speaks bytes, BCL key types and small records, so a reader lifts the recipe out whole.
- **Architecture rules**: two, both enforced by the build. No recipe references another: `tests/Architecture.Tests` reads every `src/**/*.csproj` and fails on a `ProjectReference`. The experimental boundary: `SYSLIB5006` is a compile error unless the recipe's own `.csproj` opts in, so every opt-in shows in a diff. `Architecture.Tests` also guards two supporting rules: every README paragraph naming an RFC, CVE, KB or `draft-*` links to a file under `docs/research/`, and the platform gate stays one source file (`tests/PlatformGate/Pqc.cs`) with no project reference.
- **Tests**: xUnit v3 with AwesomeAssertions. A PQC test opens with the platform gate (`Pqc.RequireMLKem()`), which skips with a reason, or fails when `PQC_REQUIRED=1`; a test about one OS's crypto library first calls `Pqc.OnlyOnLinux(why)`, the one skip `PQC_REQUIRED=1` leaves in place (ADR-0006). Encapsulation and signing are randomized, so they are tested by round trip; known-answer vectors cover the deterministic directions (seed to public key, decapsulation, verification).
- **Test doubles**: none for cryptography: tests run the real primitives. A hand-written fake only for a stateful port (an in-memory key store). Time comes through `TimeProvider`, faked with `FakeTimeProvider`.
- **Integration**: a TLS recipe runs as its own process (in the Alpine container on Linux, on the host's Schannel on Windows) and is probed from outside with `openssl s_client -groups <group>`, because .NET cannot report the negotiated group. HTTP recipes go through `WebApplicationFactory`.
- **Verify**: `dotnet build -warnaserror`, `dotnet format --verify-no-changes`, then the tests with PQC required. Linux and macOS: `docker run --rm -e PQC_REQUIRED=1 -v "$PWD":/repo -w /repo mcr.microsoft.com/dotnet/sdk:10.0-alpine sh -c 'apk add --no-cache openssl && dotnet test'` (the hybrid TLS tests probe with the `openssl` CLI, which the image lacks). Windows: `$env:PQC_REQUIRED = '1'; dotnet test`, as administrator once beforehand: `x25519_mlkem768` first in `Get-TlsEccCurve` and an `openssl` 3.5+ on PATH (`src/HybridTls/README.md`, "On Windows").

## House opinions

- One recipe: one project, one test project, one README, one benchmark.
- Every control gets a tamper test: flip one byte of the ciphertext, signature, header or associated data, and the operation must refuse.
- Production code takes sizes from the algorithm object (`MLKemAlgorithm.MLKem768.CiphertextSizeInBytes`); tests assert them against literals from the FIPS tables.
- Test names are sentences: `A_tampered_ciphertext_does_not_unwrap`.

## Examples

A round trip, written red first, through the recipe's public interface:

```csharp
[Fact]
public void A_wrapped_key_unwraps_to_the_same_key()
{
    Pqc.RequireMLKem();
    using var recipient = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
    byte[] dataKey = RandomNumberGenerator.GetBytes(32);

    WrappedKey wrapped = KeyWrap.Wrap(recipient.ExportEncapsulationKey(), dataKey);

    KeyWrap.Unwrap(recipient, wrapped).Should().Equal(dataKey);
}
```

A control's test, red for as long as tampering goes unnoticed:

```csharp
[Fact]
public void A_tampered_ciphertext_does_not_unwrap()
{
    Pqc.RequireMLKem();
    using var recipient = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
    WrappedKey wrapped = KeyWrap.Wrap(recipient.ExportEncapsulationKey(), RandomNumberGenerator.GetBytes(32));

    wrapped.KemCiphertext[0] ^= 1;

    var act = () => KeyWrap.Unwrap(recipient, wrapped);
    act.Should().Throw<CryptographicException>();
}
```
