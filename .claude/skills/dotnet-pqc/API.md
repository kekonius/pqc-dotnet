# API reference

The disclosed half of [`dotnet-pqc`](SKILL.md): exact members and sizes in .NET 10. **Stable** compiles as is; **experimental** needs the `SYSLIB5006` opt-in. All types live in `System.Security.Cryptography`.

## Types

| Type | Standard | Status |
| ---- | -------- | ------ |
| `MLKem`, `MLKemAlgorithm` | FIPS 203 | Stable core; PKCS#8, SPKI and PEM members experimental |
| `MLDsa`, `MLDsaAlgorithm` | FIPS 204 | Stable core; PKCS#8, SPKI, PEM, pre-hash and external-mu members experimental |
| `SlhDsa`, `SlhDsaAlgorithm` | FIPS 205 | Experimental as a whole |
| `CompositeMLDsa`, `CompositeMLDsaAlgorithm` | IETF draft | Experimental as a whole |

OS-bound subclasses wrap a platform key handle: `MLKemCng` and `MLDsaCng` (Windows, a `CngKey`), `MLKemOpenSsl` and `MLDsaOpenSsl` (Linux, a `SafeEvpPKeyHandle`), and the experimental `SlhDsaCng`, `SlhDsaOpenSsl` and `CompositeMLDsaCng`. Recipes use the base types.

## MLKem

Stable:

- `static bool IsSupported`
- `static MLKem GenerateKey(MLKemAlgorithm algorithm)`
- `void Encapsulate(out byte[] ciphertext, out byte[] sharedSecret)` and `void Encapsulate(Span<byte> ciphertext, Span<byte> sharedSecret)`
- `byte[] Decapsulate(byte[] ciphertext)` and `void Decapsulate(ReadOnlySpan<byte> ciphertext, Span<byte> sharedSecret)`
- `ExportEncapsulationKey`, `ExportDecapsulationKey`, `ExportPrivateSeed`: each as `byte[] X()` and `void X(Span<byte> destination)`
- `static MLKem ImportEncapsulationKey`, `ImportDecapsulationKey`, `ImportPrivateSeed`: each as `(MLKemAlgorithm algorithm, byte[] source)` and `(MLKemAlgorithm algorithm, ReadOnlySpan<byte> source)`
- `MLKemAlgorithm Algorithm`

Experimental: `ExportPkcs8PrivateKey`, `ExportPkcs8PrivateKeyPem`, `ExportEncryptedPkcs8PrivateKey`, `ExportEncryptedPkcs8PrivateKeyPem`, `ExportSubjectPublicKeyInfo`, `ExportSubjectPublicKeyInfoPem`, their `TryExport` forms, `ImportPkcs8PrivateKey`, `ImportEncryptedPkcs8PrivateKey`, `ImportSubjectPublicKeyInfo`, `ImportFromPem`, `ImportFromEncryptedPem`.

| `MLKemAlgorithm` | Encapsulation key | Decapsulation key | Ciphertext | Shared secret | Seed |
| ---------------- | ----------------- | ----------------- | ---------- | ------------- | ---- |
| `MLKem512` | 800 | 1632 | 768 | 32 | 64 |
| `MLKem768` | 1184 | 2400 | 1088 | 32 | 64 |
| `MLKem1024` | 1568 | 3168 | 1568 | 32 | 64 |

Sizes in bytes. Properties: `EncapsulationKeySizeInBytes`, `DecapsulationKeySizeInBytes`, `CiphertextSizeInBytes`, `SharedSecretSizeInBytes`, `PrivateSeedSizeInBytes`, `Name` (`"ML-KEM-768"`).

## MLDsa

Stable:

- `static bool IsSupported`
- `static MLDsa GenerateKey(MLDsaAlgorithm algorithm)`
- `byte[] SignData(byte[] data, byte[]? context = null)` and `void SignData(ReadOnlySpan<byte> data, Span<byte> destination, ReadOnlySpan<byte> context = default)`
- `bool VerifyData(byte[] data, byte[] signature, byte[]? context = null)` and `bool VerifyData(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context = default)`
- `ExportMLDsaPublicKey`, `ExportMLDsaPrivateKey`, `ExportMLDsaPrivateSeed`: each as `byte[] X()` and `void X(Span<byte> destination)`
- `static MLDsa ImportMLDsaPublicKey`, `ImportMLDsaPrivateKey`, `ImportMLDsaPrivateSeed`: each as `(MLDsaAlgorithm algorithm, byte[] source)` and `(MLDsaAlgorithm algorithm, ReadOnlySpan<byte> source)`
- `MLDsaAlgorithm Algorithm`

Experimental: the same PKCS#8, SPKI and PEM family as `MLKem`, plus `SignPreHash(byte[] hash, string hashAlgorithmOid, byte[]? context = null)`, `VerifyPreHash(byte[] hash, byte[] signature, string hashAlgorithmOid, byte[]? context = null)`, `SignMu(byte[] externalMu)`, `VerifyMu(byte[] externalMu, byte[] signature)` and their span forms.

| `MLDsaAlgorithm` | Public key | Private key | Signature | Seed |
| ---------------- | ---------- | ----------- | --------- | ---- |
| `MLDsa44` | 1312 | 2560 | 2420 | 32 |
| `MLDsa65` | 1952 | 4032 | 3309 | 32 |
| `MLDsa87` | 2592 | 4896 | 4627 | 32 |

Sizes in bytes. Properties: `PublicKeySizeInBytes`, `PrivateKeySizeInBytes`, `SignatureSizeInBytes`, `PrivateSeedSizeInBytes`, `MuSizeInBytes` (64), `Name` (`"ML-DSA-65"`).

## Names that articles get wrong

Preview builds and several 2026 blog posts use names that do not compile against .NET 10. The shipped name is on the right:

| Seen in the wild | Shipped |
| ---------------- | ------- |
| `MLKemParameterSet`, `MLDsaParameterSet` | `MLKemAlgorithm`, `MLDsaAlgorithm` |
| `MLDsa.Create(...)`, `MLKem.Create(...)` | `MLDsa.GenerateKey(...)`, `MLKem.GenerateKey(...)` |
| `MLKem.ImportPublicKey(...)` | `MLKem.ImportEncapsulationKey(...)` |
| a static or tuple-returning `Encapsulate` | the instance method with two `out` parameters |
| `ExportMLDsaSecretKey`, `SecretKeySizeInBytes` | `ExportMLDsaPrivateKey`, `PrivateKeySizeInBytes` |

## SlhDsa (experimental)

The shape of `MLDsa` with its own names: `GenerateKey`, `SignData`, `VerifyData`, `SignPreHash`, `VerifyPreHash`, `ExportSlhDsaPublicKey`, `ExportSlhDsaPrivateKey`, `ImportSlhDsaPublicKey`, `ImportSlhDsaPrivateKey`. There is no seed form.

| `SlhDsaAlgorithm` | Public key | Private key | Signature |
| ----------------- | ---------- | ----------- | --------- |
| `SlhDsaSha2_128s`, `SlhDsaShake128s` | 32 | 64 | 7856 |
| `SlhDsaSha2_128f`, `SlhDsaShake128f` | 32 | 64 | 17088 |
| `SlhDsaSha2_192s`, `SlhDsaShake192s` | 48 | 96 | 16224 |
| `SlhDsaSha2_192f`, `SlhDsaShake192f` | 48 | 96 | 35664 |
| `SlhDsaSha2_256s`, `SlhDsaShake256s` | 64 | 128 | 29792 |
| `SlhDsaSha2_256f`, `SlhDsaShake256f` | 64 | 128 | 49856 |

## CompositeMLDsa (experimental)

One key and one signature that pair ML-DSA with a classical algorithm. Members: `GenerateKey`, `SignData`, `VerifyData`, `ExportCompositeMLDsaPublicKey`, `ExportCompositeMLDsaPrivateKey`, `ImportCompositeMLDsaPublicKey`, `ImportCompositeMLDsaPrivateKey`, and two checks. `static bool IsSupported` says whether the platform supports any composite algorithm; `static bool IsAlgorithmSupported(CompositeMLDsaAlgorithm algorithm)` answers for one. Make both: `IsSupported` first, then `IsAlgorithmSupported` for the algorithm you use. Both are in the reference source at `v10.0.0` and `release/10.0`; `IsSupported` is `CompositeMLDsaImplementation.SupportsAny()` (`src/libraries/Common/src/System/Security/Cryptography/CompositeMLDsa.cs`). SDK 10.0.405 compiles `CompositeMLDsa.IsSupported` only with the `SYSLIB5006` opt-in. Signatures vary in length: size buffers from `MaxSignatureSizeInBytes`, and the span `SignData` returns the bytes written.

`CompositeMLDsaAlgorithm` values: `MLDsa44WithRSA2048Pss`, `MLDsa44WithRSA2048Pkcs15`, `MLDsa44WithEd25519`, `MLDsa44WithECDsaP256`, `MLDsa65WithRSA3072Pss`, `MLDsa65WithRSA3072Pkcs15`, `MLDsa65WithRSA4096Pss`, `MLDsa65WithRSA4096Pkcs15`, `MLDsa65WithECDsaP256`, `MLDsa65WithECDsaP384`, `MLDsa65WithECDsaBrainpoolP256r1`, `MLDsa65WithEd25519`, `MLDsa87WithECDsaP384`, `MLDsa87WithECDsaBrainpoolP384r1`, `MLDsa87WithEd448`, `MLDsa87WithRSA3072Pss`, `MLDsa87WithRSA4096Pss`, `MLDsa87WithECDsaP521`.

## X.509 and COSE (all experimental with a PQC key)

- `new CertificateRequest(string subjectName, MLDsa key)`, also with `X500DistinguishedName`, and with `SlhDsa` or `CompositeMLDsa`. There is no hash-algorithm argument. ML-KEM has no such constructor, because a KEM key cannot sign its own request.
- `X509Certificate2`: `GetMLDsaPublicKey()`, `GetMLDsaPrivateKey()`, `GetMLKemPublicKey()`, `GetMLKemPrivateKey()`, `CopyWithPrivateKey(MLDsa)`, `CopyWithPrivateKey(MLKem)`, and the `SlhDsa` and `CompositeMLDsa` siblings.
- `PublicKey`: `new PublicKey(MLDsa)`, `new PublicKey(MLKem)`, `GetMLDsaPublicKey()`, `GetMLKemPublicKey()`.
- COSE (`System.Security.Cryptography.Cose`): `new CoseKey(MLDsa key)`.

## Older frameworks

The NuGet package `Microsoft.Bcl.Cryptography`, version 10.x, carries `MLKem`, `MLDsa`, `SlhDsa` and `CompositeMLDsa` to .NET Standard 2.0, .NET Framework, .NET 8 and .NET 9. The operating-system requirement stays the same, so `IsSupported` still decides. On .NET 10 the package adds nothing.

## Sources

- `dotnet/runtime`, tag `v10.0.0` and branch `release/10.0`: `src/libraries/System.Security.Cryptography/ref/System.Security.Cryptography.cs` (members and attributes), `src/libraries/Common/src/System/Security/Cryptography/` (`MLKemAlgorithm.cs`, `MLDsaAlgorithm.cs`, `SlhDsaAlgorithm.cs` for sizes), `src/libraries/Microsoft.Bcl.Cryptography/`.
- "Post-Quantum Cryptography in .NET", .NET Blog, 18 November 2025: why each member is experimental.
