---
name: dotnet-pqc
description: The .NET 10 post-quantum API as it ships (MLKem, MLDsa, SlhDsa, CompositeMLDsa), what is stable and what is experimental, where it runs, and its pitfalls. Use when writing or reviewing code that calls these types, choosing a Docker image or CI runner for PQC, configuring TLS key-exchange groups, or signing tokens or certificates with ML-DSA.
---

# .NET PQC

Reference for the post-quantum types in `System.Security.Cryptography`. Checked on 2026-12-10 against the `dotnet/runtime` reference source at tag `v10.0.0` and at the head of `release/10.0`, which agree. Trust this file and the compiler over remembered prose: names changed during the previews, and widely read pages still call `MLDsa` experimental as a whole, which it is not.

## The stable core

This compiles with no opt-in:

```csharp
using MLKem recipient = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
byte[] encapsulationKey = recipient.ExportEncapsulationKey();        // the public half

using MLKem sender = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem768, encapsulationKey);
sender.Encapsulate(out byte[] ciphertext, out byte[] sharedSecret);  // 1088 and 32 bytes
byte[] sameSecret = recipient.Decapsulate(ciphertext);

using MLDsa signer = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
byte[] signature = signer.SignData(data, context);                   // context is optional
using MLDsa verifier = MLDsa.ImportMLDsaPublicKey(MLDsaAlgorithm.MLDsa65, signer.ExportMLDsaPublicKey());
bool valid = verifier.VerifyData(data, signature, context);
```

Keys persist through the raw forms, also stable: `ExportPrivateSeed` and `ImportPrivateSeed` on `MLKem` (64 bytes), `ExportMLDsaPrivateSeed` and `ImportMLDsaPrivateSeed` on `MLDsa` (32 bytes), and the expanded `ExportDecapsulationKey` and `ExportMLDsaPrivateKey` with their imports.

## The experimental boundary

Each of these is `[Experimental("SYSLIB5006")]`, a compile error until the project opts in:

- On `MLKem` and `MLDsa`: every PKCS#8, SubjectPublicKeyInfo and PEM import or export (`ExportPkcs8PrivateKey`, `ExportSubjectPublicKeyInfoPem`, `ImportFromPem` and the rest).
- On `MLDsa`: `SignPreHash`, `VerifyPreHash`, `SignMu`, `VerifyMu`.
- X.509 and COSE with a PQC key in code: `new CertificateRequest(subject, mlDsa)`, `new PublicKey(mlKem)`, `certificate.CopyWithPrivateKey(mlDsa)`, `certificate.GetMLDsaPublicKey()` and its siblings, `new CoseKey(mlDsa)`.
- All of `SlhDsa` and `CompositeMLDsa`, with their algorithm types.

Loading an ML-DSA certificate for Kestrel with `X509Certificate2.CreateFromPemFile` needs no opt-in; reading its key in code does.

## Pitfalls

- **Support is the OS's answer.** Check `MLKem.IsSupported` or `MLDsa.IsSupported` first; an unsupported host throws `PlatformNotSupportedException`. The default .NET container image is an unsupported host. See [PLATFORMS.md](PLATFORMS.md).
- **Tampering does not throw in `Decapsulate`.** A modified ciphertext of the right length yields a different secret (implicit rejection), so the failure surfaces at the AEAD tag. A wrong length throws `ArgumentException`.
- **Span overloads want exact sizes.** A larger destination is an `ArgumentException`. Take sizes from the algorithm object: `MLKemAlgorithm.MLKem768.CiphertextSizeInBytes`, `MLDsaAlgorithm.MLDsa65.SignatureSizeInBytes`.
- **Encapsulation and signing are randomized.** Two calls never match, so known-answer tests cover only seed to public key, decapsulation and verification.
- **A context must match on both sides** and is at most 255 bytes (`ArgumentOutOfRangeException` beyond). JOSE and COSE fix it to empty.
- **A seed is not always there.** A key imported from its expanded form cannot export a seed (`CryptographicException`). Store the seed.
- **These types share no base class.** There is no `AsymmetricAlgorithm`, no `KeySize` and no `Create()`; each is `IDisposable`.
- **TLS groups are outside .NET.** No API selects or reports the key-exchange group, and a TLS 1.3 cipher suite does not name it. Configure the OS stack and probe from outside.

## Reference

- Member lists, sizes for every parameter set, names that articles get wrong, X.509, COSE, and the package for older frameworks: [API.md](API.md).
- Operating systems, container images, CI runners, and TLS groups on OpenSSL and Schannel: [PLATFORMS.md](PLATFORMS.md).
- JWT and JOSE with ML-DSA, Microsoft.IdentityModel, token sizes: [TOKENS.md](TOKENS.md). It carries its own check date, for IdentityModel and RFC 9964; the date above covers the `dotnet/runtime` reference source.

## When this file and the build disagree

The build wins. Find the cause in the reference source (`src/libraries/System.Security.Cryptography/ref/System.Security.Cryptography.cs` in `dotnet/runtime`, on the release branch of the SDK that `global.json` pins), then correct this skill in the same change and move its check date.
