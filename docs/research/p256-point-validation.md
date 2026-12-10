# P-256 public point validation in the .NET 10 BCL

- **Question**: when .NET 10 imports a P-256 public point `Q` (named curve `nistP256`, no `D`) through `ECDiffieHellman.Create(ECParameters)` or `ImportParameters`, and when `DeriveRawSecretAgreement(otherPartyPublicKey)` runs against such a key, does the platform check that the point is on the curve, on Linux (OpenSSL) and on Windows (CNG)? What happens to an off-curve point and to X or Y ≥ p? (#14, threat T4 in `docs/security/key-wrapping.md`)
- **Retrieved**: 2026-12-10
- **Sources**:
  - dotnet/runtime at tag `v10.0.0` (the two files compared below are byte-identical on `release/10.0` on the retrieval date):
    - [`ECDiffieHellman.Create.OpenSsl.cs`](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/ECDiffieHellman.Create.OpenSsl.cs#L18-L32)
    - [`ECOpenSsl.ImportExport.cs`](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/Common/src/System/Security/Cryptography/ECOpenSsl.ImportExport.cs#L15-L122)
    - [`ECDiffieHellmanOpenSslPublicKey.cs`](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/Common/src/System/Security/Cryptography/ECDiffieHellmanOpenSslPublicKey.cs#L38-L41)
    - [`ECDiffieHellmanOpenSsl.Derive.cs`](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/Common/src/System/Security/Cryptography/ECDiffieHellmanOpenSsl.Derive.cs#L106-L173)
    - [`pal_ecc_import_export.c`](https://github.com/dotnet/runtime/blob/v10.0.0/src/native/libs/System.Security.Cryptography.Native/pal_ecc_import_export.c#L325-L425) (identical on `release/10.0`)
    - [`pal_evp_pkey_ecdh.c`](https://github.com/dotnet/runtime/blob/v10.0.0/src/native/libs/System.Security.Cryptography.Native/pal_evp_pkey_ecdh.c#L9-L67)
    - [`ECDiffieHellman.Create.Cng.cs`](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/ECDiffieHellman.Create.Cng.cs#L18-L32)
    - [`ECDiffieHellmanCng.ImportExport.cs`](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/Common/src/System/Security/Cryptography/ECDiffieHellmanCng.ImportExport.cs#L10-L58)
    - [`ECCng.ImportExport.cs` (library)](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/ECCng.ImportExport.cs#L11-L18), [`ECCng.ImportExport.cs` (common)](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/Common/src/System/Security/Cryptography/ECCng.ImportExport.cs#L15-L32), [`ECCng.ImportExport.NamedCurve.cs`](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/Common/src/System/Security/Cryptography/ECCng.ImportExport.NamedCurve.cs#L144-L200) (identical on `release/10.0`)
    - [`CngKey.Import.cs`](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/CngKey.Import.cs#L114-L151)
    - [`ECDiffieHellmanCng.cs`](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/Common/src/System/Security/Cryptography/ECDiffieHellmanCng.cs#L135-L145), [`ECDiffieHellmanCng.Derive.cs`](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/ECDiffieHellmanCng.Derive.cs#L98-L141), [`Interop.NCryptDeriveSecretAgreement.cs`](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/Common/src/Interop/Windows/NCrypt/Interop.NCryptDeriveSecretAgreement.cs#L25-L43)
    - Tests: [`ECDiffieHellmanTests.ImportExport.cs`](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/Common/tests/System/Security/Cryptography/AlgorithmImplementations/ECDiffieHellman/ECDiffieHellmanTests.ImportExport.cs#L160-L187), [`EccTestData.cs`](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/Common/tests/System/Security/Cryptography/AlgorithmImplementations/EC/EccTestData.cs#L107-L131), [`DefaultECDiffieHellmanProvider.Windows.cs`](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/System.Security.Cryptography/tests/DefaultECDiffieHellmanProvider.Windows.cs#L17-L22)
  - OpenSSL at tag `openssl-3.5.9`:
    - [`doc/man3/EC_KEY_new.pod`](https://github.com/openssl/openssl/blob/openssl-3.5.9/doc/man3/EC_KEY_new.pod#L127-L134)
    - [`crypto/ec/ec_key.c`](https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/ec/ec_key.c#L416-L690)
    - [`crypto/ec/ec_lib.c`](https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/ec/ec_lib.c#L863-L883)
    - [`crypto/ec/ecdh_ossl.c`](https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/ec/ecdh_ossl.c#L49-L130)
    - [`crypto/ec/ecp_nistz256.c`](https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/ec/ecp_nistz256.c#L1613), [`ecp_nistp256.c`](https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/ec/ecp_nistp256.c#L1819), [`ecp_mont.c`](https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/ec/ecp_mont.c#L65)
  - Microsoft Learn: [NCryptImportKey](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptimportkey), [BCryptImportKeyPair](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptimportkeypair), [BCRYPT_ECCKEY_BLOB](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/ns-bcrypt-bcrypt_ecckey_blob), [NCryptSecretAgreement](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptsecretagreement)
  - A primary observation on this Linux machine, below.

## Linux (OpenSSL)

The import path:

1. `ECDiffieHellman.Create(ECParameters)` constructs an `ECDiffieHellmanOpenSsl` and calls `ImportParameters` ([Create.OpenSsl.cs L18-32](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/ECDiffieHellman.Create.OpenSsl.cs#L18-L32)).
2. `ECOpenSsl.ImportParameters` runs `parameters.Validate()`, then for a named curve passes `Q.X`, `Q.Y` and `D` (null here) to the native `EcKeyCreateByKeyParameters` ([ECOpenSsl.ImportExport.cs L15-51, L107-122](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/Common/src/System/Security/Cryptography/ECOpenSsl.ImportExport.cs#L15-L122)). A failed native call is thrown as a `CryptographicException` built from the OpenSSL error queue (same file, L39-44).
3. `CryptoNative_EcKeyCreateByKeyParameters` calls `EC_KEY_set_public_key_affine_coordinates`, then `EC_KEY_check_key`, and fails if either fails ([pal_ecc_import_export.c L360, L375](https://github.com/dotnet/runtime/blob/v10.0.0/src/native/libs/System.Security.Cryptography.Native/pal_ecc_import_export.c#L325-L425)).

What OpenSSL 3.5.9 does in those calls:

- The manual says `EC_KEY_set_public_key_affine_coordinates` "also performs certain sanity checks on the key to confirm that it is valid" ([EC_KEY_new.pod L130-134](https://github.com/openssl/openssl/blob/openssl-3.5.9/doc/man3/EC_KEY_new.pod#L127-L134)). The manual does not list the checks; the source does.
- `EC_KEY_set_public_key_affine_coordinates` calls `EC_POINT_set_affine_coordinates`, which returns an error with `EC_R_POINT_IS_NOT_ON_CURVE` when `EC_POINT_is_on_curve` fails ([ec_lib.c L863-883](https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/ec/ec_lib.c#L863-L883)). It then reads the coordinates back and fails with `EC_R_COORDINATES_OUT_OF_RANGE` if they differ from the input, and finally calls `EC_KEY_check_key` ([ec_key.c L638-690](https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/ec/ec_key.c#L638-L690)).
- `EC_KEY_check_key` dispatches to the curve method's `keycheck` ([ec_key.c L416-429](https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/ec/ec_key.c#L416-L429)), which is `ossl_ec_key_simple_check_key` in the three prime-field methods that can serve P-256 ([ecp_nistz256.c L1613](https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/ec/ecp_nistz256.c#L1613), [ecp_nistp256.c L1819](https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/ec/ecp_nistp256.c#L1819), [ecp_mont.c L65](https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/ec/ecp_mont.c#L65)). That runs SP 800-56A r3 §5.6.2.3.3 full public-key validation: not the point at infinity, x and y in [0, p−1], on the curve, and (skipped for cofactor 1, which P-256 has) order·Q = infinity ([ec_key.c L440-545, L612-636](https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/ec/ec_key.c#L440-L636)).

The key-agreement path:

- When the peer key is not already an `ECDiffieHellmanOpenSslPublicKey`, `DeriveSecretAgreement` exports its `ECParameters` and builds one, which goes through the same `ECOpenSsl` import ([Derive.cs L106-119](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/Common/src/System/Security/Cryptography/ECDiffieHellmanOpenSsl.Derive.cs#L106-L119), [ECDiffieHellmanOpenSslPublicKey.cs L38-41](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/Common/src/System/Security/Cryptography/ECDiffieHellmanOpenSslPublicKey.cs#L38-L41)). It then calls `EVP_PKEY_derive_set_peer` and `EVP_PKEY_derive` ([pal_evp_pkey_ecdh.c L9-67](https://github.com/dotnet/runtime/blob/v10.0.0/src/native/libs/System.Security.Cryptography.Native/pal_evp_pkey_ecdh.c#L9-L67)).
- OpenSSL's ECDH primitive `ossl_ecdh_simple_compute_key` multiplies the peer point by the private key and rejects only a result at infinity; it does no on-curve check of its own ([ecdh_ossl.c L49-130](https://github.com/openssl/openssl/blob/openssl-3.5.9/crypto/ec/ecdh_ossl.c#L49-L130)). Whether `EVP_PKEY_derive_set_peer` validates the peer in the provider path was not traced; it is not needed for the answer, because .NET never hands OpenSSL a peer key that skipped the import check above.

So on Linux the check happens at import, and key agreement inherits it.

## Windows (CNG)

The import path, from source:

1. `ECDiffieHellman.Create(ECParameters)` constructs an `ECDiffieHellmanCng` and calls `ImportParameters` ([Create.Cng.cs L18-32](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/ECDiffieHellman.Create.Cng.cs#L18-L32)).
2. For a named curve, `ImportParameters` runs `parameters.Validate()`, builds an ECC key blob with `GetNamedCurveBlob` and imports it ([ECDiffieHellmanCng.ImportExport.cs L10-58](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/Common/src/System/Security/Cryptography/ECDiffieHellmanCng.ImportExport.cs#L10-L58)). For `nistP256` without `D` the blob magic is `BCRYPT_ECDH_PUBLIC_P256_MAGIC` ([ECCng.ImportExport.cs L15-32, L377-394](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/Common/src/System/Security/Cryptography/ECCng.ImportExport.cs#L15-L32)).
3. The blob goes to `CngKey.Import(blob, curveName, EccPublicBlob)` on the Microsoft Software Key Storage Provider ([ECCng.ImportExport.cs (library) L11-18](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/ECCng.ImportExport.cs#L11-L18), [CngKey.Import.cs L114-151](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/CngKey.Import.cs#L114-L151)), which calls **`NCryptImportKey`** with `dwFlags = 0` ([ECCng.ImportExport.NamedCurve.cs L174-182](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/Common/src/System/Security/Cryptography/ECCng.ImportExport.NamedCurve.cs#L144-L200)). This path does not call `BCryptImportKeyPair`.

Key agreement: `DeriveRawSecretAgreement` calls `DeriveSecretAgreementHandle`. When the peer key is not an `ECDiffieHellmanCngPublicKey`, that method exports the peer's `ECParameters`, imports them into a new `ECDiffieHellmanCng` (the same `ImportParameters` path), and then calls `NCryptSecretAgreement` with flags 0 ([ECDiffieHellmanCng.cs L135-145](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/Common/src/System/Security/Cryptography/ECDiffieHellmanCng.cs#L135-L145), [ECDiffieHellmanCng.Derive.cs L98-141](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/ECDiffieHellmanCng.Derive.cs#L98-L141), [Interop.NCryptDeriveSecretAgreement.cs L25-43](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/Common/src/Interop/Windows/NCrypt/Interop.NCryptDeriveSecretAgreement.cs#L25-L43)).

What Microsoft documents:

- `NCryptImportKey` lists `NCRYPT_NO_KEY_VALIDATION`, "Do not validate the public portion of the key pair. This flag only applies to public/private key pairs." ([NCryptImportKey](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptimportkey)). The opt-out implies that a key pair is validated by default. The page says nothing about a public-only blob.
- `BCryptImportKeyPair` describes `BCRYPT_NO_KEY_VALIDATION` only as "Opt out of any applicable FIPS self-tests" ([BCryptImportKeyPair](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptimportkeypair)). .NET does not call it on this path.
- The `BCRYPT_ECCKEY_BLOB` and `NCryptSecretAgreement` pages do not mention validation ([BCRYPT_ECCKEY_BLOB](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/ns-bcrypt-bcrypt_ecckey_blob), [NCryptSecretAgreement](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptsecretagreement)).

Indirect evidence from the .NET test suite:

- `TestExplicitImportValidationNegative` imports a public-only P-256 key (no `D`) with **explicit** curve parameters, decrements the first byte of `Q.X` or `Q.Y`, and asserts `CryptographicException` from `ImportParameters` ([ImportExport.cs L160-187](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/Common/tests/System/Security/Cryptography/AlgorithmImplementations/ECDiffieHellman/ECDiffieHellmanTests.ImportExport.cs#L160-L187), [EccTestData.cs L107-131](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/Common/tests/System/Security/Cryptography/AlgorithmImplementations/EC/EccTestData.cs#L107-L131)). The test is skipped only on Android, and the Windows provider runs it on Windows 10 or later ([DefaultECDiffieHellmanProvider.Windows.cs L17-22](https://github.com/dotnet/runtime/blob/v10.0.0/src/libraries/System.Security.Cryptography/tests/DefaultECDiffieHellmanProvider.Windows.cs#L17-L22)). This is a test expectation for the explicit-curve blob (`BCRYPT_ECCFULLPUBLIC_BLOB`). It is not documentation, and it is not the named-curve blob the question asks about.
- The named-curve negative test (`TestNamedImportValidationNegative`, same file) uses P-224 data **with** `D`, so a rejection there may come from the pair-consistency check rather than an on-curve check.

What is not established for Windows: no Microsoft document found states that `NCryptImportKey` checks that a public-only named-curve ECC point is on the curve, or that it checks x, y < p. Microsoft documents no on-curve check for `NCryptSecretAgreement` either. Neither behaviour was observed.

## Observation on Linux

A throwaway console project (outside the repo) imported each point below as `nistP256` with only `Q`. It used three routes: `ECDiffieHellman.Create(ECParameters)`, `ImportParameters` on a fresh instance, and `DeriveRawSecretAgreement` with a custom `ECDiffieHellmanPublicKey` subclass whose `ExportParameters` returns the raw point, so the platform never imports it in advance. Each accepted key was also used in `DeriveRawSecretAgreement`.

- **Machine**: Fedora Linux 44, kernel 7.3.6-200.fc44.x86_64
- **.NET**: SDK 10.0.404, runtime .NET 10.0.15 (`RuntimeInformation.FrameworkDescription`)
- **OpenSSL**: 3.5.9, 29 Sep 2026 (`openssl version`; `SafeEvpPKeyHandle.OpenSslVersion` = `0x30500090`)
- **Date**: 2026-12-10

| Point | Create / ImportParameters | Derive with the unimported custom key |
| ----- | ------------------------- | ------------------------------------- |
| Valid point (fresh key) | accepted; derive returns 32 bytes | 32 bytes |
| Valid on-curve point with x = 0 | accepted; derive returns 32 bytes | 32 bytes |
| Off-curve: valid X, Y+1 | `CryptographicException`: `error:0800006B:elliptic curve routines::point is not on curve` | same exception |
| Off-curve: (0, 0) | `point is not on curve` | same |
| X = x + p, where (x, y) is on the curve (so the point is on the curve mod p) | `error:08000092:elliptic curve routines::coordinates out of range` | same |
| X = p, Y = valid y | `point is not on curve` | same |
| X valid, Y = p | `point is not on curve` | same |
| X = Y = 2^256 − 1 | `point is not on curve` | same |

(The exception type printed was `OpenSslCryptographicException`, a subclass of `CryptographicException`.) No case reached key agreement with an invalid point: every rejection happened while the key was being built.

## Answer

- **Linux (OpenSSL 3.5)**: yes, at import. .NET 10 builds the key with `EC_KEY_set_public_key_affine_coordinates` and then `EC_KEY_check_key`. In OpenSSL 3.5.9 these reject a point that is off the curve or at infinity, or has a coordinate outside [0, p−1], and throw `CryptographicException`. The OpenSSL ECDH primitive does no on-curve check of its own. `DeriveRawSecretAgreement` is still covered, because .NET re-imports any peer key that did not come from this import, through the same check. Confidence: high, from source and the observation above.
- **Windows (CNG)**: not established. .NET 10 imports the point with `NCryptImportKey` (`BCRYPT_ECDH_PUBLIC_P256_MAGIC` blob, flags 0) and derives with `NCryptSecretAgreement` (flags 0). Microsoft documents a `NCRYPT_NO_KEY_VALIDATION` opt-out for key pairs, which implies a pair is validated by default. It says nothing about public-only imports, about on-curve checks, or about x, y < p. The .NET test suite expects CNG to reject a perturbed public-only P-256 point imported with explicit curve parameters, but has no such test for the named-curve blob. Confidence: low. Not observed.
- **Wording for the README**: the recipe validates the ephemeral point itself regardless. On Linux, .NET 10 with OpenSSL 3.5 also rejects off-curve and out-of-range points at import. On Windows, Microsoft's documentation does not establish the platform behaviour.

## Limits

- Windows was not observed. The Windows section rests on .NET source, Microsoft Learn pages that are silent on the point, and a .NET test that covers explicit curves only.
- The Linux source was read at dotnet/runtime `v10.0.0` and OpenSSL `openssl-3.5.9`. The observation ran on runtime 10.0.15. Later servicing releases of either, or another OpenSSL 3.x version (for example Alpine's build), could behave differently. The recipe's own check doesn't depend on any of them.
- Only P-256 with a named curve, public-only import, and `DeriveRawSecretAgreement` were examined. PKCS#8, SubjectPublicKeyInfo and PEM imports, explicit-curve imports on Linux, and the Android and macOS providers were not examined.
- Whether `EVP_PKEY_derive_set_peer` validates the peer in OpenSSL's provider path was not traced.
