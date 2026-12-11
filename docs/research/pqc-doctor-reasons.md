# pqc-doctor reasons: CVE-2026-2673 and Windows CNG PQC

- **Question**: (1) Which OpenSSL versions does CVE-2026-2673 (TLS 1.3 server group list built with `DEFAULT` may pick an unexpected key-exchange group) affect, and which releases fix it? (2) Which Windows versions and updates provide ML-KEM and ML-DSA through CNG, which is what .NET 10's `MLKem.IsSupported` and `MLDsa.IsSupported` depend on on Windows? Does Windows CNG implement SLH-DSA?
- **Retrieved**: 2026-12-11
- **Sources**:
  1. OpenSSL Security Advisory [13th March 2026]: https://openssl-library.org/news/secadv/20260313.txt
  2. OpenSSL vulnerabilities list, entry CVE-2026-2673: https://openssl-library.org/news/vulnerabilities/
  3. Microsoft Security Community Blog, "Post-Quantum Cryptography APIs Now Generally Available on Microsoft Platforms" (Nov 18, 2025): https://techcommunity.microsoft.com/blog/microsoft-security-blog/post-quantum-cryptography-apis-now-generally-available-on-microsoft-platforms/4469093
  4. Microsoft Support, "November 11, 2025—KB5068861 (OS Build 26100.7171)" (Windows Server 2025): https://support.microsoft.com/en-us/servicing/os/windows-server/2025/11/november-11-2025-kb5068861-os-build-26100-7171
  5. Microsoft Support, "November 11, 2025—KB5068861 (OS Builds 26200.7171 and 26100.7171)" (Windows 11 25H2 and 24H2): https://support.microsoft.com/en-us/servicing/os/windows-11/2025/11/november-11-2025-kb5068861-os-builds-26200-7171-and-26100-7171
  6. Microsoft Support, "October 28, 2025—KB5067036 (OS Builds 26200.7019 and 26100.7019) Preview": https://support.microsoft.com/en-au/servicing/os/windows-11/2025/10/october-28-2025-kb5067036-os-builds-26200-7019-and-26100-7019-preview
  7. Microsoft Learn, CNG Algorithm Identifiers: https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-identifiers
  8. .NET Blog, "Post-Quantum Cryptography in .NET" (November 18th, 2025): https://devblogs.microsoft.com/dotnet/post-quantum-cryptography-in-dotnet/
  9. Microsoft Learn, What's new in .NET libraries for .NET 10: https://learn.microsoft.com/en-us/dotnet/core/whats-new/dotnet-10/libraries#post-quantum-cryptography-pqc

## CVE-2026-2673 (OpenSSL)

- Severity Low, published 13 March 2026, titled "OpenSSL TLS 1.3 server may choose unexpected key agreement group" [1, 2].
- Affected ranges, per the vulnerabilities list: "Affected from 3.6.0 before 3.6.2", "from 3.5.0 before 3.5.6" [2]. So 3.5.0 to 3.5.5 are fixed in 3.5.6, and 3.6.0 to 3.6.1 are fixed in 3.6.2.
- The advisory's wording [1]:
  - "OpenSSL 3.6 and 3.5 are vulnerable to this issue."
  - "OpenSSL 3.6 users should upgrade to OpenSSL 3.6.2 once it is released."
  - "OpenSSL 3.5 users should upgrade to OpenSSL 3.5.6 once it is released."
  - "OpenSSL 3.4, 3.3, 3.0, 1.0.2 and 1.1.1 are not affected by this issue."
  - "No OpenSSL FIPS modules are affected by this issue, the code in question lies outside the FIPS boundary."
- Trigger: the server's group configuration uses the `DEFAULT` keyword "to interpolate the built-in default group list into its own configuration", which makes the list "lose its 'tuple' structure", so the server sends no HelloRetryRequest even when a more preferred group is mutually supported. The advisory names the effect: the peers "might fail to negotiate a mutually supported post-quantum key agreement group, such as 'X25519MLKEM768'" when the client's initial keyshares are classical only [1]. The built-in default list, or an explicit list of groups and tuples, works as expected [1].

## Windows CNG ML-KEM and ML-DSA

- Microsoft's GA announcement: "Post-Quantum Cryptography (PQC) algorithms are now generally available in Windows Server 2025 and Windows 11 clients (24H2, 25H2) and .NET 10." and "With the November update of Windows, we're bringing ML-KEM and ML-DSA to Windows Server 2025 and Windows 11 client via updates to Cryptography API: Next Generation (CNG) libraries and Certificate functions." [3]. The blog names no KB or build number [3].
- Windows Server 2025: the November 11, 2025 update KB5068861 (OS Build 26100.7171) lists "[Post-Quantum Cryptography] New! ... this update adds API support for NIST post-quantum cryptography algorithms ML-KEM and ML-DSA in accordance with FIPS 203 and FIPS 204 standards. These algorithms can be used for key exchange, signing, and decryption via Cryptography: Next Generation (CNG) and .NET." [4].
- Windows 11 24H2 and 25H2: the same text first appears in the optional preview KB5067036 (October 28, 2025; OS Builds 26200.7019 and 26100.7019) [6]. The November 11, 2025 cumulative update KB5068861 (OS Builds 26200.7171 and 26100.7171), which "Applies To Windows 11 version 25H2, all editions Windows 11 version 24H2, all editions", does not repeat the PQC item but says it "contains fixes and quality improvements from KB5067036 (released October 28, 2025)" [5].
- CNG reference: `BCRYPT_MLKEM_ALGORITHM` and `BCRYPT_MLDSA_ALGORITHM` each carry "Note: Support for this algorithm begins with Windows 11, version 24H2." [7]. The page gives no update or build number for them [7].
- .NET side: "The PQC algorithms are available on systems where the system cryptographic libraries are OpenSSL 3.5 (or newer) or Windows CNG with PQC support." [9]. The .NET blog: "Windows support arrived this month, so if you're running Windows 11 and have rebooted for Patch Tuesday, you should be good to go." [8].
- SLH-DSA: `BCRYPT_SLHDSA_ALGORITHM` is listed with "Note: This algorithm is not currently implemented by the default CNG provider." [7]. The KB notes [4, 5, 6] and the GA blog [3] name only ML-KEM and ML-DSA.

## Limits

- Only the Windows Server 2025 November page [4] states the PQC item and build 26100.7171 together. For Windows 11 the item is on the October preview [6], and the November update carries it by inclusion [5]. No source read here says which earlier builds lack it, or whether delivery was staged after install.
- Microsoft Learn's CNG identifier page says "begins with Windows 11, version 24H2" with no update qualifier [7]. The KB notes say the API support is "added" by those updates [4, 6], which implies earlier 24H2 builds lack it. So the Learn note alone is not a sufficient check, but no source lists the earlier builds explicitly.
- No source read here addresses Windows 10, Windows Server 2022, or the Schannel TLS group setting.
- The OpenSSL advisory text was read as published. It still says "once it is released" for 3.5.6 and 3.6.2. This note does not record those releases' dates.

## Verdict

- CVE-2026-2673: affects OpenSSL 3.5.0 to 3.5.5 (fixed in 3.5.6) and 3.6.0 to 3.6.1 (fixed in 3.6.2). 3.4, 3.3, 3.0, 1.1.1 and 1.0.2 are not affected, and neither are the FIPS modules [1, 2].
- Windows ML-KEM and ML-DSA through CNG: Windows 11 24H2 or 25H2 and Windows Server 2025, with the November 2025 update [3]. The KB number a source states is KB5068861 of November 11, 2025: OS Build 26100.7171 on Windows Server 2025 [4], and OS Builds 26100.7171 (24H2) and 26200.7171 (25H2) on Windows 11 [5]. For Windows 11 the feature first shipped in the October 28, 2025 preview, KB5067036, at builds 26100.7019 and 26200.7019 [6].
- SLH-DSA: not implemented by the default Windows CNG provider [7].
