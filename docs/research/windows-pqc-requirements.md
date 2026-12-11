# Windows requirements for PQC in .NET 10

- **Question**: which Windows versions and updates do .NET 10's `MLKem` and `MLDsa` (through CNG) need?
- **Retrieved**: 2026-12-11
- **Sources**:
  - Microsoft Security Community blog, Aabha Thipsay, "Post-Quantum Cryptography APIs Now Generally Available on Microsoft Platforms", byline 2025-11-18 (the page footer says "Published Nov 12, 2025"): https://techcommunity.microsoft.com/blog/microsoft-security-blog/post-quantum-cryptography-apis-now-generally-available-on-microsoft-platforms/4469093
  - .NET Blog, "Post-Quantum Cryptography in .NET", 2025-11-18: https://devblogs.microsoft.com/dotnet/post-quantum-cryptography-in-dotnet/
  - Microsoft Learn, "What's new in .NET libraries for .NET 10" (updated 2026-12-01): https://learn.microsoft.com/en-us/dotnet/core/whats-new/dotnet-10/libraries#post-quantum-cryptography-pqc
  - Microsoft Support, KB5068861 for Windows 11 24H2/25H2: https://support.microsoft.com/kb/5068861
  - Microsoft Support, KB5068861 for Windows Server 2025: https://support.microsoft.com/en-us/topic/november-11-2025-kb5068861-os-build-26100-7171-24e553d1-2338-433e-9cc3-61733148530c
  - Microsoft Support, KB5067036 (Windows 11 preview, 2025-10-28): https://support.microsoft.com/en-au/servicing/os/windows-11/2025/10/october-28-2025-kb5067036-os-builds-26200-7019-and-26100-7019-preview
  - Microsoft Learn, CNG pages: https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptencapsulate, https://learn.microsoft.com/en-us/windows/win32/seccng/cng-mlkem-examples, https://learn.microsoft.com/en-us/windows/win32/seccng/cng-mldsa-examples

## What Microsoft says

- Security blog: "algorithms are now generally available in Windows Server 2025 and Windows 11 clients (24H2, 25H2) and .NET 10."
- Security blog: "With the November update of Windows, we're bringing ML-KEM and ML-DSA to Windows Server 2025 and Windows 11 client". The words "November update" link to the Windows Server 2025 KB5068861 page.
- .NET Blog: "Windows support arrived this month, so if you're running Windows 11 and have rebooted for Patch Tuesday" ... "you should be good to go."
- Learn (.NET 10): PQC is available "on systems where the system cryptographic libraries are OpenSSL 3.5 (or newer) or Windows CNG with PQC support."

## The KBs

| KB | Date | Applies to | Build | PQC text |
| -- | ---- | ---------- | ----- | -------- |
| KB5068861 | 2025-11-11 | "Windows Server 2025, all editions" | 26100.7171 | "Building on post-quantum cryptography (PQC) algorithms in SymCrypt, this update adds API support for NIST post-quantum cryptography algorithms ML-KEM and ML-DSA in accordance with FIPS 203 and FIPS 204 standards." and "These algorithms can be used for key exchange, signing, and decryption via Cryptography: Next Generation (CNG) and .NET." |
| KB5067036 (preview) | 2025-10-28 | "Windows 11 version 25H2, all editions Windows 11 version 24H2, all editions" | 26200.7019 / 26100.7019 | The same two sentences. The page's change log dates the entry 2025-11-05. |
| KB5068861 | 2025-11-11 | "Windows 11 version 25H2, all editions Windows 11 version 24H2, all editions" | 26200.7171 / 26100.7171 | No PQC sentence of its own. It says: "This security update contains fixes and quality improvements from KB5067036 (released October 28, 2025)." |

So on Windows 11 the PQC API first shipped in the optional October preview, KB5067036. It reached the November 11, 2025 security update, KB5068861, through that update's roll-up of KB5067036.

## CNG reference pages

- `BCryptEncapsulate` (updated 2026-07-24) lists "Minimum supported client: Windows 11 [desktop apps only]" and "Minimum supported server: Windows 11 [desktop apps only]". It names no version or build, and its server row names a client OS.
- The ML-KEM (updated 2025-06-06) and ML-DSA (updated 2026-07-08) example pages still carry the note "The feature described in this topic is available in pre-release versions of the Windows Insider Preview". They state no minimum version.

## Limits

- No source read here gives a minimum build number, such as "26100.7019 or later", as a requirement. The builds above are the ones the KBs carry, not a stated floor.
- No source read here covers Windows 10, or Windows 11 before 24H2. Neither is listed anywhere as supported.
- The CNG reference pages are less precise than the KBs and partly stale, so the verdict rests on the blog and the KBs.
- This covers the CNG primitives only. TLS key-exchange groups in Schannel are a separate, machine-wide setting. See [windows-schannel-hybrid-tls.md](windows-schannel-hybrid-tls.md). For a runner observation of `IsSupported`, see [windows-runner-pqc.md](windows-runner-pqc.md).

## Verdict

- **Windows 11 24H2 or 25H2**: needs the November 11, 2025 cumulative update KB5068861 (builds 26100.7171 / 26200.7171) or later. The optional preview KB5067036 (2025-10-28, builds .7019) was the first to carry the PQC API.
- **Windows Server 2025**: needs KB5068861 (2025-11-11, build 26100.7171) or later. Its KB page names ML-KEM and ML-DSA through CNG and .NET.
- "Patched to November 2025 or later" is accurate. The KB that carries the PQC API on both client and server is **KB5068861**.
