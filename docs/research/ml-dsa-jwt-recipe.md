# ML-DSA JWT recipe: urgency, hybrid JOSE status, header size limits

- **Question**: for the ML-DSA JWT recipe (#13), (1) does a primary source say signatures are not exposed to harvest-now-decrypt-later the way key establishment is, so signature migration is less urgent; (2) what is the status of `draft-ietf-jose-pq-composite-sigs`, and is any hybrid/composite JOSE signature algorithm an RFC; (3) what are the default request header and cookie size limits that an ML-DSA-65 JWT (4607 characters, signature 4412 base64url characters, from `ml-dsa-jwt-snippet.md`) meets in an `Authorization: Bearer` header and in a cookie?
- **Retrieved**: 2026-12-11
- **Sources**:
  - NIST IR 8547, "Transition to Post-Quantum Cryptography Standards", final, October 2026: https://csrc.nist.gov/pubs/ir/8547/final, PDF https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf (DOI https://doi.org/10.6028/NIST.IR.8547)
  - RFC 9958, "Post-Quantum Cryptography for Engineers" (the PQUIP document, formerly `draft-ietf-pquip-pqc-engineers`), June 2026, Informational: https://www.rfc-editor.org/rfc/rfc9958.txt
  - UK NCSC white paper "Next steps in preparing for post-quantum cryptography", originally published November 2023, updated August 2024: https://www.ncsc.gov.uk/whitepaper/next-steps-preparing-for-post-quantum-cryptography
  - Datatracker, `draft-ietf-jose-pq-composite-sigs`: https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/ (and its JSON at `/doc.json`)
  - `draft-ietf-jose-pq-composite-sigs-07`, 23 November 2026: https://www.ietf.org/archive/id/draft-ietf-jose-pq-composite-sigs-07.txt
  - IANA "JSON Object Signing and Encryption (JOSE)" registry, last updated 2026-11-16: https://www.iana.org/assignments/jose/jose.xml
  - RFC 6265, "HTTP State Management Mechanism", April 2011: https://www.rfc-editor.org/rfc/rfc6265.txt
  - `draft-ietf-httpbis-rfc6265bis-22`, 1 December 2025: https://www.ietf.org/archive/id/draft-ietf-httpbis-rfc6265bis-22.txt, status at https://datatracker.ietf.org/doc/draft-ietf-httpbis-rfc6265bis/
  - nginx `ngx_http_core_module` documentation: https://nginx.org/en/docs/http/ngx_http_core_module.html
  - Microsoft Learn, "Http.sys registry settings for Windows" (page dated 2026-12-08): https://learn.microsoft.com/en-us/troubleshoot/developer/webapps/iis/iisadmin-service-inetinfo/httpsys-registry-windows
  - `dotnet/aspnetcore` at `release/10.0` (commit `abcef38e662e4fcd97061b4d014582fe5a34b397`):
    - https://github.com/dotnet/aspnetcore/blob/release/10.0/src/Servers/Kestrel/Core/src/KestrelServerLimits.cs
    - https://github.com/dotnet/aspnetcore/blob/release/10.0/src/Servers/Kestrel/Core/src/Http2Limits.cs
  - Microsoft Learn API, `KestrelServerLimits.MaxRequestHeadersTotalSize` (aspnetcore-10.0): https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.server.kestrel.core.kestrelserverlimits.maxrequestheaderstotalsize?view=aspnetcore-10.0
  - AWS, "Quotas for your Application Load Balancers": https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-limits.html
  - Microsoft Learn, "Azure subscription and service limits, quotas, and constraints", Application Gateway limits (page dated 2026-08-04): https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/azure-subscription-service-limits

## 1. Are signatures exposed to harvest-now-decrypt-later?

**No, according to NIST and the IETF; the NCSC frames the two threats the same way without using the term.** Three independent primary sources separate the threat to confidentiality (data recorded today, decrypted later) from the threat to authentication (a forgery is only possible once a CRQC exists). NIST says outright that authentication may keep using quantum-vulnerable algorithms until then and may migrate on a different timeline from key establishment. None of the three says "less urgent" in those words. The RFC and NCSC both name long-lived signatures and trust anchors as the exception.

### NIST IR 8547 (final, October 2026)

Section 3.1.2, "User and Machine Authentication":

> Unlike with encryption, where there is a threat of HNDL, an authentication system remains secure as long as the cryptographic algorithms and keys used to perform the authentication are secure when the authentication is performed. Authentication systems may continue to use quantum-vulnerable algorithms until quantum computers that are capable of breaking current, quantum-vulnerable algorithms become available, at which point authentication using these algorithms will need to immediately transition to the use of quantum-resistant algorithms.

Section 3.1.3, "Network Security Protocols":

> As symmetric keys that are established through the key-establishment process are used to provide confidentiality, the “harvest now, decrypt later” threat needs to be considered when determining a migration timeline for the key-establishment scheme.
>
> The cryptographic algorithm used for authentication may be transitioned at a different time, and for that, the considerations in Sec. 3.1.2 apply.

Section 1 (Introduction) ties the urgency to encrypted data:

> Encrypted data remains at risk because of the “harvest now, decrypt later” threat in which adversaries collect encrypted data now with the goal of decrypting it once quantum technology matures. [...] This threat model is one of the main reasons why the transition to post-quantum cryptography is urgent.

The initial public draft (November 2024, https://nvlpubs.nist.gov/nistpubs/ir/2024/NIST.IR.8547.ipd.pdf) had the same Section 3.1.2 sentence, ending instead "at which point authentication using these algorithms will need to be disabled." Cite the final.

### RFC 9958, Post-Quantum Cryptography for Engineers (June 2026)

Section 7, "Timeline for Transition":

> The timeline and driving motivation for transition differ slightly between data confidentiality (e.g., encryption) and data authentication (e.g., signature) use cases.
>
> For data confidentiality, one is concerned with the so-called "harvest now, decrypt later" (HNDL) attack where a malicious actor with adequate resources can launch an attack to store sensitive encrypted data today that they hope to decrypt once a CRQC is available.
>
> For authentication, it is often the case that signatures have a very short lifetime between signing and verifying (such as during a TLS handshake), but some authentication use cases do require long lifetimes, such as signing firmware or software that will be active for decades, signing legal documents, or signing certificates that will be embedded into hardware devices such as smart cards. Even for short-lived signature use cases, the infrastructure often relies on long-lived root keys, which can be difficult to update or replace on in-field devices.

Later in the same section, on what to do first:

> Organizations responsible for protecting long-lived sensitive data or operating critical infrastructure will need to begin transitioning immediately, particularly in scenarios where data is vulnerable to HNDL attacks. [...] In contrast, migrating to post-quantum or PQ/T digital signatures involves broader ecosystem changes, including updates to certificates, certification authorities (CAs), Certificate Management Protocols, HSMs, and trust anchors. Starting early with hybrid key exchange deployments allows organizations to gain operational experience, while prototyping and planning for PQ/T or PQ digital signature integration helps identify ecosystem-wide impacts early.

RFC 9958 puts key exchange first and signatures at "prototyping and planning". It does not call signatures safe: it flags long-lived signatures and root keys.

### UK NCSC, "Next steps in preparing for post-quantum cryptography"

Section "Understanding the threat":

> For key establishment and encryption, there is a risk from an attacker collecting and storing data today and decrypting it at some point in the future. [...] This means that for organisations that need to provide long-term cryptographic protection of very high-value data, the possibility of a CRQC in the future is a relevant threat now.
>
> The threat to digital signatures is that an adversary in possession of a CRQC could forge signatures to impersonate the legitimate private key owner, or tamper with information whose authenticity is protected by a digital signature. This attack should be considered before a CRQC exists, particularly when deploying keys for high-value trust anchors that are intended to have a long operational lifetime.

The NCSC makes the same distinction (store now and decrypt later, versus forge once a CRQC exists) but doesn't use the term "harvest now, decrypt later" for it or rank the two. The same page recommends ML-DSA-65 "for most use cases" ("Key takeaways").

### NSA CNSA 2.0 FAQ: not used

The FAQ PDF (`https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF`, and the `/1/` variant) returned "Access Denied" to an automated fetch. Its text was not read, so it is not quoted or relied on here.

## 2. `draft-ietf-jose-pq-composite-sigs`

**Still an Internet-Draft. No hybrid or composite JOSE signature algorithm is an RFC or in the IANA registry.**

From datatracker (page and `doc.json`, read 2026-12-11):

| Field | Value |
| ----- | ----- |
| Latest revision | `-07`, published 2026-11-23 |
| Title | PQ/T Hybrid Composite Signatures for JOSE and COSE |
| Group | JOSE WG (Javascript Object Signing and Encryption) |
| WG state | WG Document |
| IESG state | I-D Exists |
| Intended RFC status (datatracker) | (None) |
| RFC Editor state | none |
| Expires | 2027-05-27 |
| History | `draft-prabel-jose-pq-composite-sigs-00` (2024-10-14) to `-05`; adopted as `draft-ietf-jose-pq-composite-sigs-00` on 2026-01-26; `-01` to `-07` since |

The draft header says "Intended status: Standards Track" and "This note is to be removed before publishing as an RFC." It has not gone through WG Last Call: the WG state is still "WG Document".

Section 5.1, "JOSE algorithms", Table 4 ("JOSE Composite Signature Algorithms for ML-DSA"), defines five JWS `alg` values. Section 7.1 asks IANA to register them, each with "JOSE Implementation Requirements: Optional":

| `alg` | ML-DSA | Traditional | Pre-hash |
| ----- | ------ | ----------- | -------- |
| `ML-DSA-44-ES256` | ML-DSA-44 | ECDSA P-256, SHA-256 | SHA256 |
| `ML-DSA-65-ES256` | ML-DSA-65 | ECDSA P-256, SHA-256 | SHA512 |
| `ML-DSA-65-ES384` | ML-DSA-65 | ECDSA P-384, SHA-384 | SHA512 |
| `ML-DSA-87-ES384` | ML-DSA-87 | ECDSA P-384, SHA-384 | SHA512 |
| `ML-DSA-44-Ed25519` | ML-DSA-44 | Ed25519 | SHA512 |

Other facts from `-07`:

- The construction, prefix (`"CompositeAlgorithmSignatures2025"`), labels and pre-hash come from RFC 10073, "Composite Module-Lattice-Based Digital Signature Algorithm (ML-DSA) for Use in X.509 Public Key Infrastructure", November 2026 (draft Section 4). Keys use the AKP key type, and the ML-DSA private key is the 32-byte seed "As in [RFC9964]".
- The ECDSA component signature is DER `Ecdsa-Sig-Value`, "<= 72" bytes for P-256 (Section 4.2, Table 1). The draft calls out the difference from RFC 9053, where r and s "are zero-padded to a fixed length for a given curve (32 bytes each for P-256, 48 bytes each for P-384)".

IANA JOSE registry (`jose.xml`, updated 2026-11-16): the only ML-DSA `alg` values are `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`, which RFC 9964 registered. It has no composite or hybrid value. So the only standard PQC JOSE signature algorithms are RFC 9964's pure ML-DSA ones.

## 3. Header and cookie size limits

The comparison uses the token from `ml-dsa-jwt-snippet.md`: 4607 characters (ASCII, so 4607 bytes), minimal claims (`iss`, `aud`, `exp` and the defaults the handler adds). The arithmetic below is mine, not the sources':

- `Authorization: Bearer <jwt>`: `"Authorization: "` (15) + `"Bearer "` (7) + 4607 = **4629 bytes** for the field line, not counting CRLF.
- Cookie `<name>=<jwt>`: the value alone is 4607 bytes, so **name + value is over 4096 bytes whatever the name**. With `access_token` it is 12 + 1 + 4607 = 4620 bytes.

Real tokens carry more claims, so these numbers are a floor.

### RFC 6265 Section 6.1 (cookies)

> Practical user agent implementations have limits on the number and size of cookies that they can store. General-use user agents SHOULD provide each of the following minimum capabilities:
>
> o At least 4096 bytes per cookie (as measured by the sum of the length of the cookie's name, value, and attributes).

The 4096 bytes are a minimum that user agents SHOULD support, not a maximum. A browser that stores only 4096 bytes complies, and an ML-DSA-65 JWT doesn't fit in that.

### RFC 6265bis (draft `-22`): 4096 becomes a hard cap

`draft-ietf-httpbis-rfc6265bis-22` (1 December 2025) is the latest revision. Datatracker shows it in the RFC Editor queue (RFC Editor state "Blocked", IESG state "RFC Ed Queue"). It is not an RFC yet. Its Section 6.1 drops the 4096-byte minimum and instead makes the user agent refuse longer cookies:

Section 5.6, "The Set-Cookie Header Field", step 5:

> If the sum of the lengths of the name string and the value string is more than 4096 octets, abort this algorithm and ignore the set-cookie-string entirely.

Section 5.7, "Storage Model", step 4:

> If the sum of the lengths of cookie-name and cookie-value is more than 4096 octets, abort this algorithm and ignore the cookie entirely.

Section 6.1 says the limit is mandatory: "the length limits which MUST be enforced in Section 5.6." **A user agent that follows 6265bis drops a single cookie that holds an ML-DSA-65 JWT, and it does so silently.** Splitting the token across cookies (chunking) or keeping it server-side is the way around it. What current browsers actually enforce was not checked here.

### nginx: `large_client_header_buffers`

> Syntax: large_client_header_buffers number size;
> Default: large_client_header_buffers 4 8k;
>
> Sets the maximum number and size of buffers used for reading large client request header. A request line cannot exceed the size of one buffer, or the 414 (Request-URI Too Large) error is returned to the client. A request header field cannot exceed the size of one buffer as well, or the 400 (Bad Request) error is returned to the client. [...] By default, the buffer size is equal to 8K bytes.

On HTTP/2 and HTTP/3: "The size of one buffer limits the maximum size of a request header field compressed with HPACK and QPACK, respectively." So one header line may be up to 8 KB by default. The 4629-byte `Authorization` line fits with about 3.5 KB to spare.

### HTTP.sys (Windows, IIS): `MaxFieldLength`, `MaxRequestBytes`

From the table on the Microsoft Learn page (registry key | default | valid range | function):

> MaxFieldLength | 16384 | 64 - 65534 (64k - 2) bytes | Sets an upper limit for each header. See MaxRequestBytes. This limit translates to approximately 32k characters for a URL.
>
> MaxRequestBytes | 16384 | 256 - 16777216 (16 MB) bytes | Determines the upper limit for the total size of the Request line and the headers. Its default setting is 16 KB. If this value is lower than MaxFieldLength, the MaxFieldLength value is adjusted.

The limits are 16 KB per header and 16 KB for the request line plus all headers. One ML-DSA-65 token fits. A token sent both as `Authorization` and inside a cookie uses about 9.3 KB of the 16 KB total before any other header.

### Kestrel (ASP.NET Core, `release/10.0`)

`KestrelServerLimits.cs`:

```csharp
// Matches the default large_client_header_buffers in nginx.
private int _maxRequestLineSize = 8 * 1024;

// Matches the default large_client_header_buffers in nginx.
private int _maxRequestHeadersTotalSize = 32 * 1024;
```

The doc comments read "Gets or sets the maximum allowed size for the HTTP request line. Defaults to 8,192 bytes (8 KB)." and "Gets or sets the maximum allowed size for the HTTP request headers. Defaults to 32,768 bytes (32 KB)." The Microsoft Learn API page for `MaxRequestHeadersTotalSize` (aspnetcore-10.0) has the same sentence. `MaxRequestLineSize` covers only the request line (for HTTP/2 and HTTP/3, the pseudo-headers), so it matters only if a token goes in the URL.

`Http2Limits.cs` limits a single HTTP/2 header field: `_maxRequestHeaderFieldSize = 32 * 1024; // Matches MaxRequestHeadersTotalSize`, documented as "defaults to 2^15 octets (32 KiB)".

Kestrel has no separate per-header limit on HTTP/1.1. The 32 KB total is the bound.

### AWS Application Load Balancer

"HTTP headers" table in "Quotas for your Application Load Balancers" (name | default | adjustable):

> Request line | 16 K | No
> Single header | 16 K | No
> Entire response header | 32 K | No
> Entire request header | 64 K | No

### Azure Application Gateway

"Application Gateway limits" ("The following table applies to v1, v2, Standard, and WAF SKUs unless otherwise stated."):

> Maximum URL length | 32 KB
> Maximum header size | 32 KB
> Maximum header field size for HTTP/2 | 8 KB
> Maximum header size for HTTP/2 | 16 KB

### Summary

| Component | Limit | Default | One ML-DSA-65 JWT (4629-byte `Authorization` line, or a 4608+ byte cookie) | Source |
| --------- | ----- | ------- | ------------------------------------------------------------------ | ------ |
| Browser cookie, RFC 6265 | per cookie, name + value + attributes | user agent SHOULD support **at least** 4096 B | Cookie: **over the guaranteed minimum** | RFC 6265 §6.1 |
| Browser cookie, 6265bis-22 (not yet an RFC) | name + value | **at most** 4096 B, larger cookie ignored | Cookie: **dropped** | draft-ietf-httpbis-rfc6265bis-22 §5.6, §5.7, §6.1 |
| nginx | one request header field (one buffer) | 8 KB (`4 8k`) | Header fits | nginx `large_client_header_buffers` |
| HTTP.sys / IIS | `MaxFieldLength`, each header | 16384 B | Fits | Microsoft Learn, Http.sys registry settings |
| HTTP.sys / IIS | `MaxRequestBytes`, request line + all headers | 16384 B | Fits; about 9.3 KB used if sent twice | same |
| Kestrel | `MaxRequestHeadersTotalSize` | 32768 B | Fits | aspnetcore `release/10.0` `KestrelServerLimits.cs` |
| Kestrel | `MaxRequestLineSize` | 8192 B | Not involved unless the token is in the URL | same |
| Kestrel HTTP/2 | `Http2Limits.MaxRequestHeaderFieldSize` | 32768 B | Fits | aspnetcore `release/10.0` `Http2Limits.cs` |
| AWS ALB | single header / entire request header | 16 K / 64 K | Fits | AWS ALB quotas |
| Azure Application Gateway | header size / HTTP/2 header field | 32 KB / 8 KB | Fits | Azure subscription limits, Application Gateway |

For reference, by arithmetic (not measured): an ML-DSA-87 signature is 4627 bytes (RFC 9964 Appendix A.1, `ml-dsa-jwt-snippet.md`), which is 6170 base64url characters. With the same header and claims that makes a JWT of about 6.4 KB, still under nginx's 8 KB per line, with about 1.6 KB to spare. A `ML-DSA-65-ES256` composite signature adds at most 72 bytes (about 96 characters) to the ML-DSA-65 signature.

## Limits

- **Signature urgency**: no source examined says "less urgent" in those words. NIST IR 8547 comes closest ("may continue to use quantum-vulnerable algorithms until...", "may be transitioned at a different time"). RFC 9958 and the NCSC both carve out long-lived signatures and trust anchors. A JWT signing key is long-lived even though each token is short-lived, and RFC 9958 §7 names exactly that case ("Even for short-lived signature use cases, the infrastructure often relies on long-lived root keys").
- **CNSA 2.0 FAQ** could not be fetched ("Access Denied"). Nothing from NSA is cited. BSI and ANSSI were not checked.
- **JOSE draft**: the state is as of 2026-12-11. The draft has changed size a lot between revisions (100, 96, 109, 81 pages for `-04` to `-07`), so the identifiers may still change. Only `-07` was read.
- **Cookie behaviour** is from the specifications only. No browser was tested, and 6265bis is still a draft in the RFC Editor queue.
- **Server limits** are documented defaults, not measurements. Reverse proxies, CDNs and WAFs in front of the server may impose smaller limits, and none other than those listed was checked. The token size is the spike's minimal token. Production tokens will be larger.
- The HTTP.sys page is in the IIS troubleshooting docs. Which IIS hosting modes it applies to was not checked.

## Verdict

- **Signatures and HNDL**: NIST IR 8547 (final, October 2026) §3.1.2 and §3.1.3, and RFC 9958 §7, say directly that HNDL is a confidentiality threat. Authentication "remains secure as long as" the algorithms are secure "when the authentication is performed", and its migration "may be transitioned at a different time". The NCSC white paper makes the same split without the term. All three name long-lived signing keys and trust anchors as the exception. The recipe can say that signatures are not exposed to HNDL, citing NIST IR 8547 §3.1.2 and RFC 9958 §7. It should not say signatures can wait indefinitely.
- **Hybrid JOSE**: `draft-ietf-jose-pq-composite-sigs-07` (2026-11-23) is a **JOSE WG Document**, IESG state "I-D Exists", **not an RFC**. It defines `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384` and `ML-DSA-44-Ed25519`. **No composite JOSE signature `alg` is standardized or registered.** The registered ML-DSA values are RFC 9964's pure `ML-DSA-44/65/87`. A hybrid JWT today would be a draft format, and the repo's hybrid-first rule cannot be met with a standard JOSE algorithm.
- **Bearer header**: a 4.6 KB ML-DSA-65 JWT in `Authorization: Bearer` **fits every default checked**. The tightest is nginx's 8 KB per header line. HTTP.sys's 16 KB total is the tightest whole-request budget.
- **Cookie**: the same token **does not fit one cookie**. RFC 6265 guarantees only 4096 bytes. RFC 6265bis (draft `-22`, in the RFC Editor queue) requires user agents to ignore any cookie whose name plus value exceeds 4096 bytes. A cookie-carried ML-DSA JWT needs chunking or a server-side session.
