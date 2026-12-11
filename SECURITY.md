# Security

## What this code is

The code in this repository is educational and unaudited. Nobody has reviewed it independently, and it carries no certification. Each recipe shows one way to use the post-quantum types in .NET 10, with tests and a README that states its limits. It is a starting point to read, test and adapt, not a vetted library to depend on.

If you copy a recipe into your own code, that copy is yours: review it as you would any code your team writes, keep it patched, and test it on the platform you deploy to.

The cryptography itself is not implemented here. Every algorithm comes from `System.Security.Cryptography`, which calls the operating system's crypto library (OpenSSL on Linux, CNG on Windows). A flaw in an algorithm's implementation belongs to those projects and is reported to them.

## Reporting a problem

Report a problem in this repository's code or guidance, such as a recipe that misuses an API, a test that passes without checking what it claims, or a README that states something false, as a GitHub issue.

If the problem is one you would rather not describe in public, open an issue that says only that you have a security report for a private channel, without the details, and the maintainer will arrange one with you.

This is a spare-time, open-source project: there is no response-time commitment, and no bug bounty.
