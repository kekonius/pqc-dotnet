// The platform gate: the call that opens every PQC test.
//
// This file is self-contained on purpose. It depends on nothing else in this repo, only on
// the BCL and xunit.v3.assert, so a reader can copy it along with a recipe's tests.
//
// On a host whose crypto library lacks a capability, the gate skips the test with a reason.
// When the environment variable PQC_REQUIRED is "1", the same case fails the test instead,
// so a CI run cannot pass by skipping its PQC tests.
//
// The one exception is an OS-scoped test (OnlyOnLinux): a test about one OS's crypto library,
// such as an OPENSSL_CONF profile that Schannel never reads, skips on every other OS even when
// PQC_REQUIRED is "1" (docs/decisions/ADR-0006-os-scoped-skips-survive-pqc-required.md).
//
// RequireTlsProbe also checks what a TLS probe needs beyond the crypto library: the openssl
// command-line tool, and on Windows Schannel's machine-wide curve list with the hybrid first.

using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Xunit;

namespace PlatformGate;

public static class Pqc
{
    public const string RequiredVariable = "PQC_REQUIRED";

    private const string SchannelHybridGroup = "x25519_mlkem768";

    /// <summary>Opens a test that needs ML-KEM.</summary>
    public static void RequireMLKem() => Require(nameof(MLKem), MLKem.IsSupported);

    /// <summary>Opens a test that needs ML-DSA.</summary>
    public static void RequireMLDsa() => Require(nameof(MLDsa), MLDsa.IsSupported);

    /// <summary>
    /// Opens a test that probes this host's TLS server with the <c>openssl</c> command-line
    /// tool (<c>s_client</c>). It needs ML-KEM in the crypto library and the tool at 3.5 or
    /// newer on PATH. On Windows it also needs <c>x25519_mlkem768</c> first in Schannel's curve
    /// list, as <c>Get-TlsEccCurve</c> reports it: that setting is machine-wide, outside .NET.
    /// </summary>
    public static void RequireTlsProbe()
    {
        string? pqcRequired = Environment.GetEnvironmentVariable(RequiredVariable);
        Require(nameof(MLKem), MLKem.IsSupported, pqcRequired);
        RequireOpenSslCli(OpenSslCliVersion(), pqcRequired);
        if (OperatingSystem.IsWindows())
        {
            RequireSchannelHybridFirst(SchannelEccCurves(), pqcRequired);
        }
    }

    /// <summary>
    /// Opens a test about Linux's crypto library alone, such as an OPENSSL_CONF profile. Off
    /// Linux it skips with the reason given, and stays a skip when PQC_REQUIRED is "1": there is
    /// nothing on another OS for it to prove. Call it before the capability gates.
    /// </summary>
    public static void OnlyOnLinux(string why) =>
        OnlyOn("Linux", OperatingSystem.IsLinux(), why, Environment.GetEnvironmentVariable(RequiredVariable));

    internal static void OnlyOn(string os, bool isThisOs, string why, string? pqcRequired)
    {
        if (isThisOs)
        {
            return;
        }

        string reason = $"This test is about {os} only: {why}.";
        Assert.Skip(pqcRequired == "1"
            ? $"{reason} {RequiredVariable}=1 leaves an OS-scoped skip a skip (ADR-0006)."
            : reason);
    }

    private static void Require(string capability, bool isSupported) =>
        Require(capability, isSupported, Environment.GetEnvironmentVariable(RequiredVariable));

    internal static void Require(string capability, bool isSupported, string? pqcRequired) =>
        Require(
            isSupported,
            $"{capability} is not supported by this host's crypto library ({RuntimeInformation.OSDescription}).",
            pqcRequired);

    internal static void RequireOpenSslCli(string? cliVersion, string? pqcRequired) =>
        Require(
            IsOpenSsl35OrNewer(cliVersion),
            $"The openssl command-line tool, OpenSSL 3.5 or newer, is not on PATH (found: {cliVersion ?? "none"}). " +
                "In the Alpine image: apk add --no-cache openssl. On Windows: choco install openssl, then put its bin folder on PATH.",
            pqcRequired);

    internal static void RequireSchannelHybridFirst(IReadOnlyList<string>? eccCurves, string? pqcRequired) =>
        Require(
            eccCurves is [var first, ..] && string.Equals(first, SchannelHybridGroup, StringComparison.OrdinalIgnoreCase),
            $"Schannel does not put {SchannelHybridGroup} first (Get-TlsEccCurve: {(eccCurves is null ? "none" : string.Join(", ", eccCurves))}). " +
                $"As administrator: Enable-TlsEccCurve -Name {SchannelHybridGroup} -Position 0, or, where an ECC Curve Order " +
                "policy is set, put it first in that policy (src/HybridTls/README.md).",
            pqcRequired);

    private static void Require(bool isSupported, string reason, string? pqcRequired)
    {
        if (isSupported)
        {
            return;
        }

        if (pqcRequired == "1")
        {
            Assert.Fail($"{reason} {RequiredVariable}=1 turns this skip into a failure.");
        }

        Assert.Skip(reason);
    }

    // "OpenSSL 3.5.10 1 Dec 2026 (Library: ...)": the second word is the tool's own version.
    private static bool IsOpenSsl35OrNewer(string? cliVersion)
    {
        string[] words = (cliVersion ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return words.Length > 1 && words[0] == "OpenSSL"
            && Version.TryParse(words[1], out Version? version)
            && version >= new Version(3, 5);
    }

    private static string? OpenSslCliVersion() => Run("openssl", "version")?.Trim();

    // A tool's standard output, or null when it is not on PATH or exits with an error.
    private static string? Run(string fileName, params string[] arguments)
    {
        try
        {
            using Process? process = Process.Start(new ProcessStartInfo(fileName, arguments)
            {
                RedirectStandardOutput = true,
                UseShellExecute = false,
            });
            if (process is null)
            {
                return null;
            }

            string output = process.StandardOutput.ReadToEnd();
            process.WaitForExit();
            return process.ExitCode == 0 ? output : null;
        }
        catch (Win32Exception)
        {
            return null; // not on PATH
        }
    }

    // Schannel's effective curve list, one name per line, through the cmdlet the README prints.
    private static string[]? SchannelEccCurves()
    {
        string? output = Run("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Get-TlsEccCurve | ForEach-Object { $_ }");
        return output?.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    }
}
