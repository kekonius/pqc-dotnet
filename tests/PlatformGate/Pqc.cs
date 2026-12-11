// The platform gate: the call that opens every PQC test.
//
// This file is self-contained on purpose. It depends on nothing else in this repo, only on
// the BCL and xunit.v3.assert, so a reader can copy it along with a recipe's tests.
//
// On a host whose crypto library lacks a capability, the gate skips the test with a reason.
// When the environment variable PQC_REQUIRED is "1", the same case fails the test instead,
// so a CI run cannot pass by skipping its PQC tests.
//
// RequireOpenSslProbe is the one gate that also skips by operating system: a test that drives
// OpenSSL from outside the process is out of scope off Linux, PQC_REQUIRED or not, and says so
// with the caller's reason, which names where the other platforms are proven.

using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Xunit;

namespace PlatformGate;

public static class Pqc
{
    public const string RequiredVariable = "PQC_REQUIRED";

    /// <summary>Opens a test that needs ML-KEM.</summary>
    public static void RequireMLKem() => Require(nameof(MLKem), MLKem.IsSupported);

    /// <summary>Opens a test that needs ML-DSA.</summary>
    public static void RequireMLDsa() => Require(nameof(MLDsa), MLDsa.IsSupported);

    /// <summary>
    /// Opens a test that probes a server on this host's OpenSSL with the <c>openssl</c>
    /// command-line tool (<c>s_client</c>). It needs Linux, ML-KEM in the library, and the tool
    /// at 3.5 or newer on PATH. Off Linux the test skips with <paramref name="offLinuxReason"/>,
    /// even when PQC_REQUIRED is "1": that is the test's scope, not a missing capability.
    /// </summary>
    public static void RequireOpenSslProbe(string offLinuxReason)
    {
        string? pqcRequired = Environment.GetEnvironmentVariable(RequiredVariable);
        bool isLinux = OperatingSystem.IsLinux();
        if (isLinux)
        {
            Require(nameof(MLKem), MLKem.IsSupported, pqcRequired);
        }

        RequireOpenSslCli(isLinux, isLinux ? OpenSslCliVersion() : null, offLinuxReason, pqcRequired);
    }

    private static void Require(string capability, bool isSupported) =>
        Require(capability, isSupported, Environment.GetEnvironmentVariable(RequiredVariable));

    internal static void Require(string capability, bool isSupported, string? pqcRequired) =>
        Require(
            isSupported,
            $"{capability} is not supported by this host's crypto library ({RuntimeInformation.OSDescription}).",
            pqcRequired);

    internal static void RequireOpenSslCli(bool isLinux, string? cliVersion, string offLinuxReason, string? pqcRequired)
    {
        if (!isLinux)
        {
            Assert.Skip($"Linux only: {offLinuxReason} ({RuntimeInformation.OSDescription}).");
        }

        Require(
            IsOpenSsl35OrNewer(cliVersion),
            $"The openssl command-line tool, OpenSSL 3.5 or newer, is not on PATH (found: {cliVersion ?? "none"}). " +
                "In the Alpine image: apk add --no-cache openssl.",
            pqcRequired);
    }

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

    private static string? OpenSslCliVersion()
    {
        try
        {
            using Process? openssl = Process.Start(new ProcessStartInfo("openssl", "version")
            {
                RedirectStandardOutput = true,
                UseShellExecute = false,
            });
            if (openssl is null)
            {
                return null;
            }

            string output = openssl.StandardOutput.ReadToEnd().Trim();
            openssl.WaitForExit();
            return openssl.ExitCode == 0 ? output : null;
        }
        catch (Win32Exception)
        {
            return null; // not on PATH
        }
    }
}
