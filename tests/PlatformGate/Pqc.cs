// The platform gate: the call that opens every PQC test.
//
// This file is self-contained on purpose. It depends on nothing else in this repo, only on
// the BCL and xunit.v3.assert, so a reader can copy it along with a recipe's tests.
//
// On a host whose crypto library lacks a capability, the gate skips the test with a reason.
// When the environment variable PQC_REQUIRED is "1", the same case fails the test instead,
// so a CI run cannot pass by skipping its PQC tests.

using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using Xunit;

[assembly: InternalsVisibleTo("PlatformGate.Tests")]

namespace PlatformGate;

public static class Pqc
{
    public const string RequiredVariable = "PQC_REQUIRED";

    /// <summary>Opens a test that needs ML-KEM.</summary>
    public static void RequireMLKem() => Require("ML-KEM", MLKem.IsSupported);

    /// <summary>Opens a test that needs ML-DSA.</summary>
    public static void RequireMLDsa() => Require("ML-DSA", MLDsa.IsSupported);

    private static void Require(string capability, bool isSupported) =>
        Require(capability, isSupported, Environment.GetEnvironmentVariable(RequiredVariable));

    internal static void Require(string capability, bool isSupported, string? pqcRequired)
    {
        if (isSupported)
        {
            return;
        }

        string reason = $"{capability} is not supported by this host's crypto library " +
            $"({System.Runtime.InteropServices.RuntimeInformation.OSDescription}).";

        if (pqcRequired == "1")
        {
            Assert.Fail($"{reason} {RequiredVariable}=1 turns this skip into a failure.");
        }

        Assert.Skip(reason);
    }
}
