using Xunit.Sdk;

namespace PlatformGate.Tests;

public class PlatformGateTests
{
    [Fact]
    public void An_unsupported_capability_skips_the_test_when_PQC_is_not_required()
    {
        var act = () => Pqc.Require("MLKem", isSupported: false, pqcRequired: null);

        act.Should().Throw<SkipException>().WithMessage("*MLKem*");
    }

    [Fact]
    public void An_unsupported_capability_fails_the_test_when_PQC_is_required()
    {
        var act = () => Pqc.Require("MLKem", isSupported: false, pqcRequired: "1");

        act.Should().Throw<FailException>().WithMessage("*MLKem*PQC_REQUIRED=1*");
    }

    [Theory]
    [InlineData(null)]
    [InlineData("1")]
    public void A_supported_capability_lets_the_test_run(string? pqcRequired)
    {
        var act = () => Pqc.Require("MLKem", isSupported: true, pqcRequired);

        act.Should().NotThrow();
    }

    [Theory]
    [InlineData("0")]
    [InlineData("")]
    [InlineData("true")]
    public void Only_the_value_1_turns_a_skip_into_a_failure(string pqcRequired)
    {
        var act = () => Pqc.Require("MLDsa", isSupported: false, pqcRequired);

        act.Should().Throw<SkipException>();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("1")]
    public void Off_Linux_an_OpenSSL_probe_skips_with_the_callers_reason_even_when_PQC_is_required(string? pqcRequired)
    {
        var act = () => Pqc.RequireOpenSslCli(isLinux: false, cliVersion: null, "the Windows proof is #12", pqcRequired);

        act.Should().Throw<SkipException>().WithMessage("*Linux only*the Windows proof is #12*");
    }

    [Fact]
    public void A_missing_openssl_tool_skips_the_test_when_PQC_is_not_required()
    {
        var act = () => Pqc.RequireOpenSslCli(isLinux: true, cliVersion: null, "elsewhere", pqcRequired: null);

        act.Should().Throw<SkipException>().WithMessage("*openssl*apk add*");
    }

    [Fact]
    public void A_missing_openssl_tool_fails_the_test_when_PQC_is_required()
    {
        var act = () => Pqc.RequireOpenSslCli(isLinux: true, cliVersion: null, "elsewhere", pqcRequired: "1");

        act.Should().Throw<FailException>().WithMessage("*openssl*PQC_REQUIRED=1*");
    }

    [Theory]
    [InlineData("OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)")]
    [InlineData("OpenSSL 3.4.1 11 Feb 2025")]
    [InlineData("LibreSSL 4.0.0")]
    [InlineData("")]
    public void An_openssl_tool_older_than_3_5_fails_the_test_when_PQC_is_required(string cliVersion)
    {
        var act = () => Pqc.RequireOpenSslCli(isLinux: true, cliVersion, "elsewhere", pqcRequired: "1");

        act.Should().Throw<FailException>().WithMessage("*3.5*");
    }

    [Theory]
    [InlineData("OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)")]
    [InlineData("OpenSSL 3.6.2 7 Apr 2026")]
    [InlineData("OpenSSL 4.1.1 3 Nov 2026")]
    public void An_openssl_tool_at_3_5_or_newer_lets_the_test_run(string cliVersion)
    {
        var act = () => Pqc.RequireOpenSslCli(isLinux: true, cliVersion, "elsewhere", pqcRequired: "1");

        act.Should().NotThrow();
    }
}
