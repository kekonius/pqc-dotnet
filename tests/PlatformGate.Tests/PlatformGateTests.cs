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

    [Fact]
    public void A_missing_openssl_tool_skips_the_test_when_PQC_is_not_required()
    {
        var act = () => Pqc.RequireOpenSslCli(cliVersion: null, pqcRequired: null);

        act.Should().Throw<SkipException>().WithMessage("*openssl*apk add*choco install openssl*");
    }

    [Fact]
    public void A_missing_openssl_tool_fails_the_test_when_PQC_is_required()
    {
        var act = () => Pqc.RequireOpenSslCli(cliVersion: null, pqcRequired: "1");

        act.Should().Throw<FailException>().WithMessage("*openssl*PQC_REQUIRED=1*");
    }

    [Theory]
    [InlineData("OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)")]
    [InlineData("OpenSSL 3.4.1 11 Feb 2025")]
    [InlineData("LibreSSL 4.0.0")]
    [InlineData("")]
    public void An_openssl_tool_older_than_3_5_fails_the_test_when_PQC_is_required(string cliVersion)
    {
        var act = () => Pqc.RequireOpenSslCli(cliVersion, pqcRequired: "1");

        act.Should().Throw<FailException>().WithMessage("*3.5*");
    }

    [Theory]
    [InlineData("OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)")]
    [InlineData("OpenSSL 3.6.2 7 Apr 2026")]
    [InlineData("OpenSSL 4.1.1 3 Nov 2026")]
    public void An_openssl_tool_at_3_5_or_newer_lets_the_test_run(string cliVersion)
    {
        var act = () => Pqc.RequireOpenSslCli(cliVersion, pqcRequired: "1");

        act.Should().NotThrow();
    }

    [Theory]
    [InlineData("x25519_mlkem768", "NistP384", "NistP256")]
    [InlineData("X25519_MLKEM768", "curve25519")]
    public void A_Schannel_curve_list_with_the_hybrid_first_lets_the_test_run(params string[] eccCurves)
    {
        var act = () => Pqc.RequireSchannelHybridFirst(eccCurves, pqcRequired: "1");

        act.Should().NotThrow();
    }

    [Fact]
    public void A_Schannel_curve_list_without_the_hybrid_first_skips_the_test_when_PQC_is_not_required()
    {
        var act = () => Pqc.RequireSchannelHybridFirst(["NistP384", "NistP256", "x25519_mlkem768"], pqcRequired: null);

        act.Should().Throw<SkipException>().WithMessage("*x25519_mlkem768*NistP384, NistP256, x25519_mlkem768*Enable-TlsEccCurve*");
    }

    [Fact]
    public void A_Schannel_curve_list_without_the_hybrid_first_fails_the_test_when_PQC_is_required()
    {
        var act = () => Pqc.RequireSchannelHybridFirst(["NistP384", "NistP256"], pqcRequired: "1");

        act.Should().Throw<FailException>().WithMessage("*x25519_mlkem768*PQC_REQUIRED=1*");
    }

    [Fact]
    public void An_unreadable_Schannel_curve_list_fails_the_test_when_PQC_is_required()
    {
        var act = () => Pqc.RequireSchannelHybridFirst(null, pqcRequired: "1");

        act.Should().Throw<FailException>().WithMessage("*Get-TlsEccCurve*none*");
    }

    [Theory]
    [InlineData(null)]
    [InlineData("1")]
    public void An_OS_scoped_test_skips_off_its_OS_even_when_PQC_is_required(string? pqcRequired)
    {
        var act = () => Pqc.OnlyOn("Linux", isThisOs: false, "OPENSSL_CONF configures OpenSSL only", pqcRequired);

        act.Should().Throw<SkipException>().WithMessage("*Linux*OPENSSL_CONF configures OpenSSL only*");
    }

    [Fact]
    public void An_OS_scoped_skip_under_PQC_required_names_the_exception_it_relies_on()
    {
        var act = () => Pqc.OnlyOn("Linux", isThisOs: false, "OPENSSL_CONF configures OpenSSL only", pqcRequired: "1");

        act.Should().Throw<SkipException>().WithMessage("*PQC_REQUIRED=1*ADR-0006*");
    }

    [Theory]
    [InlineData(null)]
    [InlineData("1")]
    public void An_OS_scoped_test_runs_on_its_OS(string? pqcRequired)
    {
        var act = () => Pqc.OnlyOn("Linux", isThisOs: true, "OPENSSL_CONF configures OpenSSL only", pqcRequired);

        act.Should().NotThrow();
    }
}
