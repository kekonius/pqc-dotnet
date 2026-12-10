using Xunit.Sdk;

namespace PlatformGate.Tests;

public class PlatformGateTests
{
    [Fact]
    public void An_unsupported_capability_skips_the_test_when_PQC_is_not_required()
    {
        var act = () => Pqc.Require("ML-KEM", isSupported: false, pqcRequired: null);

        act.Should().Throw<SkipException>().WithMessage("*ML-KEM*");
    }

    [Fact]
    public void An_unsupported_capability_fails_the_test_when_PQC_is_required()
    {
        var act = () => Pqc.Require("ML-KEM", isSupported: false, pqcRequired: "1");

        act.Should().Throw<FailException>().WithMessage("*ML-KEM*PQC_REQUIRED=1*");
    }

    [Theory]
    [InlineData(null)]
    [InlineData("1")]
    public void A_supported_capability_lets_the_test_run(string? pqcRequired)
    {
        var act = () => Pqc.Require("ML-KEM", isSupported: true, pqcRequired);

        act.Should().NotThrow();
    }

    [Theory]
    [InlineData("0")]
    [InlineData("")]
    [InlineData("true")]
    public void Only_the_value_1_turns_a_skip_into_a_failure(string pqcRequired)
    {
        var act = () => Pqc.Require("ML-DSA", isSupported: false, pqcRequired);

        act.Should().Throw<SkipException>();
    }
}
