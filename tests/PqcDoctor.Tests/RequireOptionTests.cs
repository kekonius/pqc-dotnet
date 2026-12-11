using PqcDoctor;

namespace PqcDoctor.Tests;

public sealed class RequireOptionTests : IDisposable
{
    private readonly StringWriter _output = new();
    private readonly StringWriter _error = new();

    public void Dispose()
    {
        _output.Dispose();
        _error.Dispose();
    }

    [Fact]
    public void Require_exits_non_zero_when_a_named_capability_is_missing()
    {
        int exitCode = DoctorCli.Run(["--require", "MLKem,MLDsa"], Records.AlpineWithoutMLDsa(), _output, _error);

        exitCode.Should().Be(1);
        _error.ToString().Should().Contain("MLDsa");
    }

    [Fact]
    public void Require_exits_zero_when_every_named_capability_is_supported()
    {
        int exitCode = DoctorCli.Run(["--require", "MLKem,MLDsa"], Records.FullySupported(), _output, _error);

        exitCode.Should().Be(0);
    }

    [Fact]
    public void Require_ignores_a_missing_capability_it_was_not_asked_about()
    {
        int exitCode = DoctorCli.Run(["--require", "MLKem"], Records.AlpineWithoutMLDsa(), _output, _error);

        exitCode.Should().Be(0);
    }

    [Fact]
    public void Without_require_a_missing_capability_is_reported_but_does_not_fail()
    {
        int exitCode = DoctorCli.Run([], Records.AlpineWithoutMLDsa(), _output, _error);

        exitCode.Should().Be(0);
        _output.ToString().Should().Contain("not supported");
    }

    [Fact]
    public void The_report_is_printed_even_when_a_requirement_fails()
    {
        DoctorCli.Run(["--require", "MLDsa"], Records.AlpineWithoutMLDsa(), _output, _error);

        _output.ToString().Should().Be(ReportRenderer.RenderText(Records.AlpineWithoutMLDsa()));
    }

    [Fact]
    public void Json_prints_the_JSON_report_and_still_honours_require()
    {
        int exitCode = DoctorCli.Run(["--json", "--require", "MLDsa"], Records.AlpineWithoutMLDsa(), _output, _error);

        exitCode.Should().Be(1);
        _output.ToString().Should().Be(ReportRenderer.RenderJson(Records.AlpineWithoutMLDsa()));
    }

    [Fact]
    public void Require_may_come_before_json()
    {
        int exitCode = DoctorCli.Run(["--require", "MLKem", "--json"], Records.AlpineWithoutMLDsa(), _output, _error);

        exitCode.Should().Be(0);
        _output.ToString().Should().Be(ReportRenderer.RenderJson(Records.AlpineWithoutMLDsa()));
    }

    [Theory]
    [InlineData("--require", "SlhDsa")]
    [InlineData("--require", "")]
    [InlineData("--require")]
    [InlineData("--yaml")]
    [InlineData("--json", "--json")]
    public void An_unknown_capability_or_option_is_a_usage_error(params string[] args)
    {
        int exitCode = DoctorCli.Run(args, Records.FullySupported(), _output, _error);

        exitCode.Should().Be(2);
    }
}
