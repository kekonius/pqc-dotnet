using PqcDoctor;
using PqcDoctor.Experimental;

namespace PqcDoctor.Experimental.Tests;

public sealed class ExperimentalProbeTests : IDisposable
{
    private static readonly Host Alpine = new(HostOs.Linux, "Alpine Linux v3.24", "6.8.0.1", OpenSslVersion.Parse("OpenSSL 3.5.10"));

    private static readonly Host WindowsServer2025 =
        new(HostOs.Windows, "Microsoft Windows 10.0.26100", "10.0.26100.7171", OpenSsl: null);

    private readonly StringWriter _output = new();
    private readonly StringWriter _error = new();

    public void Dispose()
    {
        _output.Dispose();
        _error.Dispose();
    }

    [Fact]
    public void The_experimental_executable_probes_SlhDsa_and_CompositeMLDsa()
    {
        CapabilityRecord record = ExperimentalProbes.Record(Alpine);

        record.Tool.Should().Be("pqc-doctor-experimental");
        record.Capabilities.Select(c => c.Name).Should().Equal("SlhDsa", "CompositeMLDsa");
    }

    [Fact]
    public void Require_exits_non_zero_when_a_named_experimental_capability_is_missing()
    {
        CapabilityRecord record = WindowsServer2025.Record("pqc-doctor-experimental",
            [("SlhDsa", false), ("CompositeMLDsa", true)]);

        int exitCode = DoctorCli.Run(["--require", "SlhDsa,CompositeMLDsa"], record, _output, _error);

        exitCode.Should().Be(DoctorCli.MissingCapability);
        _error.ToString().Should().Contain("SlhDsa");
    }

    [Fact]
    public void Require_exits_zero_when_every_named_experimental_capability_is_supported()
    {
        CapabilityRecord record = Alpine.Record("pqc-doctor-experimental", [("SlhDsa", true), ("CompositeMLDsa", true)]);

        int exitCode = DoctorCli.Run(["--require", "SlhDsa,CompositeMLDsa"], record, _output, _error);

        exitCode.Should().Be(DoctorCli.Ok);
    }

    [Fact]
    public void Missing_SLH_DSA_on_Windows_is_blamed_on_CNG_not_on_the_build()
    {
        CapabilityRecord record = WindowsServer2025.Record("pqc-doctor-experimental",
            [("SlhDsa", false), ("CompositeMLDsa", true)]);

        record.Capabilities[0].Reason.Should().Contain("CNG provider does not implement SLH-DSA")
            .And.NotContain("November 2025");
    }
}
