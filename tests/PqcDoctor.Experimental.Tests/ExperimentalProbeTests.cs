using PqcDoctor;
using PqcDoctor.Experimental;
using PqcDoctor.Tests;

namespace PqcDoctor.Experimental.Tests;

public sealed class ExperimentalProbeTests : IDisposable
{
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
        CapabilityRecord record = ExperimentalProbes.Record(Records.Alpine);

        record.Tool.Should().Be("pqc-doctor-experimental");
        record.Capabilities.Select(c => c.Name).Should().Equal("SlhDsa", "CompositeMLDsa");
    }

    [Fact]
    public void Require_exits_non_zero_when_a_named_experimental_capability_is_missing()
    {
        CapabilityRecord record = Records.WindowsServer2025.Record(ToolName.Experimental,
            [("SlhDsa", false), ("CompositeMLDsa", true)]);

        int exitCode = DoctorCli.Run(["--require", "SlhDsa,CompositeMLDsa"], record, _output, _error);

        exitCode.Should().Be(DoctorCli.MissingCapability);
        _error.ToString().Should().Contain("SlhDsa");
    }

    [Fact]
    public void Require_exits_zero_when_every_named_experimental_capability_is_supported()
    {
        CapabilityRecord record = Records.Alpine.Record(ToolName.Experimental, [("SlhDsa", true), ("CompositeMLDsa", true)]);

        int exitCode = DoctorCli.Run(["--require", "SlhDsa,CompositeMLDsa"], record, _output, _error);

        exitCode.Should().Be(DoctorCli.Ok);
    }

    [Fact]
    public void Missing_SLH_DSA_on_Windows_is_blamed_on_CNG_not_on_the_build()
    {
        CapabilityRecord record = Records.WindowsServer2025.Record(ToolName.Experimental,
            [("SlhDsa", false), ("CompositeMLDsa", true)]);

        record.Capabilities[0].Reason.Should().Contain("CNG provider does not implement SLH-DSA")
            .And.NotContain("November 2025");
    }

    [Fact]
    public void Missing_composite_ML_DSA_on_Windows_is_not_blamed_on_the_ML_KEM_and_ML_DSA_update()
    {
        CapabilityRecord record = Records.WindowsServer2025.Record(ToolName.Experimental,
            [("SlhDsa", true), ("CompositeMLDsa", false)]);

        record.Capabilities[1].Reason.Should().Contain("10.0.26100.7171").And.Contain("composite ML-DSA")
            .And.NotContain("KB5068861").And.NotContain("ML-KEM");
    }
}
