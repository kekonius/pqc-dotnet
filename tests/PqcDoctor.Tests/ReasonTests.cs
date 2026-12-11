using PqcDoctor;

namespace PqcDoctor.Tests;

public class ReasonTests
{
    [Fact]
    public void OpenSSL_older_than_3_5_is_named_as_the_reason()
    {
        CapabilityRecord record = Records.NothingSupportedOn(Records.UbuntuWithOpenSsl30);

        string reason = ReasonFor(record, "MLKem");

        reason.Should().Contain("OpenSSL 3.0.13").And.Contain("3.5");
        ReportRenderer.RenderText(record).Should().Contain($"MLKem            not supported: {reason}");
    }

    [Fact]
    public void A_Windows_build_too_old_is_named_as_the_reason()
    {
        CapabilityRecord record = Records.NothingSupportedOn(Records.OldWindows);

        string reason = ReasonFor(record, "MLDsa");

        reason.Should().Contain("10.0.22631.4317").And.Contain("Windows 11 24H2").And.Contain("Windows Server 2025");
        ReportRenderer.RenderText(record).Should().Contain($"MLDsa            not supported: {reason}");
    }

    [Fact]
    public void MacOS_is_named_as_the_reason()
    {
        CapabilityRecord record = Records.NothingSupportedOn(Records.MacOS);

        string reason = ReasonFor(record, "MLKem");

        reason.Should().Contain("macOS").And.Contain("Linux container");
        ReportRenderer.RenderText(record).Should().Contain($"MLKem            not supported: {reason}");
    }

    [Fact]
    public void A_supported_capability_carries_no_reason()
    {
        Records.AlpineWithoutMLDsa().Capabilities.Single(c => c.Name == "MLKem").Reason.Should().BeNull();
    }

    [Fact]
    public void An_unsupported_capability_cannot_be_recorded_without_a_reason()
    {
        Action withoutReason = () => _ = new Capability("MLKem", IsSupported: false, Reason: " ");

        withoutReason.Should().Throw<ArgumentException>();
    }

    private static string ReasonFor(CapabilityRecord record, string name)
    {
        string? reason = record.Capabilities.Single(c => c.Name == name).Reason;
        reason.Should().NotBeNullOrWhiteSpace();
        return reason!;
    }
}
