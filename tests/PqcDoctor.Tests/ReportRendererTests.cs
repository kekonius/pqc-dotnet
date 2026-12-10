using PqcDoctor;

namespace PqcDoctor.Tests;

public class ReportRendererTests
{
    [Fact]
    public void The_text_report_lists_the_host_and_every_capability()
    {
        string text = ReportRenderer.RenderText(Records.AlpineWithoutMLDsa());

        text.ReplaceLineEndings("\n").Should().Be(
            """
            pqc-doctor capability record

            OS:              Alpine Linux v3.24
            OS build:        6.8.0.1
            Crypto library:  OpenSSL 3.5.10

            MLKem            supported
            MLDsa            not supported

            """);
    }

    [Fact]
    public void An_unsupported_capability_is_named_as_not_supported()
    {
        string text = ReportRenderer.RenderText(Records.AlpineWithoutMLDsa());

        text.Should().MatchRegex(@"(?m)^MLDsa\s+not supported$");
    }
}
