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
            CVE-2026-2673:   not affected

            MLKem            supported
            MLDsa            not supported: OpenSSL 3.5.10 does not provide it

            """);
    }

    [Fact]
    public void OpenSSL_3_5_5_is_flagged_as_affected_by_CVE_2026_2673()
    {
        string text = ReportRenderer.RenderText(Records.NothingSupportedOn(Records.AlpineWithOpenSsl355));

        text.Should().MatchRegex(@"(?m)^Crypto library:\s+OpenSSL 3\.5\.5$")
            .And.MatchRegex(@"(?m)^CVE-2026-2673:\s+affected");
    }

    [Fact]
    public void The_CVE_line_says_not_applicable_where_the_crypto_library_is_not_OpenSSL()
    {
        string text = ReportRenderer.RenderText(Records.FullySupported());

        text.Should().MatchRegex(@"(?m)^CVE-2026-2673:\s+not applicable");
    }
}
