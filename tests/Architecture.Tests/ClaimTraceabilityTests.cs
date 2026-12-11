namespace Architecture.Tests;

public class ClaimTraceabilityTests
{
    [Fact]
    public void A_paragraph_naming_an_RFC_without_a_research_link_is_caught()
    {
        string markdown = File.ReadAllText(Repo.Path("tests", "Architecture.Tests", "Fixtures", "unsourced-claim.md"));

        ReadmeRules.UnsourcedParagraphs(markdown).Should().ContainSingle().Which.Should().Contain("RFC 9964");
    }

    [Fact]
    public void A_paragraph_naming_an_RFC_with_a_research_link_passes()
    {
        string markdown = File.ReadAllText(Repo.Path("tests", "Architecture.Tests", "Fixtures", "sourced-claim.md"));

        ReadmeRules.UnsourcedParagraphs(markdown).Should().BeEmpty();
    }

    [Theory]
    [InlineData("OpenSSL 3.5.6 fixes CVE-2026-2673.")]
    [InlineData("Windows Server 2025 needs KB5099536.")]
    [InlineData("Windows Server 2025 needs KB 5099536.")]
    [InlineData("Composite signatures for JOSE are in draft-ietf-jose-pq-composite-sigs.")]
    [InlineData("The hybrid group is defined in RFC10024.")]
    public void Every_kind_of_claim_needs_a_source(string paragraph)
    {
        ReadmeRules.UnsourcedParagraphs(paragraph).Should().ContainSingle();
    }

    [Fact]
    public void A_link_outside_docs_research_is_not_a_source()
    {
        string paragraph = "See [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964).";

        ReadmeRules.UnsourcedParagraphs(paragraph).Should().ContainSingle();
    }

    [Theory]
    [InlineData("See [RFC 9964](https://example.com/docs/research/jose.md).")]
    [InlineData("See [RFC 9964](docs/research/).")]
    public void An_external_URL_or_the_bare_folder_is_not_a_source(string paragraph)
    {
        ReadmeRules.UnsourcedParagraphs(paragraph).Should().ContainSingle();
    }

    [Fact]
    public void A_reference_style_link_to_docs_research_is_a_source()
    {
        string markdown = """
            ML-DSA in JOSE is specified in [RFC 9964][jose].

            [jose]: docs/research/jose-ml-dsa.md
            """;

        ReadmeRules.UnsourcedParagraphs(markdown).Should().BeEmpty();
    }

    [Fact]
    public void A_paragraph_with_no_claim_needs_no_source()
    {
        ReadmeRules.UnsourcedParagraphs("Run the tests with PQC_REQUIRED=1.").Should().BeEmpty();
    }

    [Fact]
    public void The_claim_scan_covers_the_top_level_security_and_contributing_guides()
    {
        Repo.ClaimDocuments().Select(Repo.Relative).Should().Contain(["SECURITY.md", "CONTRIBUTING.md", "README.md"]);
    }

    [Fact]
    public void Every_README_and_top_level_guide_links_its_claims_to_docs_research()
    {
        var unsourced =
            from readme in Repo.ClaimDocuments()
            from paragraph in ReadmeRules.UnsourcedParagraphs(File.ReadAllText(readme))
            select $"{Repo.Relative(readme)}: {paragraph.Split('\n')[0]}";

        unsourced.Should().BeEmpty("every RFC, CVE, KB or draft a README, SECURITY.md or CONTRIBUTING.md names needs a primary source under docs/research/");
    }
}
