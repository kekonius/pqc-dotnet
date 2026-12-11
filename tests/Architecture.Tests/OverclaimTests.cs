namespace Architecture.Tests;

/// <summary>
/// No overclaiming: no README, SECURITY.md or CONTRIBUTING.md calls the code production-ready,
/// audited, quantum-proof or FIPS-validated. This is the documents half of the "Overclaim"
/// invariant in docs/agents/invariants.md; code comments and benchmark figures are left to review.
/// A negation ("has not been audited") is caught too, on purpose: the repo's word is "unaudited".
/// </summary>
public class OverclaimTests
{
    [Theory]
    [InlineData("This recipe is production-ready.")]
    [InlineData("This recipe is production ready.")]
    [InlineData("The code has been audited.")]
    [InlineData("Hybrid TLS makes Kestrel quantum-proof.")]
    [InlineData("ML-KEM here is FIPS-validated.")]
    [InlineData("ML-KEM here is FIPS validated.")]
    [InlineData("PRODUCTION-READY")]
    [InlineData("The code has not been audited.")]
    public void Every_overclaim_is_caught(string paragraph)
    {
        ReadmeRules.Overclaims(paragraph).Should().ContainSingle();
    }

    [Theory]
    [InlineData("This code is educational and unaudited.")]
    [InlineData("ML-KEM is specified in FIPS 203.")]
    [InlineData("The recipe makes a system quantum-safe against harvest now, decrypt later.")]
    public void Plain_statements_are_not_overclaims(string paragraph)
    {
        ReadmeRules.Overclaims(paragraph).Should().BeEmpty();
    }

    [Fact]
    public void No_README_or_top_level_guide_overclaims()
    {
        var overclaims =
            from document in Repo.ClaimDocuments()
            from word in ReadmeRules.Overclaims(File.ReadAllText(document))
            select $"{Repo.Relative(document)}: {word}";

        overclaims.Should().BeEmpty("no README, SECURITY.md or CONTRIBUTING.md may call the code production-ready, audited, quantum-proof or FIPS-validated");
    }
}
