namespace Architecture.Tests;

/// <summary>
/// The top-level README is the index of the repo: it links every project under src/ and every
/// findings file under docs/research/, so a new recipe or research file cannot go unlisted.
/// </summary>
public class ReadmeIndexTests
{
    [Fact]
    public void A_project_the_README_does_not_link_is_caught()
    {
        string markdown = "- [Hybrid TLS](src/HybridTls/README.md)";

        ReadmeRules.Unlinked(markdown, ["HybridTls", "KeyWrapping"], name => $"src/{name}/README.md")
            .Should().Equal("KeyWrapping");
    }

    [Fact]
    public void A_name_that_only_appears_in_prose_is_not_a_link()
    {
        string markdown = "The research is in docs/research/p256-point-validation.md.";

        ReadmeRules.Unlinked(markdown, ["p256-point-validation.md"], name => $"docs/research/{name}")
            .Should().Equal("p256-point-validation.md");
    }

    [Fact]
    public void Every_linked_name_passes()
    {
        string markdown = "[a](docs/research/a.md) and [b](docs/research/b.md#findings)";

        ReadmeRules.Unlinked(markdown, ["a.md", "b.md"], name => $"docs/research/{name}").Should().BeEmpty();
    }

    [Fact]
    public void The_README_links_every_project_under_src()
    {
        var projects = Directory.GetDirectories(Repo.Path("src")).Select(Path.GetFileName).OfType<string>();

        ReadmeRules.Unlinked(TopLevelReadme(), projects, name => $"src/{name}/README.md")
            .Should().BeEmpty("every recipe and tool under src/ appears in the top-level README's index");
    }

    [Fact]
    public void The_README_links_every_findings_file_under_docs_research()
    {
        var findings = Directory.GetFiles(Repo.Path("docs", "research"), "*.md").Select(Path.GetFileName).OfType<string>();

        ReadmeRules.Unlinked(TopLevelReadme(), findings, name => $"docs/research/{name}")
            .Should().BeEmpty("every findings file under docs/research/ is linked from the top-level README");
    }

    private static string TopLevelReadme() => File.ReadAllText(Repo.Path("README.md"));
}
