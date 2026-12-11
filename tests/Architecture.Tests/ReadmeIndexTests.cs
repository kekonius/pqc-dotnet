namespace Architecture.Tests;

/// <summary>
/// The top-level README is the index of the repo: it links every project under src/ and every
/// findings file under docs/research/, so a new recipe or research file cannot go unlisted.
/// </summary>
public class ReadmeIndexTests
{
    private static readonly string Readme = File.ReadAllText(Repo.Path("README.md"));

    [Fact]
    public void The_README_links_every_project_under_src()
    {
        var unlisted = Directory.GetDirectories(Repo.Path("src"))
            .Select(Path.GetFileName)
            .Where(project => !Readme.Contains($"](src/{project}/", StringComparison.Ordinal))
            .ToList();

        unlisted.Should().BeEmpty("every recipe and tool under src/ appears in the top-level README's index");
    }

    [Fact]
    public void The_README_links_every_findings_file_under_docs_research()
    {
        var unlisted = Directory.GetFiles(Repo.Path("docs", "research"), "*.md")
            .Select(Path.GetFileName)
            .Where(file => !Readme.Contains($"](docs/research/{file})", StringComparison.Ordinal))
            .ToList();

        unlisted.Should().BeEmpty("every findings file under docs/research/ is linked from the top-level README");
    }
}
