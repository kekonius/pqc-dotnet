using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace Architecture.Tests;

/// <summary>
/// The experimental boundary (CLAUDE.md, invariant "Experimental creep"): SYSLIB5006 stays a compile
/// error everywhere except in a project that opts in inside its own project file, beside a comment
/// naming the members that need it.
/// </summary>
public class ExperimentalBoundaryTests
{
    // A new opt-in is added here on purpose, in review; the test below checks its README's "Experimental API" notice.
    private static readonly string[] ProjectsAllowedToOptIn =
        ["src/PqcDoctor.Experimental/PqcDoctor.Experimental.csproj"];

    private static readonly string[] MsBuildFilePatterns = ["*.csproj", "*.props", "*.targets"];

    private static readonly string[] AnalyzerConfigFiles = [".editorconfig", ".globalconfig"];

    private static readonly Regex Suppression =
        new(@"(#pragma\s+warning\s+disable|SuppressMessage)[^\n]*SYSLIB5006", RegexOptions.CultureInvariant);

    [Fact]
    public void Only_the_allowed_projects_opt_in_to_SYSLIB5006()
    {
        IEnumerable<string> optingIn = MsBuildFilePatterns
            .SelectMany(pattern => Repo.Files(Repo.Root, pattern))
            .Where(OptsIn)
            .Select(Repo.Relative);

        optingIn.Should().BeEquivalentTo(ProjectsAllowedToOptIn,
            "pqc-doctor, every stable recipe and Directory.Build.props build with SYSLIB5006 as an error");
    }

    [Fact]
    public void No_source_file_suppresses_SYSLIB5006()
    {
        // This file is skipped: its own pattern below would match itself.
        Repo.Files(Repo.Root, "*.cs")
            .Where(file => System.IO.Path.GetFileName(file) != $"{nameof(ExperimentalBoundaryTests)}.cs")
            .Where(file => Suppression.IsMatch(File.ReadAllText(file)))
            .Select(Repo.Relative)
            .Should().BeEmpty("the opt-in lives in a project file, never in a #pragma or SuppressMessage");
    }

    [Fact]
    public void No_editorconfig_lowers_SYSLIB5006()
    {
        AnalyzerConfigFiles
            .Select(name => Repo.Path(name))
            .Where(File.Exists)
            .Where(file => File.ReadAllText(file).Contains("SYSLIB5006", StringComparison.Ordinal))
            .Should().BeEmpty();
    }

    [Fact]
    public void The_experimental_probes_opt_in_beside_a_comment_naming_the_members()
    {
        XElement noWarn = XDocument.Load(Repo.Path("src", "PqcDoctor.Experimental", "PqcDoctor.Experimental.csproj"))
            .Descendants().Single(element => element.Name.LocalName == "NoWarn");

        string comment = noWarn.NodesBeforeSelf().OfType<XComment>().Last().Value;

        comment.Should().Contain("SlhDsa.IsSupported").And.Contain("CompositeMLDsa.IsSupported");
    }

    [Fact]
    public void Every_project_that_opts_in_has_a_README_with_an_Experimental_API_notice()
    {
        IEnumerable<string> withoutNotice = Repo.Files(Repo.Root, "*.csproj")
            .Where(OptsIn)
            .Where(project =>
            {
                string readme = System.IO.Path.Combine(System.IO.Path.GetDirectoryName(project)!, "README.md");
                return !File.Exists(readme) || !File.ReadAllText(readme).Contains("Experimental API", StringComparison.Ordinal);
            })
            .Select(Repo.Relative);

        withoutNotice.Should().BeEmpty("a project that opts in to SYSLIB5006 says so in a README beside it");
    }

    // Text inside an element (NoWarn, WarningsNotAsErrors and the like), not a comment that mentions it.
    private static bool OptsIn(string projectFile) =>
        XDocument.Load(projectFile).Descendants()
            .Where(element => !element.HasElements)
            .Any(element => element.Value.Contains("SYSLIB5006", StringComparison.Ordinal));
}
