using System.Xml.Linq;

namespace Architecture.Tests;

internal static class ProjectRules
{
    /// <summary>Every project file under a directory that holds a ProjectReference, repo-relative.</summary>
    public static IEnumerable<string> ProjectsWithReferences(string directory) =>
        Repo.Files(directory, "*.csproj")
            .Where(project => ProjectReferencesIn(project).Count > 0)
            .Select(Repo.Relative);

    /// <summary>The Include of every ProjectReference item in an MSBuild project file.</summary>
    public static IReadOnlyList<string> ProjectReferencesIn(string projectPath) =>
        XDocument.Load(projectPath)
            .Descendants()
            .Where(element => element.Name.LocalName == "ProjectReference")
            .Select(element => (string?)element.Attribute("Include") ?? "")
            .ToList();
}
