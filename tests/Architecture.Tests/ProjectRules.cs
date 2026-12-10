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
        ItemsIn(projectPath, "ProjectReference");

    /// <summary>
    /// Every PackageReference in an MSBuild project file whose id names a logging library:
    /// Microsoft.Extensions.Logging, Serilog, NLog or log4net, and their sub-packages.
    /// </summary>
    public static IReadOnlyList<string> LoggingPackagesIn(string projectPath) =>
        ItemsIn(projectPath, "PackageReference")
            .Where(id => LoggingPackagePrefixes.Any(prefix =>
                id.Equals(prefix, StringComparison.OrdinalIgnoreCase)
                || id.StartsWith(prefix + ".", StringComparison.OrdinalIgnoreCase)))
            .ToList();

    private static readonly string[] LoggingPackagePrefixes =
        ["Microsoft.Extensions.Logging", "Serilog", "NLog", "log4net"];

    private static List<string> ItemsIn(string projectPath, string itemName) =>
        XDocument.Load(projectPath)
            .Descendants()
            .Where(element => element.Name.LocalName == itemName)
            .Select(element => (string?)element.Attribute("Include") ?? "")
            .ToList();
}
