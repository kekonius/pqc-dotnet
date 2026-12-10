using System.Xml.Linq;

namespace Architecture.Tests;

internal static class ProjectRules
{
    /// <summary>The Include of every ProjectReference item in an MSBuild project file.</summary>
    public static IReadOnlyList<string> ProjectReferencesIn(string projectPath) =>
        XDocument.Load(projectPath)
            .Descendants()
            .Where(element => element.Name.LocalName == "ProjectReference")
            .Select(element => (string?)element.Attribute("Include") ?? "")
            .ToList();
}
