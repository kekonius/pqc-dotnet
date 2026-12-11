namespace Architecture.Tests;

/// <summary>Locates files in the repository checkout the tests run from.</summary>
internal static class Repo
{
    public static string Root { get; } = FindRoot();

    public static string Path(params string[] parts) => System.IO.Path.Combine([Root, .. parts]);

    public static string Relative(string path) =>
        System.IO.Path.GetRelativePath(Root, path).Replace('\\', '/');

    /// <summary>Every README.md in the checkout, outside build output and dot-folders.</summary>
    public static IEnumerable<string> Readmes() => Files(Root, "README.md");

    /// <summary>The documents the claim scan reads: every README.md, plus the top-level guides that exist.</summary>
    public static IEnumerable<string> ClaimDocuments() =>
        Readmes().Concat(TopLevelGuides.Select(name => Path(name)).Where(File.Exists));

    private static readonly string[] TopLevelGuides = ["SECURITY.md", "CONTRIBUTING.md"];

    /// <summary>Files under a directory that match a pattern, outside build output and dot-folders.</summary>
    public static IEnumerable<string> Files(string directory, string pattern) =>
        Directory
            .EnumerateFiles(directory, pattern, SearchOption.AllDirectories)
            .Where(path => !Relative(path).Split('/').Any(IsExcluded));

    private static bool IsExcluded(string segment) =>
        segment is "bin" or "obj" or "node_modules" || segment.StartsWith('.');

    private static string FindRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            if (File.Exists(System.IO.Path.Combine(dir.FullName, "pqc-dotnet.slnx")))
            {
                return dir.FullName;
            }
        }

        throw new InvalidOperationException("pqc-dotnet.slnx not found above the test binaries.");
    }
}
