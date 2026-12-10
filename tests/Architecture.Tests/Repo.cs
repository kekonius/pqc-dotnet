namespace Architecture.Tests;

/// <summary>Locates files in the repository checkout the tests run from.</summary>
internal static class Repo
{
    public static string Root { get; } = FindRoot();

    public static string Path(params string[] parts) => System.IO.Path.Combine([Root, .. parts]);

    public static string Relative(string path) =>
        System.IO.Path.GetRelativePath(Root, path).Replace('\\', '/');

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
