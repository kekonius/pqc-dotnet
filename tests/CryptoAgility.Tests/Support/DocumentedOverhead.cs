using System.Text.RegularExpressions;

namespace CryptoAgility.Tests;

/// <summary>
/// Each member's fixed envelope overhead, read from the "Envelope overhead" table in
/// src/CryptoAgility/README.md: the table hosts size their columns from (D4).
/// </summary>
internal static partial class DocumentedOverhead
{
    private static readonly Lazy<Dictionary<ushort, int>> Table = new(Read);

    public static int For(AgilityAlgorithm id) =>
        Table.Value.TryGetValue((ushort)id, out int overhead)
            ? overhead
            : throw new InvalidOperationException($"The README's overhead table has no row for 0x{(ushort)id:X4}.");

    private static Dictionary<ushort, int> Read()
    {
        string readme = File.ReadAllText(Path.Combine(RepoRoot(), "src", "CryptoAgility", "README.md")).ReplaceLineEndings("\n");
        int start = readme.IndexOf("### Envelope overhead", StringComparison.Ordinal);
        int end = readme.IndexOf("\n## ", start, StringComparison.Ordinal);
        return Row().Matches(readme[start..end]).ToDictionary(
            match => Convert.ToUInt16(match.Groups["code"].Value, 16),
            match => int.Parse(match.Groups["overhead"].Value, System.Globalization.CultureInfo.InvariantCulture));
    }

    internal static string RepoRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            if (File.Exists(Path.Combine(dir.FullName, "pqc-dotnet.slnx")))
            {
                return dir.FullName;
            }
        }

        throw new InvalidOperationException("pqc-dotnet.slnx not found above the test binaries.");
    }

    // | `0x0002` | Hybrid | 1153 | 1189 |
    [GeneratedRegex(@"^\| `0x(?<code>[0-9A-F]{4})` \|[^\n]*\| (?<overhead>\d+) \|$", RegexOptions.Multiline)]
    private static partial Regex Row();
}
