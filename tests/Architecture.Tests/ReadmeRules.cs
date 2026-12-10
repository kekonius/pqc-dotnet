using System.Text.RegularExpressions;

namespace Architecture.Tests;

/// <summary>
/// Claim traceability: a README paragraph that names an RFC, a CVE, a Windows KB or an IETF
/// draft must link to a Markdown findings file under docs/research/ by a repo-relative path.
/// Reads the repo only; it does not check that the link resolves or what the source says.
/// </summary>
internal static partial class ReadmeRules
{
    public static IReadOnlyList<string> UnsourcedParagraphs(string markdown)
    {
        string text = markdown.ReplaceLineEndings("\n");
        var references = ReferenceDefinition().Matches(text)
            .GroupBy(m => m.Groups["label"].Value.ToUpperInvariant())
            .ToDictionary(g => g.Key, g => g.First().Groups["target"].Value);

        return ParagraphSplit().Split(text)
            .Select(paragraph => paragraph.Trim())
            .Where(paragraph => Claim().IsMatch(paragraph) && !LinksToResearch(paragraph, references))
            .ToList();
    }

    private static bool LinksToResearch(string paragraph, Dictionary<string, string> references)
    {
        bool inline = InlineLink().Matches(paragraph).Any(m => IsResearch(m.Groups["target"].Value));
        bool referenced = ReferenceLink().Matches(paragraph).Any(m =>
        {
            // [text][label], or the collapsed form [label][] where the text is the label.
            string label = m.Groups["label"].Length > 0 ? m.Groups["label"].Value : m.Groups["text"].Value;
            return references.TryGetValue(label.ToUpperInvariant(), out string? target) && IsResearch(target);
        });
        return inline || referenced;
    }

    // A repo-relative link to a file in docs/research/: not an external URL, not the folder itself.
    private static bool IsResearch(string target) =>
        !target.Contains("://", StringComparison.Ordinal)
        && ResearchFile().IsMatch(target);

    [GeneratedRegex(@"(?:^|/)docs/research/[^/#?]+\.md(?:#.*)?$")]
    private static partial Regex ResearchFile();

    [GeneratedRegex(@"\n[ \t]*\n")]
    private static partial Regex ParagraphSplit();

    [GeneratedRegex(@"\bRFC ?\d{3,5}\b|\bCVE-\d{4}-\d{4,}\b|\bKB ?\d{6,8}\b|\bdraft-[a-z0-9]+(?:-[a-z0-9]+)+")]
    private static partial Regex Claim();

    [GeneratedRegex(@"\]\((?<target>[^)\s]+)[^)]*\)")]
    private static partial Regex InlineLink();

    [GeneratedRegex(@"\[(?<text>[^\]]+)\]\[(?<label>[^\]]*)\]")]
    private static partial Regex ReferenceLink();

    [GeneratedRegex(@"^ {0,3}\[(?<label>[^\]]+)\]:\s*(?<target>\S+)", RegexOptions.Multiline)]
    private static partial Regex ReferenceDefinition();
}
