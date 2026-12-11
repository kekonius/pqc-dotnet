namespace HybridTls.Tests;

// The profiles are the recipe's interface. Their group lists are written out in full, never
// built from DEFAULT: on OpenSSL 3.5.0 to 3.5.5 and 3.6.0 to 3.6.1 (CVE-2026-2673) such a list
// can select an unexpected group.
public class ProfileTests
{
    [Theory]
    [InlineData(Profile.Hybrid, "X25519MLKEM768:X25519")]
    [InlineData(Profile.PqcPinned, "X25519MLKEM768")]
    public void Each_profile_lists_its_groups_in_full_without_DEFAULT(string profile, string groups)
    {
        string[] groupsLines = File.ReadAllLines(Profile.PathOf(profile))
            .Select(line => line.Trim())
            .Where(line => line.StartsWith("Groups", StringComparison.Ordinal))
            .ToArray();

        groupsLines.Should().Equal($"Groups = {groups}");
    }
}
