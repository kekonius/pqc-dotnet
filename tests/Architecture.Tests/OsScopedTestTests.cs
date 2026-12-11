namespace Architecture.Tests;

public class OsScopedTestTests
{
    // ADR-0006: an OS-scoped skip survives PQC_REQUIRED=1, so each caller is a reviewed exception.
    // A new caller joins this list in the same diff, where review can see it.
    private static readonly string[] AllowedCallers = ["tests/HybridTls.Tests/PinnedProfileTests.cs"];

    [Fact]
    public void Only_the_reviewed_OS_scoped_tests_call_OnlyOnLinux()
    {
        var callers = Repo.Files(Repo.Path("tests"), "*.cs")
            .Where(file => !Repo.Relative(file).StartsWith("tests/PlatformGate/", StringComparison.Ordinal))
            .Where(file => !Repo.Relative(file).StartsWith("tests/Architecture.Tests/", StringComparison.Ordinal))
            .Where(file => File.ReadAllText(file).Contains("Pqc.OnlyOnLinux(", StringComparison.Ordinal))
            .Select(Repo.Relative)
            .Order(StringComparer.Ordinal);

        callers.Should().Equal(AllowedCallers, "an OS-scoped skip is an ADR-0006 exception, not a way round PQC_REQUIRED=1");
    }
}
