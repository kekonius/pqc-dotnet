namespace Architecture.Tests;

public class PlatformGateLiftabilityTests
{
    [Fact]
    public void The_platform_gate_is_one_source_file()
    {
        var sources = Directory
            .EnumerateFiles(Repo.Path("tests", "PlatformGate"), "*.cs", SearchOption.AllDirectories)
            .Select(Repo.Relative)
            .Where(path => !path.Contains("/obj/", StringComparison.Ordinal) && !path.Contains("/bin/", StringComparison.Ordinal));

        sources.Should().Equal(["tests/PlatformGate/Pqc.cs"], "a reader copies the gate along with a recipe as one file");
    }

    [Fact]
    public void The_platform_gate_references_no_other_project()
    {
        ProjectRules.ProjectReferencesIn(Repo.Path("tests", "PlatformGate", "PlatformGate.csproj")).Should().BeEmpty();
    }
}
