namespace Architecture.Tests;

/// <summary>
/// R3 in docs/security/key-wrapping.md: the key-wrapping recipe logs nothing and takes no
/// logging dependency, so no secret can reach a log through it.
/// </summary>
public class KeyWrappingRulesTests
{
    [Fact]
    public void A_project_with_a_logging_package_is_caught()
    {
        string fixture = Repo.Path("tests", "Architecture.Tests", "Fixtures", "RecipeWithLogging.csproj");

        ProjectRules.LoggingPackagesIn(fixture).Should().Equal("Microsoft.Extensions.Logging.Abstractions");
    }

    [Fact]
    public void A_project_with_an_unrelated_package_passes()
    {
        string fixture = Repo.Path("tests", "Architecture.Tests", "Fixtures", "StandaloneRecipe.csproj");

        ProjectRules.LoggingPackagesIn(fixture).Should().BeEmpty();
    }

    [Fact]
    public void KeyWrapping_ReferencesNoLoggingPackage()
    {
        string project = Repo.Path("src", "KeyWrapping", "KeyWrapping.csproj");

        ProjectRules.LoggingPackagesIn(project).Should()
            .BeEmpty("the key-wrapping recipe logs nothing, so no secret reaches a log through it (R3)");
    }
}
