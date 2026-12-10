namespace Architecture.Tests;

public class RecipeIndependenceTests
{
    [Fact]
    public void A_recipe_project_that_references_another_project_is_caught()
    {
        string fixture = Repo.Path("tests", "Architecture.Tests", "Fixtures", "RecipeWithReference.csproj");

        ProjectRules.ProjectReferencesIn(fixture).Should().Equal("../OtherRecipe/OtherRecipe.csproj");
    }

    [Fact]
    public void A_package_reference_is_not_a_project_reference()
    {
        string fixture = Repo.Path("tests", "Architecture.Tests", "Fixtures", "StandaloneRecipe.csproj");

        ProjectRules.ProjectReferencesIn(fixture).Should().BeEmpty();
    }

    [Fact]
    public void No_project_under_src_references_another_project()
    {
        var offenders = Directory
            .EnumerateFiles(Repo.Path("src"), "*.csproj", SearchOption.AllDirectories)
            .Where(project => ProjectRules.ProjectReferencesIn(project).Count > 0)
            .Select(Repo.Relative);

        offenders.Should().BeEmpty("a recipe is lifted out whole, so it may reference no other project");
    }
}
