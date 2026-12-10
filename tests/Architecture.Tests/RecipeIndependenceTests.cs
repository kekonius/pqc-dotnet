namespace Architecture.Tests;

public class RecipeIndependenceTests
{
    [Fact]
    public void A_recipe_project_that_references_another_project_is_caught()
    {
        string fixtures = Repo.Path("tests", "Architecture.Tests", "Fixtures");

        ProjectRules.ProjectsWithReferences(fixtures).Should()
            .Equal(["tests/Architecture.Tests/Fixtures/RecipeWithReference.csproj"],
                "the fixture with a ProjectReference is caught and the one with only a PackageReference is not");
    }

    [Fact]
    public void The_reference_found_is_the_one_the_project_names()
    {
        string fixture = Repo.Path("tests", "Architecture.Tests", "Fixtures", "RecipeWithReference.csproj");

        ProjectRules.ProjectReferencesIn(fixture).Should().Equal("../OtherRecipe/OtherRecipe.csproj");
    }

    [Fact]
    public void No_project_under_src_references_another_project()
    {
        ProjectRules.ProjectsWithReferences(Repo.Path("src")).Should()
            .BeEmpty("a recipe is lifted out whole, so it may reference no other project");
    }
}
