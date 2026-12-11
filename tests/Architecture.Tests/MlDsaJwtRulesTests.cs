using System.Xml.Linq;

namespace Architecture.Tests;

/// <summary>
/// The ML-DSA JWT recipe takes exactly the packages its README names: the JOSE library and the
/// pin that keeps its transitive BCL package patched. No logging package, no crypto package.
/// </summary>
public class MlDsaJwtRulesTests
{
    private static readonly string Project = Repo.Path("src", "MlDsaJwt", "MlDsaJwt.csproj");

    [Fact]
    public void MlDsaJwt_ReferencesNoLoggingPackage()
    {
        ProjectRules.LoggingPackagesIn(Project).Should()
            .BeEmpty("the JWT recipe logs nothing, so no token or key reaches a log through it");
    }

    [Fact]
    public void MlDsaJwt_ReferencesOnlyThePackagesItsReadmeNames()
    {
        XDocument.Load(Project)
            .Descendants().Where(element => element.Name.LocalName == "PackageReference")
            .Select(element => (string?)element.Attribute("Include"))
            .Should().BeEquivalentTo("Microsoft.IdentityModel.JsonWebTokens", "Microsoft.Bcl.Cryptography");
    }
}
