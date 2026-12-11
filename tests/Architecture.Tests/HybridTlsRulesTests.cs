namespace Architecture.Tests;

/// <summary>
/// The hybrid TLS recipe is configuration, not code: its README promises no package, and the
/// key exchange is OpenSSL's, chosen by the recipe's OPENSSL_CONF profiles.
/// </summary>
public class HybridTlsRulesTests
{
    [Fact]
    public void The_hybrid_TLS_recipe_references_no_package()
    {
        System.Xml.Linq.XDocument.Load(Repo.Path("src", "HybridTls", "HybridTls.csproj"))
            .Descendants().Where(element => element.Name.LocalName == "PackageReference")
            .Should().BeEmpty("the README says the recipe takes no package");
    }
}
