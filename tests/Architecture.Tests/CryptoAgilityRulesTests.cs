namespace Architecture.Tests;

/// <summary>
/// Key-wrapping R3, inherited by docs/security/agility-envelope.md: the crypto-agility recipe
/// logs nothing and takes no logging dependency, so no secret can reach a log through it.
/// </summary>
public class CryptoAgilityRulesTests
{
    [Fact]
    public void CryptoAgility_ReferencesNoLoggingPackage()
    {
        string project = Repo.Path("src", "CryptoAgility", "CryptoAgility.csproj");

        ProjectRules.LoggingPackagesIn(project).Should()
            .BeEmpty("the crypto-agility recipe logs nothing, so no secret reaches a log through it");
    }

    [Fact]
    public void CryptoAgility_ReferencesNoPackageAtAll()
    {
        // BCL only: every primitive comes from System.Security.Cryptography.
        System.Xml.Linq.XDocument.Load(Repo.Path("src", "CryptoAgility", "CryptoAgility.csproj"))
            .Descendants().Where(element => element.Name.LocalName == "PackageReference")
            .Should().BeEmpty();
    }
}
