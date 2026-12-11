using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace MlDsaJwt.Tests;

/// <summary>
/// MlDsaSecurityKey first ships in Microsoft.IdentityModel 8.19.0. A transitive reference (from
/// JwtBearer, say) can resolve an older one, so the version that actually loads is checked.
/// IdentityModel stamps each assembly with its package version (8.25.0 gives 8.25.0.0), so the
/// assembly version stands in for the package version.
/// </summary>
public class PackageVersionTests
{
    private static readonly Version Minimum = new(8, 19, 0);

    [Fact]
    public void The_resolved_IdentityModel_Tokens_is_at_least_8_19_0() =>
        typeof(MlDsaSecurityKey).Assembly.GetName().Version.Should().BeGreaterThanOrEqualTo(Minimum);

    [Fact]
    public void The_resolved_IdentityModel_JsonWebTokens_is_at_least_8_19_0() =>
        typeof(JsonWebTokenHandler).Assembly.GetName().Version.Should().BeGreaterThanOrEqualTo(Minimum);
}
