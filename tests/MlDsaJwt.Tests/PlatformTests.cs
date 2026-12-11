namespace MlDsaJwt.Tests;

/// <summary>
/// On a host without ML-DSA the recipe refuses at once with its own message, before any key is
/// touched, instead of failing deep inside IdentityModel. MLDsa.IsSupported cannot be faked, so
/// these tests replace the capability seam; they run on every host.
/// </summary>
public class PlatformTests
{
    private sealed class NoMLDsa : IMlDsaPlatform
    {
        public bool IsMLDsaSupported => false;
    }

    private readonly MlDsaTokens tokens = new(Tokens.Options, time: null, new NoMLDsa());

    [Fact]
    public void Issuing_on_a_host_without_ML_DSA_is_refused_with_the_requirements()
    {
        var act = () => tokens.Issue(null!, "k");

        act.Should().Throw<PlatformNotSupportedException>().WithMessage("*OpenSSL 3.5*Windows*macOS*");
    }

    [Fact]
    public async Task Validating_on_a_host_without_ML_DSA_is_refused_with_the_requirements()
    {
        var act = () => tokens.ValidateAsync("a.b.c", null!);

        await act.Should().ThrowAsync<PlatformNotSupportedException>().WithMessage("*OpenSSL 3.5*Windows*macOS*");
    }
}
