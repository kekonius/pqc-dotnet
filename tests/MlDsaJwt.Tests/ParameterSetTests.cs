using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;
using PlatformGate;

namespace MlDsaJwt.Tests;

/// <summary>The parameter set is configuration: it names the alg, and a key of another set is refused.</summary>
public class ParameterSetTests
{
    [Fact]
    public void Issuing_with_a_key_of_another_parameter_set_is_refused()
    {
        Pqc.RequireMLDsa();
        using MLDsa key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);

        var act = () => new MlDsaTokens(Tokens.Options).Issue(key, "k");

        act.Should().Throw<ArgumentException>().WithMessage("*ML-DSA-44*ML-DSA-65*");
    }

    [Fact]
    public async Task Validating_with_a_key_of_another_parameter_set_is_refused()
    {
        Pqc.RequireMLDsa();
        using MLDsa key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);

        var act = () => new MlDsaTokens(Tokens.Options).ValidateAsync("a.b.c", key);

        await act.Should().ThrowAsync<ArgumentException>().WithMessage("*ML-DSA-44*ML-DSA-65*");
    }

    [Fact]
    public async Task An_ML_DSA_65_validator_does_not_accept_an_ML_DSA_44_token()
    {
        // The downgrade: a token signed and labelled ML-DSA-44, offered with its own key. Two
        // layers refuse it: the parameter-set check on the key, and ValidAlgorithms pinned to the
        // configured alg. Each covers the other, so this test fails only when both are removed.
        Pqc.RequireMLDsa();
        using MLDsa weaker = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);
        string token = new MlDsaTokens(Tokens.Options with { Algorithm = MLDsaAlgorithm.MLDsa44 }).Issue(weaker, "k");

        bool accepted;
        try
        {
            accepted = (await new MlDsaTokens(Tokens.Options).ValidateAsync(token, weaker)).IsValid;
        }
        catch (ArgumentException)
        {
            accepted = false;
        }

        accepted.Should().BeFalse();
    }

    [Fact]
    public async Task ML_DSA_87_configured_issues_and_validates_ML_DSA_87()
    {
        Pqc.RequireMLDsa();
        var tokens = new MlDsaTokens(Tokens.Options with { Algorithm = MLDsaAlgorithm.MLDsa87 });
        using MLDsa key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);

        string token = tokens.Issue(key, "k");

        using JsonDocument header = JsonDocument.Parse(Base64UrlEncoder.Decode(token.Split('.')[0]));
        header.RootElement.GetProperty("alg").GetString().Should().Be("ML-DSA-87");
        (await tokens.ValidateAsync(token, key)).IsValid.Should().BeTrue();
    }

    [Fact]
    public void An_unknown_parameter_set_is_refused_at_construction()
    {
        var act = () => new MlDsaTokens(Tokens.Options with { Algorithm = null! });

        act.Should().Throw<ArgumentException>();
    }
}
