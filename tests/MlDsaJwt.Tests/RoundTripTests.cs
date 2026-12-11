using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;
using PlatformGate;

namespace MlDsaJwt.Tests;

public class RoundTripTests
{
    private readonly MlDsaTokens tokens = new(Tokens.Options);

    [Fact]
    public async Task An_issued_token_validates_with_the_same_key()
    {
        Pqc.RequireMLDsa();
        using MLDsa key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);

        string token = tokens.Issue(key, Tokens.KeyId, new Dictionary<string, object> { ["sub"] = "user-7" });
        TokenValidationResult result = await tokens.ValidateAsync(token, key);

        result.IsValid.Should().BeTrue(result.Exception?.Message);
        result.Claims["sub"].Should().Be("user-7");
        result.Claims["iss"].Should().Be("https://issuer.example");
        result.Claims["aud"].Should().Be("api");
    }

    [Fact]
    public async Task A_token_validates_with_the_public_key_alone()
    {
        Pqc.RequireMLDsa();
        using MLDsa signer = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        using MLDsa verifier = MLDsa.ImportMLDsaPublicKey(MLDsaAlgorithm.MLDsa65, signer.ExportMLDsaPublicKey());

        string token = tokens.Issue(signer, Tokens.KeyId);

        (await tokens.ValidateAsync(token, verifier)).IsValid.Should().BeTrue();
    }

    [Fact]
    public void The_header_names_ML_DSA_65_and_the_key_id()
    {
        Pqc.RequireMLDsa();
        using MLDsa key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);

        string token = tokens.Issue(key, Tokens.KeyId);

        using JsonDocument header = JsonDocument.Parse(Base64UrlEncoder.Decode(token.Split('.')[0]));
        header.RootElement.GetProperty("alg").GetString().Should().Be("ML-DSA-65");
        header.RootElement.GetProperty("kid").GetString().Should().Be(Tokens.KeyId);
    }

    [Fact]
    public void The_signature_segment_is_4412_characters()
    {
        // FIPS 204 Table 2: an ML-DSA-65 signature is 3309 bytes; unpadded base64url makes it 4412.
        Pqc.RequireMLDsa();
        using MLDsa key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);

        string token = tokens.Issue(key, Tokens.KeyId);

        token.Split('.')[2].Should().HaveLength(4412);
    }
}
