using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;
using PlatformGate;

namespace MlDsaJwt.Tests;

/// <summary>The example at the top of src/MlDsaJwt/README.md, kept compiling and correct.</summary>
public class ReadmeExampleTests
{
    [Fact]
    public async Task The_README_example_issues_and_validates()
    {
        Pqc.RequireMLDsa();

        // Issuer: sign with the private key (load it from your key store; generated here).
        using MLDsa signingKey = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        var tokens = new MlDsaTokens(new MlDsaTokenOptions("https://issuer.example", "api"));
        string jwt = tokens.Issue(signingKey, "2026-12-a", new Dictionary<string, object> { ["sub"] = "user-7" });

        // Validator: the public key is enough. ValidAlgorithms is pinned to ML-DSA-65 inside.
        byte[] published = signingKey.ExportMLDsaPublicKey();
        using MLDsa publicKey = MLDsa.ImportMLDsaPublicKey(MLDsaAlgorithm.MLDsa65, published);
        TokenValidationResult result = await tokens.ValidateAsync(jwt, publicKey);

        result.IsValid.Should().BeTrue();
        result.Claims["sub"].Should().Be("user-7");
    }
}
