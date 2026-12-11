using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;
using PlatformGate;

namespace MlDsaJwt.Tests;

/// <summary>
/// The caller owns its MLDsa and decides how long the private key lives. By default IdentityModel
/// caches signature providers process-wide, keyed by the JWK thumbprint, and its ML-DSA provider
/// holds its own clone of the key, re-imported from the private seed (AsymmetricAdapter and
/// MlDsaAdapter.CloneMlDsa at 8.25.0). Disposing the caller's MLDsa would leave that clone alive.
/// </summary>
public class KeyLifetimeTests
{
    private readonly MlDsaTokens tokens = new(Tokens.Options);

    [Fact]
    public async Task A_key_imported_again_after_the_first_copy_was_disposed_still_issues_and_validates()
    {
        Pqc.RequireMLDsa();
        byte[] seed = new byte[MLDsaAlgorithm.MLDsa65.PrivateSeedSizeInBytes];
        try
        {
            using (MLDsa first = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65))
            {
                first.ExportMLDsaPrivateSeed(seed);
                string token = tokens.Issue(first, Tokens.KeyId);
                (await tokens.ValidateAsync(token, first)).IsValid.Should().BeTrue();
            }

            using MLDsa again = MLDsa.ImportMLDsaPrivateSeed(MLDsaAlgorithm.MLDsa65, seed);
            string second = tokens.Issue(again, Tokens.KeyId);
            var result = await tokens.ValidateAsync(second, again);

            result.IsValid.Should().BeTrue(result.Exception?.ToString());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task No_copy_of_the_key_stays_in_IdentityModels_provider_cache(bool signing)
    {
        Pqc.RequireMLDsa();
        using MLDsa key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        string token = tokens.Issue(key, Tokens.KeyId);
        (await tokens.ValidateAsync(token, key)).IsValid.Should().BeTrue();

        using var probe = new MlDsaSecurityKey(key) { KeyId = Tokens.KeyId };
        bool cached = CryptoProviderFactory.Default.CryptoProviderCache.TryGetSignatureProvider(
            probe, SecurityAlgorithms.MlDsa65, typeof(AsymmetricSignatureProvider).ToString(), signing, out _);

        cached.Should().BeFalse("a cached provider holds a clone of the key the caller cannot dispose");
    }

    [Fact]
    public void The_recipe_leaves_the_callers_key_usable()
    {
        Pqc.RequireMLDsa();
        using MLDsa key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);

        tokens.Issue(key, Tokens.KeyId);

        var act = () => key.SignData([1, 2, 3]);
        act.Should().NotThrow("the recipe borrows the MLDsa and never disposes it");
    }
}
