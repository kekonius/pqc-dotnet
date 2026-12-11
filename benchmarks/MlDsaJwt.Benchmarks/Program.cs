using System.Runtime.InteropServices;
using System.Security.Cryptography;
using BenchmarkDotNet.Running;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using MlDsaJwt;
using MlDsaJwt.Benchmarks;

if (!MLDsa.IsSupported)
{
    Console.Error.WriteLine($"ML-DSA is not supported on this host ({RuntimeInformation.OSDescription}); nothing to measure.");
    return 1;
}

// Sizes are deterministic for a given claim set: measure them once, before timing anything.
// Limits: docs/research/ml-dsa-jwt-recipe.md.
using (MLDsa mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65))
using (ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256))
{
    var es256Key = new ECDsaSecurityKey(ecdsa) { KeyId = Claims.KeyId };
    var tokens = new MlDsaTokens(Claims.Options);
    Console.WriteLine("| Algorithm | Claims | Token (bytes) | Signature segment (chars) | `Authorization: Bearer` line (bytes) |");
    Console.WriteLine("| --------- | ------ | ------------: | ------------------------: | -----------------------------------: |");
    foreach ((string name, IReadOnlyDictionary<string, object> claims) in new[] { ("none", Claims.None), ("typical", Claims.Typical) })
    {
        Row("ES256", name, Es256(es256Key, claims));
        Row("ML-DSA-65", name, tokens.Issue(mlDsa, Claims.KeyId, claims));
    }
}

BenchmarkSwitcher.FromAssembly(typeof(TokenBenchmarks).Assembly).Run(args);
return 0;

static void Row(string algorithm, string claims, string token) =>
    Console.WriteLine($"| {algorithm} | {claims} | {token.Length} | {token.Split('.')[2].Length} | {$"Authorization: Bearer {token}".Length} |");

static string Es256(ECDsaSecurityKey key, IReadOnlyDictionary<string, object> claims) =>
    new JsonWebTokenHandler().CreateToken(Claims.Descriptor(new SigningCredentials(key, SecurityAlgorithms.EcdsaSha256), claims));
