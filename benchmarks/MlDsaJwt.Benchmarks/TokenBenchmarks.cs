using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace MlDsaJwt.Benchmarks;

/// <summary>
/// Issue and validate one token with the typical claims: ML-DSA-65 through the recipe, and ES256
/// through the same handler for comparison. The ES256 side also has provider caching off, as the
/// recipe does, so both pay the same per-call provider setup. The two *WithProviderCache cases
/// measure what the recipe gives up: IdentityModel's default, which keeps a clone of the key in a
/// process-wide cache (see the recipe's README).
/// </summary>
[MemoryDiagnoser]
public class TokenBenchmarks : IDisposable
{
    private static readonly CryptoProviderFactory NonCaching = new() { CacheSignatureProviders = false };
    private readonly MlDsaTokens tokens = new(Claims.Options);
    private readonly JsonWebTokenHandler handler = new();
    private MLDsa? mlDsa;
    private ECDsa? ecdsa;
    private ECDsaSecurityKey? es256Key;
    private string mlDsaToken = "";
    private string es256Token = "";
    private MlDsaSecurityKey? cachedKey;

    [GlobalSetup]
    public void Setup()
    {
        mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        es256Key = new ECDsaSecurityKey(ecdsa) { KeyId = "2026-12-a", CryptoProviderFactory = NonCaching };
        mlDsaToken = IssueMLDsa65();
        es256Token = IssueES256();
        cachedKey = new MlDsaSecurityKey(mlDsa) { KeyId = "2026-12-a" };
    }

    [Benchmark(Baseline = true)]
    public string IssueES256()
    {
        DateTime now = DateTime.UtcNow;
        return handler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Claims.Options.Issuer,
            Audience = Claims.Options.Audience,
            IssuedAt = now,
            NotBefore = now,
            Expires = now.AddMinutes(5),
            Claims = Claims.Typical.ToDictionary(),
            SigningCredentials = new SigningCredentials(es256Key, SecurityAlgorithms.EcdsaSha256),
        });
    }

    [Benchmark]
    public string IssueMLDsa65() => tokens.Issue(mlDsa!, "2026-12-a", Claims.Typical);

    [Benchmark]
    public string IssueMLDsa65WithProviderCache()
    {
        DateTime now = DateTime.UtcNow;
        return handler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Claims.Options.Issuer,
            Audience = Claims.Options.Audience,
            IssuedAt = now,
            NotBefore = now,
            Expires = now.AddMinutes(5),
            Claims = Claims.Typical.ToDictionary(),
            SigningCredentials = new SigningCredentials(cachedKey, SecurityAlgorithms.MlDsa65),
        });
    }

    [Benchmark]
    public async Task<bool> ValidateMLDsa65WithProviderCache() =>
        (await handler.ValidateTokenAsync(mlDsaToken, new TokenValidationParameters
        {
            ValidIssuer = Claims.Options.Issuer,
            ValidAudience = Claims.Options.Audience,
            IssuerSigningKey = cachedKey,
            ValidAlgorithms = [SecurityAlgorithms.MlDsa65],
        })).IsValid;

    [Benchmark]
    public async Task<bool> ValidateES256() =>
        (await handler.ValidateTokenAsync(es256Token, new TokenValidationParameters
        {
            ValidIssuer = Claims.Options.Issuer,
            ValidAudience = Claims.Options.Audience,
            IssuerSigningKey = es256Key,
            ValidAlgorithms = [SecurityAlgorithms.EcdsaSha256],
            CryptoProviderFactory = NonCaching,
        })).IsValid;

    [Benchmark]
    public async Task<bool> ValidateMLDsa65() => (await tokens.ValidateAsync(mlDsaToken, mlDsa!)).IsValid;

    [GlobalCleanup]
    public void Dispose()
    {
        cachedKey?.Dispose();
        mlDsa?.Dispose();
        ecdsa?.Dispose();
        GC.SuppressFinalize(this);
    }
}
