using System.Security.Cryptography;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace MlDsaJwt;

/// <summary>
/// Issues and validates JWTs signed with ML-DSA (pure ML-DSA, empty context, RFC 9964), through
/// Microsoft.IdentityModel's <see cref="JsonWebTokenHandler"/> and <see cref="MlDsaSecurityKey"/>.
/// </summary>
/// <remarks>
/// The caller owns every <see cref="MLDsa"/> it passes in: the recipe never disposes one.
/// </remarks>
public sealed class MlDsaTokens
{
    private readonly MlDsaTokenOptions options;
    private readonly TimeProvider time;
    private readonly string alg;
    private readonly IMlDsaPlatform platform;
    private readonly JsonWebTokenHandler handler = new();

    // IdentityModel caches signature providers process-wide by default, and its ML-DSA provider
    // holds its own clone of the key, re-imported from the private seed. A cached provider would
    // keep a copy of the private key alive after the caller disposes its MLDsa. With caching off,
    // each provider (and its clone) is disposed when the call that created it releases it.
    private static readonly CryptoProviderFactory NonCaching = new() { CacheSignatureProviders = false };

    /// <param name="options">Issuer, audience, parameter set and lifetimes.</param>
    /// <param name="time">The clock for <c>iat</c>, <c>nbf</c> and <c>exp</c> at issuance. Validation uses the system clock (see the README).</param>
    public MlDsaTokens(MlDsaTokenOptions options, TimeProvider? time = null)
        : this(options, time, SystemMlDsaPlatform.Instance)
    {
    }

    internal MlDsaTokens(MlDsaTokenOptions options, TimeProvider? time, IMlDsaPlatform platform)
    {
        ArgumentNullException.ThrowIfNull(options);
        this.options = options;
        this.time = time ?? TimeProvider.System;
        this.platform = platform;
        alg = JoseName(options.Algorithm);
    }

    /// <summary>Signs a compact JWT with <paramref name="signingKey"/>, naming <paramref name="keyId"/> in its header.</summary>
    /// <param name="claims">Extra claims. <c>iss</c>, <c>aud</c>, <c>iat</c>, <c>nbf</c> and <c>exp</c> come from the options and the clock.</param>
    public string Issue(MLDsa signingKey, string keyId, IReadOnlyDictionary<string, object>? claims = null)
    {
        RequireMLDsa();
        ArgumentException.ThrowIfNullOrEmpty(keyId);
        RequireConfiguredParameterSet(signingKey);
        // The key is disposable but borrows signingKey: disposing it leaves the caller's MLDsa alone.
        using var key = new MlDsaSecurityKey(signingKey) { KeyId = keyId, CryptoProviderFactory = NonCaching };

        DateTime now = time.GetUtcNow().UtcDateTime;
        return handler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = options.Issuer,
            Audience = options.Audience,
            IssuedAt = now,
            NotBefore = now,
            Expires = now + options.Lifetime,
            Claims = claims?.ToDictionary(),
            SigningCredentials = new SigningCredentials(key, alg),
        });
    }

    /// <summary>
    /// Validates <paramref name="token"/> against <paramref name="verificationKey"/> (a public key
    /// is enough). A refused token comes back with <see cref="TokenValidationResult.IsValid"/> false.
    /// </summary>
    public async Task<TokenValidationResult> ValidateAsync(string token, MLDsa verificationKey)
    {
        RequireMLDsa();
        RequireConfiguredParameterSet(verificationKey);
        using var key = new MlDsaSecurityKey(verificationKey);
        return await handler.ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidIssuer = options.Issuer,
            ValidAudience = options.Audience,
            IssuerSigningKey = key,
            // The verifier's own alg, never the token's: a header naming another alg is refused.
            ValidAlgorithms = [alg],
            ClockSkew = options.ClockSkew,
            CryptoProviderFactory = NonCaching,
        }).ConfigureAwait(false);
    }

    // The JOSE alg for each parameter set, RFC 9964 Section 8.1.1.
    private static string JoseName(MLDsaAlgorithm? algorithm) =>
        algorithm == MLDsaAlgorithm.MLDsa44 ? SecurityAlgorithms.MlDsa44
        : algorithm == MLDsaAlgorithm.MLDsa65 ? SecurityAlgorithms.MlDsa65
        : algorithm == MLDsaAlgorithm.MLDsa87 ? SecurityAlgorithms.MlDsa87
        : throw new ArgumentException($"No JOSE algorithm for ML-DSA parameter set '{algorithm?.Name}'.", nameof(algorithm));

    private void RequireMLDsa()
    {
        if (!platform.IsMLDsaSupported)
        {
            throw new PlatformNotSupportedException(
                "ML-DSA is not supported by this host's crypto library. It needs OpenSSL 3.5 or newer on Linux, " +
                "or Windows 11 24H2 / Windows Server 2025 patched to November 2025 or later; .NET 10 has none on macOS. " +
                "Run pqc-doctor to see what this host supports.");
        }
    }

    private void RequireConfiguredParameterSet(MLDsa key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Algorithm != options.Algorithm)
        {
            throw new ArgumentException(
                $"The key is {key.Algorithm.Name}, but these tokens are configured for {options.Algorithm.Name}.",
                nameof(key));
        }
    }
}
