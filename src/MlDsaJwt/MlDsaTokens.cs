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
    private readonly JsonWebTokenHandler handler = new();

    /// <param name="options">Issuer, audience, parameter set and lifetimes.</param>
    /// <param name="time">The clock for <c>iat</c>, <c>nbf</c> and <c>exp</c> at issuance. Validation uses the system clock (see the README).</param>
    public MlDsaTokens(MlDsaTokenOptions options, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        this.options = options;
        this.time = time ?? TimeProvider.System;
    }

    /// <summary>Signs a compact JWT with <paramref name="signingKey"/>, naming <paramref name="keyId"/> in its header.</summary>
    /// <param name="claims">Extra claims. <c>iss</c>, <c>aud</c>, <c>iat</c>, <c>nbf</c> and <c>exp</c> come from the options and the clock.</param>
    public string Issue(MLDsa signingKey, string keyId, IReadOnlyDictionary<string, object>? claims = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(keyId);
        // The key is disposable but borrows signingKey: disposing it leaves the caller's MLDsa alone.
        using var key = new MlDsaSecurityKey(signingKey) { KeyId = keyId };

        DateTime now = time.GetUtcNow().UtcDateTime;
        return handler.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = options.Issuer,
            Audience = options.Audience,
            IssuedAt = now,
            NotBefore = now,
            Expires = now + options.Lifetime,
            Claims = claims?.ToDictionary(),
            SigningCredentials = new SigningCredentials(key, SecurityAlgorithms.MlDsa65),
        });
    }

    /// <summary>
    /// Validates <paramref name="token"/> against <paramref name="verificationKey"/> (a public key
    /// is enough). A refused token comes back with <see cref="TokenValidationResult.IsValid"/> false.
    /// </summary>
    public async Task<TokenValidationResult> ValidateAsync(string token, MLDsa verificationKey)
    {
        using var key = new MlDsaSecurityKey(verificationKey);
        return await handler.ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidIssuer = options.Issuer,
            ValidAudience = options.Audience,
            IssuerSigningKey = key,
            ValidAlgorithms = [SecurityAlgorithms.MlDsa65],
            ClockSkew = options.ClockSkew,
        }).ConfigureAwait(false);
    }
}
