using System.Security.Cryptography;

namespace MlDsaJwt;

/// <summary>
/// What a token says and how long it lives. The issuer and the validator share one set, so the
/// validator's checks come from its own configuration, never from the token.
/// </summary>
/// <param name="Issuer">The <c>iss</c> claim written, and the only one accepted.</param>
/// <param name="Audience">The <c>aud</c> claim written, and the only one accepted.</param>
public sealed record MlDsaTokenOptions(string Issuer, string Audience)
{
    /// <summary>
    /// The ML-DSA parameter set. It becomes the JOSE <c>alg</c> (RFC 9964), and the validator
    /// accepts that <c>alg</c> alone. A key of another parameter set is refused.
    /// </summary>
    public MLDsaAlgorithm Algorithm { get; init; } = MLDsaAlgorithm.MLDsa65;

    /// <summary>From <c>nbf</c> to <c>exp</c>.</summary>
    public TimeSpan Lifetime { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>How far the validator's clock may disagree with the issuer's. IdentityModel's default, stated.</summary>
    public TimeSpan ClockSkew { get; init; } = TimeSpan.FromMinutes(5);
}
