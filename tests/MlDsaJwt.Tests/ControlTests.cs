using System.Security.Cryptography;
using Microsoft.Extensions.Time.Testing;
using PlatformGate;

namespace MlDsaJwt.Tests;

/// <summary>
/// One test per control: each changes what that control checks and expects the token refused.
/// The refusal is asserted as IsValid false, not as an exception type: IdentityModel reports an
/// alg swap as a signature failure or a missing key depending on the kid
/// (docs/research/ml-dsa-jwt-snippet.md), and that is observed behaviour, not a contract.
/// </summary>
public sealed class ControlTests : IDisposable
{
    private readonly MlDsaTokens tokens = new(Tokens.Options);
    private readonly MLDsa key;
    private readonly string token;

    public ControlTests()
    {
        Pqc.RequireMLDsa();
        key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        token = tokens.Issue(key, "2026-12-a", new Dictionary<string, object> { ["sub"] = "user-7" });
    }

    public void Dispose() => key.Dispose();

    [Theory]
    [InlineData("ES256")]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-87")]
    [InlineData("HS256")]
    public async Task A_header_naming_another_alg_is_refused(string alg)
    {
        string swapped = Tokens.WithHeader(token, $$"""{"alg":"{{alg}}","kid":"2026-12-a","typ":"JWT"}""");

        (await tokens.ValidateAsync(swapped, key)).IsValid.Should().BeFalse();
    }

    [Fact]
    public async Task A_header_naming_alg_none_is_refused()
    {
        string unsigned = Tokens.WithHeader(token, """{"alg":"none","typ":"JWT"}""");

        (await tokens.ValidateAsync(unsigned, key)).IsValid.Should().BeFalse();
    }

    [Fact]
    public async Task An_unsigned_token_is_refused()
    {
        string[] parts = Tokens.WithHeader(token, """{"alg":"none","typ":"JWT"}""").Split('.');

        (await tokens.ValidateAsync($"{parts[0]}.{parts[1]}.", key)).IsValid.Should().BeFalse();
    }

    [Fact]
    public async Task A_token_with_one_signature_byte_flipped_is_refused()
    {
        (await tokens.ValidateAsync(Tokens.WithSignatureByteFlipped(token), key)).IsValid.Should().BeFalse();
    }

    [Fact]
    public async Task A_token_with_a_changed_claim_is_refused()
    {
        string payload = System.Text.Encoding.UTF8.GetString(
            Microsoft.IdentityModel.Tokens.Base64UrlEncoder.DecodeBytes(token.Split('.')[1]));

        string changed = Tokens.WithPayload(token, payload.Replace("user-7", "admin", StringComparison.Ordinal));

        (await tokens.ValidateAsync(changed, key)).IsValid.Should().BeFalse();
    }

    [Fact]
    public async Task A_token_signed_with_another_key_is_refused()
    {
        using MLDsa other = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);

        (await tokens.ValidateAsync(token, other)).IsValid.Should().BeFalse();
    }

    [Fact]
    public async Task A_token_from_another_issuer_is_refused()
    {
        string foreign = new MlDsaTokens(Tokens.Options with { Issuer = "https://other.example" }).Issue(key, "2026-12-a");

        (await tokens.ValidateAsync(foreign, key)).IsValid.Should().BeFalse();
    }

    [Fact]
    public async Task A_token_for_another_audience_is_refused()
    {
        string foreign = new MlDsaTokens(Tokens.Options with { Audience = "other-api" }).Issue(key, "2026-12-a");

        (await tokens.ValidateAsync(foreign, key)).IsValid.Should().BeFalse();
    }

    [Fact]
    public async Task An_expired_token_is_refused()
    {
        // Issued an hour ago: exp passed 55 minutes ago, well beyond the 5-minute clock skew.
        // IdentityModel validates against the system clock (its TimeProvider is internal), so
        // the issuer's clock is the one moved.
        var anHourAgo = new FakeTimeProvider(DateTimeOffset.UtcNow.AddHours(-1));
        string expired = new MlDsaTokens(Tokens.Options, anHourAgo).Issue(key, "2026-12-a");

        (await tokens.ValidateAsync(expired, key)).IsValid.Should().BeFalse();
    }

    [Fact]
    public async Task A_token_not_yet_valid_is_refused()
    {
        var inAnHour = new FakeTimeProvider(DateTimeOffset.UtcNow.AddHours(1));
        string early = new MlDsaTokens(Tokens.Options, inAnHour).Issue(key, "2026-12-a");

        (await tokens.ValidateAsync(early, key)).IsValid.Should().BeFalse();
    }

    [Fact]
    public async Task A_token_issued_within_the_clock_skew_is_accepted()
    {
        // The counterpart of the two above: a clock 2 minutes ahead is inside the 5-minute skew.
        var slightlyAhead = new FakeTimeProvider(DateTimeOffset.UtcNow.AddMinutes(2));
        string early = new MlDsaTokens(Tokens.Options, slightlyAhead).Issue(key, "2026-12-a");

        (await tokens.ValidateAsync(early, key)).IsValid.Should().BeTrue();
    }
}
