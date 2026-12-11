using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace MlDsaJwt.Tests;

/// <summary>Builds the tampered tokens the control tests feed back to the validator.</summary>
internal static class Tokens
{
    public static readonly MlDsaTokenOptions Options = new("https://issuer.example", "api");

    public const string KeyId = "2026-12-a";

    /// <summary>The same token with its header replaced, the payload and signature kept.</summary>
    public static string WithHeader(string token, string headerJson) =>
        Replace(token, 0, Base64UrlEncoder.Encode(Encoding.UTF8.GetBytes(headerJson)));

    /// <summary>The same token with one byte of its signature flipped.</summary>
    public static string WithSignatureByteFlipped(string token)
    {
        byte[] signature = Base64UrlEncoder.DecodeBytes(token.Split('.')[2]);
        signature[100] ^= 1;
        return Replace(token, 2, Base64UrlEncoder.Encode(signature));
    }

    /// <summary>The same token with its payload replaced, the header and signature kept.</summary>
    public static string WithPayload(string token, string payloadJson) =>
        Replace(token, 1, Base64UrlEncoder.Encode(Encoding.UTF8.GetBytes(payloadJson)));

    private static string Replace(string token, int index, string segment)
    {
        string[] parts = token.Split('.');
        parts[index] = segment;
        return string.Join('.', parts);
    }
}
