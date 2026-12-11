using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace MlDsaJwt.Tests;

/// <summary>Builds the tampered tokens the control tests feed back to the validator.</summary>
internal static class Tokens
{
    public static readonly MlDsaTokenOptions Options = new("https://issuer.example", "api");

    /// <summary>The same token with its header replaced, the payload and signature kept.</summary>
    public static string WithHeader(string token, string headerJson)
    {
        string[] parts = token.Split('.');
        return $"{Base64UrlEncoder.Encode(Encoding.UTF8.GetBytes(headerJson))}.{parts[1]}.{parts[2]}";
    }

    /// <summary>The same token with one byte of its signature flipped.</summary>
    public static string WithSignatureByteFlipped(string token)
    {
        string[] parts = token.Split('.');
        byte[] signature = Base64UrlEncoder.DecodeBytes(parts[2]);
        signature[100] ^= 1;
        return $"{parts[0]}.{parts[1]}.{Base64UrlEncoder.Encode(signature)}";
    }

    /// <summary>The same token with its payload replaced, the header and signature kept.</summary>
    public static string WithPayload(string token, string payloadJson)
    {
        string[] parts = token.Split('.');
        return $"{parts[0]}.{Base64UrlEncoder.Encode(Encoding.UTF8.GetBytes(payloadJson))}.{parts[2]}";
    }
}
