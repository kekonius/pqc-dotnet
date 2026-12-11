using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;
using PlatformGate;

namespace MlDsaJwt.Tests;

/// <summary>
/// RFC 9964 Appendix A.1, the ML-DSA-65 JOSE example (Vectors/SOURCE.md). Signing is randomized,
/// so the deterministic directions are checked: seed to public key, verification of the RFC's
/// signature over its signing input with an empty context, and the JWK thumbprint that is its kid.
/// </summary>
public class KnownAnswerTests
{
    private static readonly Example Rfc = Example.Load();

    [Fact]
    public void The_all_zeros_seed_gives_the_RFC_public_key()
    {
        Pqc.RequireMLDsa();
        using MLDsa key = MLDsa.ImportMLDsaPrivateSeed(MLDsaAlgorithm.MLDsa65, Rfc.Seed);

        key.ExportMLDsaPublicKey().Should().Equal(Rfc.PublicKey);
    }

    [Fact]
    public void The_RFC_signature_verifies_over_the_JWS_signing_input_with_an_empty_context()
    {
        Pqc.RequireMLDsa();
        using MLDsa key = MLDsa.ImportMLDsaPublicKey(MLDsaAlgorithm.MLDsa65, Rfc.PublicKey);

        key.VerifyData(Rfc.SigningInput, Rfc.Signature, context: Array.Empty<byte>()).Should().BeTrue();
    }

    [Fact]
    public void The_RFC_signature_with_one_byte_flipped_does_not_verify()
    {
        Pqc.RequireMLDsa();
        using MLDsa key = MLDsa.ImportMLDsaPublicKey(MLDsaAlgorithm.MLDsa65, Rfc.PublicKey);
        byte[] tampered = (byte[])Rfc.Signature.Clone();
        tampered[100] ^= 1;

        key.VerifyData(Rfc.SigningInput, tampered, context: Array.Empty<byte>()).Should().BeFalse();
    }

    [Fact]
    public void The_JWS_parts_match_the_RFC_raw_values()
    {
        string[] parts = Rfc.Jws.Split('.');

        Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}").Should().Equal(Rfc.SigningInput);
        Base64UrlEncoder.DecodeBytes(parts[2]).Should().Equal(Rfc.Signature);
        Base64UrlEncoder.DecodeBytes(Rfc.Pub).Should().Equal(Rfc.PublicKey);
        Encoding.UTF8.GetString(Base64UrlEncoder.DecodeBytes(parts[0])).Should().Contain("\"alg\":\"ML-DSA-65\"");
    }

    [Fact]
    public void The_JWK_thumbprint_of_the_RFC_key_is_its_kid()
    {
        Pqc.RequireMLDsa();
        using MLDsa key = MLDsa.ImportMLDsaPublicKey(MLDsaAlgorithm.MLDsa65, Rfc.PublicKey);
        using var securityKey = new MlDsaSecurityKey(key);

        Base64UrlEncoder.Encode(securityKey.ComputeJwkThumbprint()).Should().Be(Rfc.Kid);
    }

    private sealed record Example(byte[] Seed, string Kid, string Pub, string Jws, byte[] SigningInput, byte[] Signature, byte[] PublicKey)
    {
        public static Example Load()
        {
            string path = Path.Combine(AppContext.BaseDirectory, "Vectors", "rfc9964-a1-ml-dsa-65.json");
            using JsonDocument document = JsonDocument.Parse(File.ReadAllText(path));
            JsonElement root = document.RootElement;
            JsonElement jwk = root.GetProperty("jwk");
            return new Example(
                Convert.FromHexString(root.GetProperty("priv").GetString()!),
                jwk.GetProperty("kid").GetString()!,
                jwk.GetProperty("pub").GetString()!,
                root.GetProperty("jws").GetString()!,
                Convert.FromHexString(root.GetProperty("raw_to_be_signed").GetString()!),
                Convert.FromHexString(root.GetProperty("raw_signature").GetString()!),
                Convert.FromHexString(root.GetProperty("raw_public_key").GetString()!));
        }
    }
}
