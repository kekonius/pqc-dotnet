using System.Security.Cryptography;
using System.Text.Json;
using PlatformGate;

namespace KeyWrapping.Tests;

/// <summary>
/// ML-KEM-768 decapsulation, the deterministic direction the recipe's unwrap relies on, against
/// NIST ACVP cases (Vectors/SOURCE.md). Encapsulation is randomized and is covered by round trip.
/// </summary>
public class MLKemKnownAnswerTests
{
    public static TheoryData<int> Cases => new() { 86, 87 };

    [Theory]
    [MemberData(nameof(Cases))]
    public void MLKem768_decapsulation_matches_the_NIST_ACVP_case(int tcId)
    {
        Pqc.RequireMLKem();
        Vector vector = Load(tcId);
        using MLKem key = MLKem.ImportDecapsulationKey(MLKemAlgorithm.MLKem768, vector.DecapsulationKey);

        byte[] sharedSecret = new byte[32];
        key.Decapsulate(vector.Ciphertext, sharedSecret);

        sharedSecret.Should().Equal(vector.SharedSecret, $"ACVP tcId {tcId} ({vector.Reason})");
    }

    private static Vector Load(int tcId)
    {
        string path = Path.Combine(AppContext.BaseDirectory, "Vectors", "mlkem768-decapsulation.json");
        using JsonDocument document = JsonDocument.Parse(File.ReadAllText(path));
        JsonElement test = document.RootElement.GetProperty("tests").EnumerateArray()
            .Single(element => element.GetProperty("tcId").GetInt32() == tcId);
        return new Vector(
            test.GetProperty("reason").GetString()!,
            Convert.FromHexString(test.GetProperty("dk").GetString()!),
            Convert.FromHexString(test.GetProperty("c").GetString()!),
            Convert.FromHexString(test.GetProperty("k").GetString()!));
    }

    private sealed record Vector(string Reason, byte[] DecapsulationKey, byte[] Ciphertext, byte[] SharedSecret);
}
