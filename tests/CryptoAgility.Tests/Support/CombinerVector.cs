namespace CryptoAgility.Tests;

/// <summary>
/// The fixed-input combiner vector, copied literal for literal from the key-wrapping recipe's
/// <c>tests/KeyWrapping.Tests/CombinerVector.cs</c> (#14), never referenced, so each recipe
/// stays liftable. The inputs pin the input order and the <c>info</c> layout of both recipes;
/// the output bytes differ between them by design, because the recipe name in <c>info</c> is
/// domain separation. Do not remove the name to make the outputs match.
/// </summary>
/// <remarks>
/// These are arbitrary fixed patterns, not keys or real curve points: a combiner is a pure
/// function of its bytes and does no validation of its own.
/// </remarks>
internal static class CombinerVector
{
    /// <summary>32 bytes: 0x00, 0x01, ..., 0x1F.</summary>
    public static byte[] EcdhSecret => Pattern(32, i => i);

    /// <summary>32 bytes: 0x20, 0x21, ..., 0x3F.</summary>
    public static byte[] MLKemSecret => Pattern(32, i => 0x20 + i);

    /// <summary>65 bytes: 0x04 then 0x40, 0x41, ..., 0x7F.</summary>
    public static byte[] EphemeralPublicKey => [0x04, .. Pattern(64, i => 0x40 + i)];

    /// <summary>65 bytes: 0x04 then 0x80, 0x81, ..., 0xBF.</summary>
    public static byte[] RecipientPublicKey => [0x04, .. Pattern(64, i => 0x80 + i)];

    /// <summary>1088 bytes: byte i is (7 * i + 3) mod 256.</summary>
    public static byte[] KemCiphertext => Pattern(1088, i => (7 * i) + 3);

    private static byte[] Pattern(int length, Func<int, int> at) =>
        Enumerable.Range(0, length).Select(i => (byte)(at(i) & 0xFF)).ToArray();
}
