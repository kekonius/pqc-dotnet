namespace KeyWrapping.Tests;

/// <summary>
/// The fixed-input combiner vector. The crypto-agility recipe copies these literals into its
/// own tests (tests/CryptoAgility.Tests/Support/CombinerVector.cs), never referencing this file,
/// so each recipe stays liftable. The
/// inputs pin the input order and the <c>info</c> layout; the output bytes differ between the
/// two recipes by design, because the recipe name in <c>info</c> is domain separation.
/// </summary>
/// <remarks>
/// These are arbitrary fixed patterns, not keys or real curve points: the combiner is a pure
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
