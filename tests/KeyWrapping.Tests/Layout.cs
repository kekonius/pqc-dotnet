namespace KeyWrapping.Tests;

/// <summary>
/// Offsets in a wrapped key's byte form (format version 1), written as literals from the format
/// table and FIPS 203, independently of the recipe: version 0, algorithm id 1, key id length 2,
/// key id 3, then the ephemeral point (65), KEM ciphertext (1088), nonce (12), encrypted data
/// key (32) and tag (16).
/// </summary>
internal static class Layout
{
    public const int KeyId = 3;

    /// <summary>The byte form's length less the key id.</summary>
    public const int FixedLength = 3 + 65 + 1088 + 12 + 32 + 16;

    public static int Ephemeral(int keyIdLength) => KeyId + keyIdLength;

    public static int KemCiphertext(int keyIdLength) => Ephemeral(keyIdLength) + 65;

    public static int Nonce(int keyIdLength) => KemCiphertext(keyIdLength) + 1088;

    public static int EncryptedDataKey(int keyIdLength) => Nonce(keyIdLength) + 12;

    public static int Tag(int keyIdLength) => EncryptedDataKey(keyIdLength) + 32;
}
