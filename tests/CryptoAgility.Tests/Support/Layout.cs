namespace CryptoAgility.Tests;

/// <summary>
/// Field offsets in an envelope, written out independently of the recipe from the README's byte
/// form: version (1) ‖ id (2) ‖ key id length (1) ‖ key id ‖ payload length (4) ‖ member header
/// ‖ nonce (12) ‖ ciphertext ‖ tag (16).
/// </summary>
internal static class Layout
{
    public const int Version = 0;
    public const int AlgorithmId = 1;
    public const int KeyIdLength = 3;
    public const int KeyId = 4;

    public static int PayloadLength(int keyIdLength) => KeyId + keyIdLength;

    public static int MemberHeader(int keyIdLength) => PayloadLength(keyIdLength) + 4;

    /// <summary>The member header's size, from the README's table.</summary>
    public static int MemberHeaderSize(AgilityAlgorithm id) => id switch
    {
        AgilityAlgorithm.EcdhP256 => 65,
        AgilityAlgorithm.EcdhP256MLKem768 => 65 + 1088,
        AgilityAlgorithm.MLKem768 => 1088,
        _ => throw new ArgumentOutOfRangeException(nameof(id)),
    };

    public static int Nonce(AgilityAlgorithm id, int keyIdLength) => MemberHeader(keyIdLength) + MemberHeaderSize(id);

    public static int Ciphertext(AgilityAlgorithm id, int keyIdLength) => Nonce(id, keyIdLength) + 12;

    /// <summary>Whether the member header starts with an ephemeral P-256 point.</summary>
    public static bool HasEphemeralPoint(AgilityAlgorithm id) => id is AgilityAlgorithm.EcdhP256 or AgilityAlgorithm.EcdhP256MLKem768;
}
