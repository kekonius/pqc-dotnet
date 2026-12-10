namespace CryptoAgility;

/// <summary>
/// The algorithm id stored in every envelope: a fixed-width code, two bytes big-endian, naming
/// every algorithm and parameter set that produced the envelope. A reader never infers it from
/// a length.
/// </summary>
/// <remarks>
/// A new algorithm, parameter set, combiner layout or size is a new code, never a format change.
/// Codes are never reused. The README holds the table.
/// </remarks>
public enum AgilityAlgorithm : ushort
{
    /// <summary>
    /// Classical: ephemeral-static ECDH on P-256, HKDF-SHA-256, AES-256-GCM. Gives no protection
    /// against a future quantum computer; on an allow-list only while data still needs it.
    /// </summary>
    EcdhP256 = 0x0001,

    /// <summary>
    /// Hybrid, the default: ECDH P-256 and ML-KEM-768 through one HKDF-SHA-256 combiner,
    /// AES-256-GCM. Holds as long as either P-256 or ML-KEM-768 holds.
    /// </summary>
    EcdhP256MLKem768 = 0x0002,

    /// <summary>
    /// PQC-only, a separately named option: ML-KEM-768, HKDF-SHA-256, AES-256-GCM. Rests on
    /// ML-KEM-768 alone.
    /// </summary>
    MLKem768 = 0x0003,
}

internal static class AgilityAlgorithmText
{
    /// <summary>
    /// The id as bounded hex, <c>0x</c> and four digits (threat I7): an id read from an untrusted
    /// envelope can never put more than these six characters into a message.
    /// </summary>
    public static string Hex(AgilityAlgorithm id) => $"0x{(ushort)id:X4}";
}
