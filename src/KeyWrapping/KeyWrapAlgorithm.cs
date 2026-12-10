namespace KeyWrapping;

/// <summary>
/// The algorithm id stored in every wrapped key's header. It names every algorithm and size
/// that produced the wrapped key, so a reader never infers the algorithm from a length.
/// </summary>
/// <remarks>
/// A change to any algorithm, parameter set or size (the data key's 32 bytes included) is a
/// new id, never a format change. This recipe implements one id.
/// </remarks>
public enum KeyWrapAlgorithm : byte
{
    /// <summary>
    /// Ephemeral-static ECDH on P-256 and ML-KEM-768, combined through one HKDF-SHA-256 call;
    /// a 32-byte data key under AES-256-GCM with a 12-byte nonce and a 16-byte tag.
    /// </summary>
    EcdhP256MLKem768 = 1,
}
