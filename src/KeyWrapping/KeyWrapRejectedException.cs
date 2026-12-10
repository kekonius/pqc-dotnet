using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;

namespace KeyWrapping;

/// <summary>Why a wrap or an unwrap was refused before any key agreement ran.</summary>
public enum KeyWrapRejection
{
    /// <summary>The wrapped key's format version is not one this recipe reads.</summary>
    UnknownFormatVersion,

    /// <summary>The wrapped key's algorithm id is not on this reader's allow-list.</summary>
    AlgorithmNotAllowed,

    /// <summary>The wrapped key names a different key id from the recipient key given.</summary>
    KeyIdMismatch,

    /// <summary>The wrapped-key bytes have the wrong length: truncated, a lying length, or trailing bytes.</summary>
    Malformed,

    /// <summary>The ephemeral P-256 public key in the header is not an uncompressed point on the curve.</summary>
    InvalidEphemeralPoint,

    /// <summary>A recipient public key given to wrap is malformed: a P-256 point not on the curve, or an ML-KEM-768 encapsulation key that fails import.</summary>
    InvalidRecipientPublicKey,
}

/// <summary>
/// A wrap or an unwrap refused on public data, before any key agreement ran. Each reason is
/// distinct: the caller or an attacker already knows or controls the data it describes.
/// </summary>
/// <remarks>
/// Every failure after key agreement starts throws a plain <see cref="CryptographicException"/>
/// with one fixed message instead (<see cref="KeyWrap.UnwrapFailedMessage"/>), so that no
/// failure there can be told apart from another. The message carries public data only.
/// </remarks>
[SuppressMessage(
    "Design",
    "CA1032:Implement standard exception constructors",
    Justification = "Only the recipe raises it, and always with a reason: a public constructor could build one whose Reason is false.")]
public sealed class KeyWrapRejectedException : CryptographicException
{
    internal KeyWrapRejectedException(KeyWrapRejection reason, string detail)
        : base($"Key wrapping refused ({reason}): {detail}")
    {
        Reason = reason;
    }

    /// <summary>The check that refused the input.</summary>
    public KeyWrapRejection Reason { get; }
}
