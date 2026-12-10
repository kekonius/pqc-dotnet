using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;

namespace CryptoAgility;

/// <summary>Why a write or a read was refused before any key agreement ran.</summary>
public enum EnvelopeRejection
{
    /// <summary>The envelope's format version is not one this recipe reads.</summary>
    UnknownFormatVersion,

    /// <summary>The envelope bytes have the wrong length: truncated, a lying length, or trailing bytes.</summary>
    Malformed,

    /// <summary>The payload is larger than the registry's maximum.</summary>
    PayloadTooLarge,

    /// <summary>The ephemeral P-256 public key in the header is not an uncompressed point on the curve.</summary>
    InvalidEphemeralPoint,

    /// <summary>The key store returned a record whose key id is not the one asked for (threat S3).</summary>
    KeyIdMismatch,

    /// <summary>
    /// The key store returned a record labelled with another algorithm id: on read, not the
    /// envelope's (threat S2); on write, not the registry default (threat T8).
    /// </summary>
    KeyAlgorithmMismatch,

    /// <summary>The record's key material (curve, ML-KEM parameter set) does not match its algorithm id (threat T7).</summary>
    KeyMaterialMismatch,
}

/// <summary>
/// A write or a read refused on public data or on the key store's answer, before any key
/// agreement ran. Each reason is distinct; the message carries public header data only.
/// </summary>
/// <remarks>
/// Every failure after key agreement starts throws a plain <see cref="CryptographicException"/>
/// with one fixed message instead (<see cref="EnvelopeCipher.ReadFailedMessage"/>).
/// </remarks>
[SuppressMessage(
    "Design",
    "CA1032:Implement standard exception constructors",
    Justification = "Only the recipe raises it, and always with a reason: a public constructor could build one whose Reason is false.")]
public sealed class EnvelopeRejectedException : CryptographicException
{
    internal EnvelopeRejectedException(EnvelopeRejection reason, string detail)
        : base($"Envelope refused ({reason}): {detail}")
    {
        Reason = reason;
    }

    /// <summary>The check that refused the input.</summary>
    public EnvelopeRejection Reason { get; }
}

/// <summary>
/// The envelope's algorithm id is not on the registry's allow-list: retired, unknown or never
/// allowed here (threat R4). Raised on public header bytes, before the key store is asked.
/// </summary>
/// <remarks>
/// The id is shown as bounded hex, <c>0x</c> and four digits, because it comes from untrusted
/// storage (threat I7). The allow-list is not secret, but do not pass this exception's details
/// to untrusted clients (threat I2).
/// </remarks>
[SuppressMessage(
    "Design",
    "CA1032:Implement standard exception constructors",
    Justification = "Only the recipe raises it, and always with the id it refused.")]
public sealed class AlgorithmNotAllowedException : CryptographicException
{
    internal AlgorithmNotAllowedException(AgilityAlgorithm algorithmId)
        : base($"Envelope refused: algorithm id {AgilityAlgorithmText.Hex(algorithmId)} is not on this registry's allow-list.")
    {
        AlgorithmId = algorithmId;
    }

    /// <summary>The refused id, as read from the envelope.</summary>
    public AgilityAlgorithm AlgorithmId { get; }
}

/// <summary>
/// The key store has no key for this request: unknown, in another scope, or the adapter failed.
/// One exception and one message for all three, so key ids cannot be probed (threat I3).
/// </summary>
/// <remarks>
/// An adapter's own exception stays attached as <see cref="Exception.InnerException"/> for
/// trusted-side logging; its message never reaches this exception's text.
/// </remarks>
[SuppressMessage(
    "Design",
    "CA1032:Implement standard exception constructors",
    Justification = "Only the recipe raises it, and always with the fixed message.")]
public sealed class KeyNotAvailableException : CryptographicException
{
    /// <summary>The one message this exception carries.</summary>
    public const string FixedMessage = "Envelope refused: the key store has no key available for this request.";

    internal KeyNotAvailableException()
        : base(FixedMessage)
    {
    }

    internal KeyNotAvailableException(Exception adapterFailure)
        : base(FixedMessage, adapterFailure)
    {
    }
}
