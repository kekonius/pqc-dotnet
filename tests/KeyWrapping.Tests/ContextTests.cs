using System.Security.Cryptography;
using System.Text;
using PlatformGate;

namespace KeyWrapping.Tests;

/// <summary>T1, T1b and E1: the caller's context is bound into the associated data, never stored.</summary>
public class ContextTests
{
    private readonly KeyWrap keyWrap = new();

    [Fact]
    public void Unwrap_DifferentContext_Fails()
    {
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create();
        WrappedKey wrapped = keyWrap.Wrap(recipient.PublicKey, RandomNumberGenerator.GetBytes(32), "record-1"u8);

        var act = () => keyWrap.Unwrap(recipient.Key, wrapped, "record-2"u8);

        act.Should().Throw<CryptographicException>().WithMessage(KeyWrap.UnwrapFailedMessage);
    }

    [Fact]
    public void Unwrap_MissingContextWhenWrappedWithOne_Fails()
    {
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create();
        WrappedKey wrapped = keyWrap.Wrap(recipient.PublicKey, RandomNumberGenerator.GetBytes(32), "record-1"u8);

        var act = () => keyWrap.Unwrap(recipient.Key, wrapped);

        act.Should().Throw<CryptographicException>().WithMessage(KeyWrap.UnwrapFailedMessage);
    }

    [Fact]
    public void Unwrap_ContextWhenWrappedWithout_Fails()
    {
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create();
        WrappedKey wrapped = keyWrap.Wrap(recipient.PublicKey, RandomNumberGenerator.GetBytes(32));

        var act = () => keyWrap.Unwrap(recipient.Key, wrapped, "record-1"u8);

        act.Should().Throw<CryptographicException>().WithMessage(KeyWrap.UnwrapFailedMessage);
    }

    [Fact]
    public void Unwrap_ContextBoundaryShiftedIntoKeyId_Fails()
    {
        // T1b: wrapped for key id "ab" with context "c", then presented as key id "a" with
        // context "bc" to a recipient key that really is "a" (same private keys), so the key-id
        // check passes and only the associated data can refuse it.
        //
        // What this proves, and what it does not: the header delimits itself (a length-prefixed
        // key id) and the context carries a 4-byte length, and the unwrap fails. In this layout
        // the fixed-size ephemeral point and KEM ciphertext also sit between the key id and the
        // context, so the test would stay green if the context's length prefix alone were removed.
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create("ab");
        byte[] bytes = keyWrap.Wrap(recipient.PublicKey, RandomNumberGenerator.GetBytes(32), "c"u8).ToBytes();

        // Rewrite the header: key id length 2 -> 1, drop the key id's last byte.
        byte[] shifted = [bytes[0], bytes[1], 1, bytes[3], .. bytes.AsSpan(5)];
        WrappedKey moved = keyWrap.Parse(shifted);

        var act = () => keyWrap.Unwrap(recipient.WithKeyId("a"), moved, "bc"u8);

        act.Should().Throw<CryptographicException>().WithMessage(KeyWrap.UnwrapFailedMessage);
    }

    [Fact]
    public void Unwrap_WrappedKeyMovedToAnotherScope_FailsWhenScopeIsInContext()
    {
        // E1 with one service keypair for every tenant: the scope id in the context is the only
        // thing that keeps tenant B's wrapped key from unwrapping in tenant A's record.
        Pqc.RequireMLKem();
        using var service = TestRecipient.Create("service-key-1");
        WrappedKey tenantB = keyWrap.Wrap(
            service.PublicKey, RandomNumberGenerator.GetBytes(32), Scope("tenant-b", "invoice-17"));

        var act = () => keyWrap.Unwrap(service.Key, tenantB, Scope("tenant-a", "invoice-17"));

        act.Should().Throw<CryptographicException>().WithMessage(KeyWrap.UnwrapFailedMessage);
    }

    private static byte[] Scope(string tenant, string record) => Encoding.UTF8.GetBytes($"{tenant}/{record}");
}
