using System.Security.Cryptography;
using PlatformGate;

namespace KeyWrapping.Tests;

/// <summary>I1, I1a, R3 and D2: what a failure looks like, and what it leaves behind.</summary>
public class FailureTests
{
    private readonly KeyWrap keyWrap = new();

    /// <summary>Every way an unwrap fails after key agreement starts.</summary>
    public static TheoryData<string> PostAgreementFailures => new()
    {
        "wrong recipient keys",
        "wrong context",
        "tampered KEM ciphertext",
        "tampered nonce",
        "tampered encrypted data key",
        "tampered tag",
        "negated ephemeral point",
    };

    /// <summary>Every way an unwrap is refused before key agreement.</summary>
    public static TheoryData<string> PreAgreementFailures => new()
    {
        "unknown format version",
        "algorithm id not on the allow-list",
        "key id mismatch",
        "ephemeral point not on the curve",
        "platform unsupported",
    };

    [Fact]
    public void Unwrap_EveryPostAgreementFailure_ThrowsIdenticalException()
    {
        Pqc.RequireMLKem();
        using var scenario = new Scenario();

        var exceptions = PostAgreementFailures
            .Select(row => row.Data)
            .Select(kind => CatchUnwrap(scenario, kind))
            .ToList();

        exceptions.Should().AllSatisfy(exception =>
        {
            exception.GetType().Should().Be<CryptographicException>("no subtype may tell one failure from another");
            exception.Message.Should().Be(KeyWrap.UnwrapFailedMessage);
            exception.InnerException.Should().BeNull("an inner exception would carry the failure's own detail");
            exception.Data.Count.Should().Be(0);
        });
        exceptions.Select(exception => exception.HResult).Distinct().Should().ContainSingle();
    }

    [Theory]
    [MemberData(nameof(PostAgreementFailures))]
    [MemberData(nameof(PreAgreementFailures))]
    public void Unwrap_Failure_LeavesDestinationZeroed(string kind)
    {
        Pqc.RequireMLKem();
        using var scenario = new Scenario();
        byte[] destination = Enumerable.Repeat((byte)0xAA, 32).ToArray();

        var act = () => scenario.Unwrap(kind, destination);

        act.Should().Throw<Exception>();
        destination.Should().OnlyContain(b => b == 0);
    }

    /// <summary>Every way a wrap fails.</summary>
    public static TheoryData<string> WrapFailures => new()
    {
        "off-curve P-256 point",
        "malformed ML-KEM encapsulation key",
        "data key not 32 bytes",
        "platform unsupported",
    };

    /// <summary>Every failure of either operation, as "operation: kind".</summary>
    public static TheoryData<string> EveryFailure()
    {
        var rows = new TheoryData<string>();
        foreach (string kind in PostAgreementFailures.Concat(PreAgreementFailures).Select(row => row.Data))
        {
            rows.Add($"unwrap: {kind}");
        }

        foreach (string kind in WrapFailures.Select(row => row.Data))
        {
            rows.Add($"wrap: {kind}");
        }

        return rows;
    }

    [Theory]
    [MemberData(nameof(EveryFailure))]
    public void WrapAndUnwrap_EveryFailure_ExceptionTextContainsNoKeyMaterial(string failure)
    {
        Pqc.RequireMLKem();
        using var scenario = new Scenario();
        string kind = failure[(failure.IndexOf(": ", StringComparison.Ordinal) + 2)..];

        Exception exception = failure.StartsWith("wrap: ", StringComparison.Ordinal)
            ? Catch(() => scenario.Wrap(kind))
            : CatchUnwrap(scenario, kind);

        scenario.AssertNoSecretIn(exception.ToString());
    }

    [Fact]
    public void Wrap_WhenMLKemUnsupported_ThrowsPlatformNotSupported()
    {
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create();
        var unsupported = new KeyWrap([KeyWrapAlgorithm.EcdhP256MLKem768], new FakePlatform(mlKem: false, ecdh: true));

        var act = () => unsupported.Wrap(recipient.PublicKey, RandomNumberGenerator.GetBytes(32));

        act.Should().Throw<PlatformNotSupportedException>().WithMessage("*OpenSSL 3.5*Windows*");
    }

    [Fact]
    public void An_unsupported_ECDH_platform_fails_wrap_with_PlatformNotSupported()
    {
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create();
        var unsupported = new KeyWrap([KeyWrapAlgorithm.EcdhP256MLKem768], new FakePlatform(mlKem: true, ecdh: false));

        var act = () => unsupported.Wrap(recipient.PublicKey, RandomNumberGenerator.GetBytes(32));

        act.Should().Throw<PlatformNotSupportedException>();
    }

    [Fact]
    public void An_unsupported_ML_KEM_platform_fails_unwrap_with_PlatformNotSupported()
    {
        Pqc.RequireMLKem();
        using var recipient = TestRecipient.Create();
        WrappedKey wrapped = keyWrap.Wrap(recipient.PublicKey, RandomNumberGenerator.GetBytes(32));
        var unsupported = new KeyWrap([KeyWrapAlgorithm.EcdhP256MLKem768], new FakePlatform(mlKem: false, ecdh: true));

        var act = () => unsupported.Unwrap(recipient.Key, wrapped);

        act.Should().Throw<PlatformNotSupportedException>().WithMessage("*OpenSSL 3.5*Windows*");
    }

    private static Exception CatchUnwrap(Scenario scenario, string kind) =>
        Catch(() => scenario.Unwrap(kind, new byte[32]));

    private static Exception Catch(Action action)
    {
        try
        {
            action();
        }
#pragma warning disable CA1031 // The test inspects whatever the recipe throws.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            return exception;
        }

        throw new InvalidOperationException("The operation was expected to fail.");
    }

    private sealed class FakePlatform(bool mlKem, bool ecdh) : IKeyWrapPlatform
    {
        public bool IsMLKemSupported => mlKem;

        public bool IsEcdhP256Supported => ecdh;
    }

    /// <summary>A recipient, an impostor with the same key id, one wrapped key, and every secret the test holds.</summary>
    private sealed class Scenario : IDisposable
    {
        private static readonly byte[] Context = "record-1"u8.ToArray();
        private readonly KeyWrap keyWrap = new();
        private readonly TestRecipient recipient = TestRecipient.Create("kid");
        private readonly TestRecipient impostor = TestRecipient.Create("kid");
        private readonly byte[] dataKey = RandomNumberGenerator.GetBytes(32);
        private readonly WrappedKey wrapped;

        public Scenario() => wrapped = keyWrap.Wrap(recipient.PublicKey, dataKey, Context);

        public void Unwrap(string kind, Span<byte> destination)
        {
            KeyWrap reader = keyWrap;
            RecipientKey key = recipient.Key;
            byte[] context = Context;
            byte[] bytes = wrapped.ToBytes();
            WrappedKey? target = null;
            int ephemeral = Layout.Ephemeral(3);
            int kemCiphertext = Layout.KemCiphertext(3);
            int nonce = Layout.Nonce(3);

            switch (kind)
            {
                case "wrong recipient keys": key = impostor.Key; break;
                case "wrong context": context = "record-2"u8.ToArray(); break;
                case "tampered KEM ciphertext": bytes[kemCiphertext + 9] ^= 1; break;
                case "tampered nonce": bytes[nonce] ^= 1; break;
                case "tampered encrypted data key": bytes[Layout.EncryptedDataKey(3) + 3] ^= 1; break;
                case "tampered tag": bytes[^1] ^= 1; break;
                case "negated ephemeral point":
                    P256TestPoints.Negate(bytes.AsSpan(ephemeral, 65)).CopyTo(bytes, ephemeral);
                    break;
                case "unknown format version": target = With(formatVersion: 2); break;
                case "algorithm id not on the allow-list": target = With(algorithm: (KeyWrapAlgorithm)2); break;
                case "key id mismatch": key = recipient.WithKeyId("other"); break;
                case "ephemeral point not on the curve":
                    target = With(ephemeralPoint: P256TestPoints.OffCurve(wrapped.EphemeralPublicKey.Span));
                    break;
                case "platform unsupported":
                    reader = new KeyWrap([KeyWrapAlgorithm.EcdhP256MLKem768], new FakePlatform(mlKem: false, ecdh: true));
                    break;
                default: throw new ArgumentOutOfRangeException(nameof(kind));
            }

            reader.Unwrap(key, target ?? keyWrap.Parse(bytes), destination, context);
        }

        public void Wrap(string kind)
        {
            RecipientPublicKey publicKey = recipient.PublicKey;
            KeyWrap writer = keyWrap;
            byte[] key = dataKey;
            switch (kind)
            {
                case "off-curve P-256 point":
                    publicKey = new RecipientPublicKey(
                        publicKey.KeyId.Span, P256TestPoints.OffCurve(publicKey.P256PublicKey.Span), publicKey.MLKemEncapsulationKey.Span);
                    break;
                case "malformed ML-KEM encapsulation key":
                    byte[] encapsulationKey = publicKey.MLKemEncapsulationKey.ToArray();
                    encapsulationKey.AsSpan(0, 384).Fill(0xFF);
                    publicKey = new RecipientPublicKey(publicKey.KeyId.Span, publicKey.P256PublicKey.Span, encapsulationKey);
                    break;
                case "data key not 32 bytes": key = [.. dataKey, 0x00]; break;
                case "platform unsupported":
                    writer = new KeyWrap([KeyWrapAlgorithm.EcdhP256MLKem768], new FakePlatform(mlKem: false, ecdh: true));
                    break;
                default: throw new ArgumentOutOfRangeException(nameof(kind));
            }

            writer.Wrap(publicKey, key, Context);
        }

        public void AssertNoSecretIn(string text)
        {
            foreach ((string name, byte[] secret) in Secrets())
            {
                foreach (string encoded in Encodings(secret))
                {
                    text.Should().NotContain(encoded, $"exception text must not carry the {name}");
                }
            }
        }

        public void Dispose()
        {
            recipient.Dispose();
            impostor.Dispose();
        }

        private IEnumerable<(string Name, byte[] Secret)> Secrets()
        {
            yield return ("data key", dataKey);
            yield return ("P-256 private key", recipient.P256.ExportParameters(includePrivateParameters: true).D!);
            yield return ("ML-KEM private seed", recipient.MLKem.ExportPrivateSeed());
            yield return ("ML-KEM decapsulation key", recipient.MLKem.ExportDecapsulationKey());
            yield return ("impostor P-256 private key", impostor.P256.ExportParameters(includePrivateParameters: true).D!);
            yield return ("impostor ML-KEM private seed", impostor.MLKem.ExportPrivateSeed());
        }

        private static IEnumerable<string> Encodings(byte[] secret)
        {
            string hex = Convert.ToHexString(secret);
            yield return hex;
            yield return hex.ToLowerInvariant();
            yield return Convert.ToBase64String(secret);
            yield return Convert.ToBase64String(secret).TrimEnd('=');
        }

        private WrappedKey With(
            byte? formatVersion = null, KeyWrapAlgorithm? algorithm = null, byte[]? ephemeralPoint = null) =>
            new(
                formatVersion ?? wrapped.FormatVersion,
                algorithm ?? wrapped.Algorithm,
                wrapped.KeyId.Span,
                ephemeralPoint ?? wrapped.EphemeralPublicKey.ToArray(),
                wrapped.KemCiphertext.Span,
                wrapped.Nonce.Span,
                wrapped.EncryptedDataKey.Span,
                wrapped.Tag.Span);
    }
}
