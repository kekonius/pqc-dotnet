using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using PlatformGate;
using static CryptoAgility.Tests.Registries;

namespace CryptoAgility.Tests;

/// <summary>What a failed read looks like, and what it leaves behind (R4, I3, I7; key-wrapping I1, I1a, R3).</summary>
public partial class ReadFailureTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public static TheoryData<AgilityAlgorithm, string> EveryFailure =>
        ReadScenario.Cases(ReadScenario.PostAgreementFailures, ReadScenario.PreAgreementFailures);

    [Fact]
    public async Task Read_EveryPostAgreementFailure_ThrowsIdenticalException()
    {
        // R4, key-wrapping I1: across every member, nothing tells a wrong key from a wrong
        // context from a tampered byte.
        Pqc.RequireMLKem();
        var exceptions = new List<Exception>();
        foreach (AgilityAlgorithm id in Every)
        {
            foreach (string kind in ReadScenario.PostAgreementFailures.Where(kind => ReadScenario.Applies(kind, id)))
            {
                using ReadScenario scenario = await ReadScenario.CreateAsync(id);
                exceptions.Add(await CatchAsync(() => scenario.ReadAsync(kind, new byte[ReadScenario.Payload.Length])));
            }
        }

        exceptions.Should().HaveCount(22).And.AllSatisfy(exception =>
        {
            exception.GetType().Should().Be<CryptographicException>("no subtype may tell one failure from another");
            exception.Message.Should().Be(EnvelopeCipher.ReadFailedMessage);
            exception.InnerException.Should().BeNull("an inner exception would carry the failure's own detail");
            exception.Data.Count.Should().Be(0);
        });
        exceptions.Select(exception => exception.HResult).Distinct().Should().ContainSingle();
    }

    [Theory]
    [MemberData(nameof(EveryFailure))]
    public async Task Read_Failure_LeavesDestinationZeroed(AgilityAlgorithm id, string kind)
    {
        // Key-wrapping I1a: whatever went wrong, no partial plaintext stays in the caller's buffer.
        Pqc.RequireMLKem();
        using ReadScenario scenario = await ReadScenario.CreateAsync(id);
        byte[] destination = Enumerable.Repeat((byte)0xAA, ReadScenario.Payload.Length).ToArray();

        var act = () => scenario.ReadAsync(kind, destination);

        await act.Should().ThrowAsync<CryptographicException>();
        destination.Should().OnlyContain(b => b == 0);
    }

    [Theory]
    [MemberData(nameof(EveryFailure))]
    public async Task Read_EveryFailure_ExceptionTextContainsNoKeyMaterial(AgilityAlgorithm id, string kind)
    {
        // Key-wrapping R3: no private key, seed or plaintext in the text, the inner exceptions included.
        Pqc.RequireMLKem();
        using ReadScenario scenario = await ReadScenario.CreateAsync(id);

        Exception exception = await CatchAsync(() => scenario.ReadAsync(kind, new byte[ReadScenario.Payload.Length]));

        string text = exception.ToString();
        foreach ((string name, byte[] secret) in scenario.Store.Secrets.Append(("plaintext", ReadScenario.Payload)))
        {
            foreach (string encoded in new[] { Convert.ToHexString(secret), Convert.ToHexStringLower(secret), Convert.ToBase64String(secret), Encoding.UTF8.GetString(secret) })
            {
                text.Should().NotContain(encoded, $"exception text must not carry the {name}");
            }
        }
    }

    [Fact]
    public async Task Read_IdNotOnAllowList_ThrowsDistinctExceptionNamingTheId()
    {
        // R4: a retired id is diagnosable, unlike a tampered byte.
        Pqc.RequireMLKem();
        using ReadScenario scenario = await ReadScenario.CreateAsync(Classical);

        Exception exception = await CatchAsync(() => scenario.ReadAsync("algorithm id not on the allow-list", new byte[ReadScenario.Payload.Length]));

        AlgorithmNotAllowedException notAllowed = exception.Should().BeOfType<AlgorithmNotAllowedException>().Subject;
        notAllowed.AlgorithmId.Should().Be(Classical);
        notAllowed.Message.Should().Contain("0x0001").And.NotBe(EnvelopeCipher.ReadFailedMessage);
    }

    [Theory]
    [InlineData((ushort)0x0A0D, "0x0A0D")]
    [InlineData((ushort)0xFFFF, "0xFFFF")]
    [InlineData((ushort)0x0000, "0x0000")]
    public async Task Read_IdNotOnAllowList_ExceptionRendersIdAsBoundedHex(ushort rawId, string expected)
    {
        // I7: the id comes from untrusted storage. 0x0A0D is "\n\r" as bytes; rendered as text
        // it could forge a log line. As bounded hex it is six printable characters.
        Pqc.RequireMLKem();
        using ReadScenario scenario = await ReadScenario.CreateAsync(Hybrid);
        byte[] envelope = scenario.Envelope.ToArray();
        ReadScenario.Relabel(envelope, (AgilityAlgorithm)rawId);

        Exception exception = await CatchAsync(() => scenario.Cipher().ReadToArrayAsync(envelope, ReadScenario.Context, Ct));

        exception.Message.Should().Contain(expected);
        exception.Message.Should().MatchRegex(PrintableAscii());
        HexIds().Matches(exception.Message).Select(match => match.Value).Should().Equal(expected);
    }

    [Fact]
    public async Task GetPayloadLength_IdNotOnAllowList_ThrowsSameExceptionAsRead()
    {
        // R4: the two share one parse path, so they refuse alike.
        Pqc.RequireMLKem();
        using ReadScenario scenario = await ReadScenario.CreateAsync(Classical);
        EnvelopeCipher reader = new TestBed().Cipher(Hybrid, allowed: [Hybrid]);

        Exception fromRead = await CatchAsync(() => reader.ReadToArrayAsync(scenario.Envelope, ReadScenario.Context, Ct));
        Exception fromLength = Catch(() => reader.GetPayloadLength(scenario.Envelope));

        fromLength.GetType().Should().Be(fromRead.GetType()).And.Be<AlgorithmNotAllowedException>();
        fromLength.Message.Should().Be(fromRead.Message);
    }

    [Theory]
    [MemberData(nameof(Members), MemberType = typeof(Registries))]
    public async Task Read_UnknownKeyIdAndCrossScopeKeyId_ThrowIdenticalException(AgilityAlgorithm id)
    {
        // I3: "unknown" and "not yours" look the same, so key ids cannot be probed across scopes.
        Pqc.RequireMLKem();
        using ReadScenario unknown = await ReadScenario.CreateAsync(id);
        using ReadScenario crossScope = await ReadScenario.CreateAsync(id);

        Exception one = await CatchAsync(() => unknown.ReadAsync("unknown key id", new byte[ReadScenario.Payload.Length]));
        Exception other = await CatchAsync(() => crossScope.ReadAsync("cross-scope key id", new byte[ReadScenario.Payload.Length]));

        one.Should().BeOfType<KeyNotAvailableException>();
        other.GetType().Should().Be(one.GetType());
        other.Message.Should().Be(one.Message);
        other.InnerException.Should().BeNull();
        one.InnerException.Should().BeNull();
    }

    [Fact]
    public async Task Read_KeyStoreThrows_ExceptionTextContainsNoAdapterMessage()
    {
        // I3: the adapter's failure is the same "not available"; its message stays in the inner
        // exception, for trusted-side logging only.
        Pqc.RequireMLKem();
        using ReadScenario scenario = await ReadScenario.CreateAsync(Hybrid);

        Exception exception = await CatchAsync(() => scenario.ReadAsync("key store throws", new byte[ReadScenario.Payload.Length]));

        KeyNotAvailableException notAvailable = exception.Should().BeOfType<KeyNotAvailableException>().Subject;
        notAvailable.Message.Should().Be(KeyNotAvailableException.FixedMessage).And.NotContain("s3cr3t").And.NotContain("10.0.0.7");
        notAvailable.InnerException.Should().BeSameAs(scenario.Store.Failure);
    }

    [Theory]
    [MemberData(nameof(PreAgreementCases))]
    public async Task Every_refusal_before_key_agreement_is_distinct_from_the_post_agreement_failure(AgilityAlgorithm id, string kind)
    {
        Pqc.RequireMLKem();
        using ReadScenario scenario = await ReadScenario.CreateAsync(id);

        Exception exception = await CatchAsync(() => scenario.ReadAsync(kind, new byte[ReadScenario.Payload.Length]));

        exception.Message.Should().NotBe(EnvelopeCipher.ReadFailedMessage);
        exception.Should().BeAssignableTo<CryptographicException>();
    }

    public static TheoryData<AgilityAlgorithm, string> PreAgreementCases => ReadScenario.Cases(ReadScenario.PreAgreementFailures);

    private static async Task<Exception> CatchAsync(Func<Task> action)
    {
        try
        {
            await action();
        }
#pragma warning disable CA1031 // The test inspects whatever the recipe throws.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            return exception;
        }

        throw new InvalidOperationException("The read was expected to fail.");
    }

    private static Exception Catch(Action action) => CatchAsync(() =>
    {
        action();
        return Task.CompletedTask;
    }).GetAwaiter().GetResult();

    [GeneratedRegex(@"^[\x20-\x7E]+$")]
    private static partial Regex PrintableAscii();

    [GeneratedRegex(@"0x[0-9A-F]{4}")]
    private static partial Regex HexIds();
}
