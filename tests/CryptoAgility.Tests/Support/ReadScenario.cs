using System.Buffers.Binary;
using System.Text;
using static CryptoAgility.Tests.Registries;

namespace CryptoAgility.Tests;

/// <summary>
/// One envelope written by one member under a context, and every way a read of it can fail.
/// Each failure is named, so a theory can run it across every member.
/// </summary>
internal sealed class ReadScenario : IDisposable
{
    public static readonly byte[] Context = "tenant-a/record-1"u8.ToArray();

    /// <summary>Failures after key agreement starts: each must look like every other (key-wrapping I1).</summary>
    public static readonly string[] PostAgreementFailures =
    [
        "wrong private key under the same key id",
        "wrong context",
        "missing context",
        "tampered KEM ciphertext",
        "negated ephemeral point",
        "tampered nonce",
        "tampered ciphertext",
        "tampered tag",
    ];

    /// <summary>Refusals before key agreement: each distinct, on public data or the key store's answer.</summary>
    public static readonly string[] PreAgreementFailures =
    [
        "unknown format version",
        "algorithm id not on the allow-list",
        "malformed",
        "payload over the maximum",
        "ephemeral point not on the curve",
        "unknown key id",
        "cross-scope key id",
        "key store throws",
        "record for another key id",
        "record of another algorithm",
        "record with mismatched material",
    ];

    private readonly TestBed bed = new();

    private ReadScenario(AgilityAlgorithm id, byte[] envelope)
    {
        Id = id;
        Envelope = envelope;
    }

    public static byte[] Payload { get; } = Encoding.UTF8.GetBytes("salary: 123456, account: 9876-5432");

    public AgilityAlgorithm Id { get; }

    public byte[] Envelope { get; private set; }

    public InMemoryKeyStore Store => bed.Store;

    public int KeyIdLength => TestBed.KeyIdBytes(Id).Length;

    public static async Task<ReadScenario> CreateAsync(AgilityAlgorithm id)
    {
        var scenario = new ReadScenario(id, []);
        scenario.Envelope = await scenario.bed.WriteAsync(id, Payload, Context);
        return scenario;
    }

    /// <summary>Whether a failure applies to this member: only some members have a point or a KEM ciphertext.</summary>
    public static bool Applies(string kind, AgilityAlgorithm id) => kind switch
    {
        "tampered KEM ciphertext" => id is not AgilityAlgorithm.EcdhP256,
        "negated ephemeral point" or "ephemeral point not on the curve" => Layout.HasEphemeralPoint(id),
        _ => true,
    };

    /// <summary>Every (member, failure) pair that applies, as theory data.</summary>
    public static TheoryData<AgilityAlgorithm, string> Cases(params string[][] kinds)
    {
        var rows = new TheoryData<AgilityAlgorithm, string>();
        foreach (AgilityAlgorithm id in Every)
        {
            foreach (string kind in kinds.SelectMany(k => k).Where(k => Applies(k, id)))
            {
                rows.Add(id, kind);
            }
        }

        return rows;
    }

    public EnvelopeCipher Cipher(AgilityAlgorithm[]? allowed = null, int? maxPayloadSize = null) =>
        bed.Cipher(Id, allowed, maxPayloadSize);

    /// <summary>Reads the envelope, unchanged, with the context it was written under.</summary>
    public Task<EnvelopeInfo> ReadAsync(Memory<byte> destination) =>
        Cipher().ReadAsync(Envelope, destination, Context, TestContext.Current.CancellationToken);

    /// <summary>Sets up one failure, then reads.</summary>
    public Task<EnvelopeInfo> ReadAsync(string kind, Memory<byte> destination)
    {
        EnvelopeCipher cipher = Cipher();
        byte[] envelope = Envelope.ToArray();
        byte[] context = Context;
        string keyId = TestBed.KeyId(Id);
        int memberHeader = Layout.MemberHeader(KeyIdLength);

        switch (kind)
        {
            case "wrong private key under the same key id": Store.Add(Id, keyId); break;
            case "wrong context": context = "tenant-a/record-2"u8.ToArray(); break;
            case "missing context": context = []; break;
            case "tampered KEM ciphertext":
                envelope[memberHeader + Layout.MemberHeaderSize(Id) - 9] ^= 1;
                break;
            case "negated ephemeral point":
                P256TestPoints.Negate(envelope.AsSpan(memberHeader, 65)).CopyTo(envelope, memberHeader);
                break;
            case "tampered nonce": envelope[Layout.Nonce(Id, KeyIdLength)] ^= 1; break;
            case "tampered ciphertext": envelope[Layout.Ciphertext(Id, KeyIdLength) + 3] ^= 1; break;
            case "tampered tag": envelope[^1] ^= 1; break;
            case "unknown format version": envelope[Layout.Version] = 2; break;
            case "algorithm id not on the allow-list":
                cipher = bed.Cipher(OtherMember(Id), allowed: [OtherMember(Id)]);
                break;
            case "malformed": envelope = [.. envelope, 0]; break;
            case "payload over the maximum": cipher = Cipher(maxPayloadSize: Payload.Length - 1); break;
            case "ephemeral point not on the curve":
                P256TestPoints.OffCurve(envelope.AsSpan(memberHeader, 65)).CopyTo(envelope, memberHeader);
                break;
            case "unknown key id": envelope[Layout.KeyId] ^= 0x20; break;
            case "cross-scope key id": Store.ScopeCheck = (_, _) => false; break;
            case "key store throws": Store.Failure = new InvalidOperationException("vault at 10.0.0.7 refused token s3cr3t"); break;
            case "record for another key id": Store.FindAlwaysAnswers = TestBed.KeyId(OtherMember(Id)); break;
            case "record of another algorithm":
                // S2: the envelope names a key id that belongs to another member's key. Both
                // key ids have the same length, so the envelope stays well-formed.
                TestBed.KeyIdBytes(OtherMember(Id)).CopyTo(envelope, Layout.KeyId);
                break;
            case "record with mismatched material":
                Store.AddRecord(keyId, Id, makeCurrent: false, () => MismatchedRecords.Build(MismatchFor(Id), keyId));
                break;
            default: throw new ArgumentOutOfRangeException(nameof(kind), kind, null);
        }

        return cipher.ReadAsync(envelope, destination, context, TestContext.Current.CancellationToken);
    }

    public void Dispose() => bed.Dispose();

    private static AgilityAlgorithm OtherMember(AgilityAlgorithm id) => id == Hybrid ? Classical : Hybrid;

    private static string MismatchFor(AgilityAlgorithm id) => id switch
    {
        AgilityAlgorithm.EcdhP256 => "classical: P-384",
        AgilityAlgorithm.EcdhP256MLKem768 => "hybrid: ML-KEM-512",
        _ => "PQC-only: ML-KEM-1024",
    };

    /// <summary>Writes the member's algorithm id into an envelope's header.</summary>
    public static void Relabel(byte[] envelope, AgilityAlgorithm id) =>
        BinaryPrimitives.WriteUInt16BigEndian(envelope.AsSpan(Layout.AlgorithmId), (ushort)id);
}
