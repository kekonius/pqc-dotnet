using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using PlatformGate;

namespace CryptoAgility.Tests;

/// <summary>The example at the top of src/CryptoAgility/README.md, kept compiling and correct.</summary>
public partial class ReadmeExampleTests
{
    [Fact]
    public void Every_quoted_example_host_snippet_is_in_the_compiled_example()
    {
        // E1: the README quotes the compiled example; a quote that drifts from it proves nothing.
        string root = DocumentedOverhead.RepoRoot();
        string readme = File.ReadAllText(Path.Combine(root, "src", "CryptoAgility", "README.md"));
        string example = string.Concat(Directory.GetFiles(Path.Combine(root, "tests", "CryptoAgility.Tests", "ExampleHost"), "*.cs")
            .Order(StringComparer.Ordinal).Select(File.ReadAllText));

        string[] quoted = CSharpBlock().Matches(readme).Select(match => match.Groups["code"].Value).Skip(1).ToArray();

        quoted.Should().HaveCount(2);
        quoted.Should().AllSatisfy(snippet => Normalize(example).Should().Contain(Normalize(snippet)));
    }

    private static string Normalize(string code) => Whitespace().Replace(code, " ").Trim();

    [GeneratedRegex(@"```csharp\n(?<code>.*?)```", RegexOptions.Singleline)]
    private static partial Regex CSharpBlock();

    [GeneratedRegex(@"\s+")]
    private static partial Regex Whitespace();

    [Fact]
    public async Task The_README_example_writes_and_reads()
    {
        Pqc.RequireMLKem();
        using var keyStore = new InMemoryKeyStore();
        keyStore.Add(AgilityAlgorithm.EcdhP256MLKem768, "orders-2026-12");
        string tenantIdFromClaims = "tenant-42";
        string recordId = "order-7";
        byte[] payload = "3 widgets"u8.ToArray();
        CancellationToken ct = TestContext.Current.CancellationToken;

        // Once, at startup: build the registry from configuration, never from request input.
        var registry = new AgilityRegistry(new AgilityRegistryOptions
        {
            DefaultAlgorithm = AgilityAlgorithm.EcdhP256MLKem768,               // hybrid
            AllowedAlgorithms = { AgilityAlgorithm.EcdhP256, AgilityAlgorithm.EcdhP256MLKem768 },
            MaxPayloadSize = 64 * 1024,
        });
        Console.WriteLine(registry.Describe());                                 // to your log: public data and a digest
        var cipher = new EnvelopeCipher(registry, keyStore);                    // keyStore: your IKeyStore adapter

        // Write: the scope part of the context comes from the authenticated principal.
        byte[] context = Encoding.UTF8.GetBytes($"{tenantIdFromClaims}/{recordId}");
        byte[] stored = await cipher.WriteAsync(payload, context, ct);

        // Read into a buffer you clear; the result says which algorithm and key protected it.
        byte[] plaintext = new byte[cipher.GetPayloadLength(stored)];
        try
        {
            EnvelopeInfo info = await cipher.ReadAsync(stored, plaintext, context, ct);
            plaintext.Should().Equal(payload);
            info.AlgorithmId.Should().Be(AgilityAlgorithm.EcdhP256MLKem768);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }
}
