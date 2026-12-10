using System.Collections.Frozen;
using System.Reflection;
using PlatformGate;

namespace CryptoAgility.Tests;

/// <summary>Construction rules, immutability and <see cref="AgilityRegistry.Describe"/>.</summary>
public class RegistryTests
{
    private const AgilityAlgorithm Classical = AgilityAlgorithm.EcdhP256;
    private const AgilityAlgorithm Hybrid = AgilityAlgorithm.EcdhP256MLKem768;
    private const AgilityAlgorithm PqcOnly = AgilityAlgorithm.MLKem768;

    [Fact]
    public void The_algorithm_id_codes_are_the_documented_ones()
    {
        // The README's table of codes; a stored envelope depends on these never changing.
        ((ushort)Classical).Should().Be(0x0001);
        ((ushort)Hybrid).Should().Be(0x0002);
        ((ushort)PqcOnly).Should().Be(0x0003);
    }

    [Fact]
    public void A_registry_keeps_the_configured_default_allow_list_and_maximum()
    {
        Pqc.RequireMLKem();

        var registry = new AgilityRegistry(Options(Hybrid, [Classical, Hybrid], maxPayloadSize: 4096));

        registry.DefaultAlgorithm.Should().Be(Hybrid);
        registry.AllowedAlgorithms.Should().BeEquivalentTo([Classical, Hybrid]);
        registry.MaxPayloadSize.Should().Be(4096);
    }

    [Fact]
    public void Construct_DefaultNotOnAllowList_IsRefused()
    {
        // S4, D2: a default the reader side would refuse is an inconsistent configuration.
        var act = () => new AgilityRegistry(Options(Hybrid, [Classical]), AllSupported);

        act.Should().Throw<ArgumentException>().WithMessage("*default*0x0002*allow-list*");
    }

    [Fact]
    public void Construct_EmptyAllowList_IsRefused()
    {
        // key-wrapping E3.
        var act = () => new AgilityRegistry(Options(Hybrid, []), AllSupported);

        act.Should().Throw<ArgumentException>().WithMessage("*allow-list is empty*");
    }

    [Fact]
    public void Construct_AllowListedIdUnsupported_IsRefused()
    {
        // S4, D2: never a degraded classical-only mode. A host without ML-KEM cannot build a
        // registry that allows the hybrid, even when the default is classical.
        var noMLKem = new FakePlatform(mlKem: false, ecdh: true);

        var act = () => new AgilityRegistry(Options(Classical, [Classical, Hybrid]), noMLKem);

        act.Should().Throw<PlatformNotSupportedException>().WithMessage("*0x0002*OpenSSL 3.5*Windows*");
    }

    [Fact]
    public void A_classical_only_registry_needs_no_ML_KEM()
    {
        var noMLKem = new FakePlatform(mlKem: false, ecdh: true);

        var registry = new AgilityRegistry(Options(Classical, [Classical]), noMLKem);

        registry.DefaultAlgorithm.Should().Be(Classical);
    }

    [Fact]
    public void An_id_this_recipe_does_not_implement_is_refused()
    {
        var act = () => new AgilityRegistry(Options(Hybrid, [Hybrid, (AgilityAlgorithm)0x00FF]), AllSupported);

        act.Should().Throw<ArgumentException>().WithMessage("*0x00FF*");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(AgilityRegistry.MaxPayloadSizeLimit + 1)]
    public void A_maximum_payload_size_out_of_range_is_refused(int maxPayloadSize)
    {
        var act = () => new AgilityRegistry(Options(Hybrid, [Hybrid], maxPayloadSize), AllSupported);

        act.Should().Throw<ArgumentOutOfRangeException>();
    }

    [Fact]
    public void Construct_ThenMutateSourceAllowList_RegistryUnchanged()
    {
        // T6: the registry copies the allow-list; adding a retired id later changes nothing.
        AgilityRegistryOptions options = Options(Hybrid, [Hybrid]);
        var registry = new AgilityRegistry(options, AllSupported);

        options.AllowedAlgorithms.Add(Classical);
        options.DefaultAlgorithm = Classical;
        options.MaxPayloadSize = 1;

        registry.AllowedAlgorithms.Should().Equal(Hybrid);
        registry.IsAllowed(Classical).Should().BeFalse();
        registry.DefaultAlgorithm.Should().Be(Hybrid);
        registry.MaxPayloadSize.Should().Be(1024);
    }

    [Fact]
    public void Registry_HasNoMutableState()
    {
        // T4, an architecture rule: every field is readonly and of an immutable type, and no
        // property has a setter, so one instance means one configuration for its whole life.
        Type type = typeof(AgilityRegistry);
        FieldInfo[] fields = type.GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);

        fields.Should().NotBeEmpty();
        fields.Should().AllSatisfy(field =>
        {
            field.IsInitOnly.Should().BeTrue($"{field.Name} must be readonly");
            IsImmutable(field.FieldType).Should().BeTrue($"{field.Name} is a {field.FieldType}, which can change");
        });
        type.GetProperties(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)
            .Where(property => property.SetMethod is not null)
            .Should().BeEmpty();
    }

    [Fact]
    public void Registry_Describe_ReturnsDefaultAndAllowList()
    {
        // R1.
        var registry = new AgilityRegistry(Options(Hybrid, [Hybrid, Classical]), AllSupported);

        RegistryDescription description = registry.Describe();

        description.FormatVersion.Should().Be(1);
        description.DefaultAlgorithm.Should().Be(Hybrid);
        description.AllowedAlgorithms.Should().Equal(Classical, Hybrid);
        description.ToString().Should().Contain("0x0002").And.Contain("0x0001").And.Contain(description.Digest);
    }

    [Fact]
    public void Registry_Describe_IncludesMaximumPayloadSize()
    {
        // D6: a reader with a smaller maximum than a writer is a rotation step out of order.
        var small = new AgilityRegistry(Options(Hybrid, [Hybrid], maxPayloadSize: 1024), AllSupported);
        var large = new AgilityRegistry(Options(Hybrid, [Hybrid], maxPayloadSize: 2048), AllSupported);

        small.Describe().MaxPayloadSize.Should().Be(1024);
        small.Describe().Digest.Should().NotBe(large.Describe().Digest);
    }

    [Fact]
    public void Registry_Describe_DigestIsIndependentOfAllowListOrder()
    {
        // R1: instances in a rolling deploy compare digests, whatever order their config lists.
        var one = new AgilityRegistry(Options(Hybrid, [Classical, Hybrid, PqcOnly]), AllSupported);
        var other = new AgilityRegistry(Options(Hybrid, [PqcOnly, Hybrid, Classical, Hybrid]), AllSupported);

        one.Describe().Digest.Should().Be(other.Describe().Digest);
    }

    [Fact]
    public void The_digest_changes_with_the_default_and_with_the_allow_list()
    {
        string baseline = new AgilityRegistry(Options(Hybrid, [Classical, Hybrid]), AllSupported).Describe().Digest;

        new AgilityRegistry(Options(Classical, [Classical, Hybrid]), AllSupported).Describe().Digest.Should().NotBe(baseline);
        new AgilityRegistry(Options(Hybrid, [Hybrid]), AllSupported).Describe().Digest.Should().NotBe(baseline);
        baseline.Should().MatchRegex("^[0-9a-f]{64}$");
    }

    [Fact]
    public void Registry_Describe_ContainsNoKeyIdsOrKeyMaterial()
    {
        // I4: the description is built from configuration alone, so it has no key-shaped member.
        var registry = new AgilityRegistry(Options(Hybrid, [Classical, Hybrid]), AllSupported);

        RegistryDescription description = registry.Describe();

        typeof(RegistryDescription).GetProperties().Select(property => property.Name).Should()
            .BeEquivalentTo(["FormatVersion", "DefaultAlgorithm", "AllowedAlgorithms", "MaxPayloadSize", "Digest"]);
        description.ToString().Should().NotContainAny("key id", "keyId", "KeyId");
    }

    internal static AgilityRegistryOptions Options(
        AgilityAlgorithm defaultAlgorithm, AgilityAlgorithm[] allowed, int maxPayloadSize = 1024)
    {
        var options = new AgilityRegistryOptions { DefaultAlgorithm = defaultAlgorithm, MaxPayloadSize = maxPayloadSize };
        foreach (AgilityAlgorithm id in allowed)
        {
            options.AllowedAlgorithms.Add(id);
        }

        return options;
    }

    private static readonly FakePlatform AllSupported = new(mlKem: true, ecdh: true);

    private static bool IsImmutable(Type type) =>
        type.IsPrimitive || type.IsEnum || type == typeof(string)
        || (type.IsGenericType && type.GetGenericTypeDefinition() == typeof(FrozenSet<>));
}
