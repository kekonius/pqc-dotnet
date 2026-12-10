using System.Reflection;

namespace CryptoAgility.Tests;

/// <summary>T4, as architecture rules over the recipe's assembly.</summary>
public class ArchitectureRuleTests
{
    private const BindingFlags Everything =
        BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly;

    private static readonly Type[] RecipeTypes = typeof(AgilityRegistry).Assembly.GetTypes();

    [Fact]
    public void Recipe_ExposesNoMutableRegistryHolder()
    {
        // A host swaps its own reference to rotate. If the recipe held a registry anywhere it
        // could be reassigned, one operation could see two registries.
        var writableFields =
            from type in RecipeTypes
            from field in type.GetFields(Everything)
            where field.FieldType == typeof(AgilityRegistry) && !field.IsInitOnly
            select $"{type.Name}.{field.Name}";
        var settableProperties =
            from type in RecipeTypes
            from property in type.GetProperties(Everything)
            where property.PropertyType == typeof(AgilityRegistry) && property.SetMethod is not null
            select $"{type.Name}.{property.Name}";
        var staticHolders =
            from type in RecipeTypes
            from field in type.GetFields(Everything)
            where field.FieldType == typeof(AgilityRegistry) && field.IsStatic
            select $"{type.Name}.{field.Name}";

        writableFields.Concat(settableProperties).Concat(staticHolders).Should().BeEmpty();
    }

    [Fact]
    public void The_cipher_holds_only_readonly_state()
    {
        typeof(EnvelopeCipher).GetFields(Everything).Should().OnlyContain(field => field.IsInitOnly || field.IsLiteral);
        typeof(EnvelopeCipher).GetProperties(Everything).Should().OnlyContain(property => property.SetMethod == null);
    }

    [Fact]
    public void A_write_has_no_way_to_choose_the_algorithm()
    {
        // T8, decision 7: the registry default is the only way in.
        typeof(EnvelopeCipher).GetMethods(BindingFlags.Instance | BindingFlags.Public)
            .Where(method => method.Name.StartsWith("Write", StringComparison.Ordinal))
            .SelectMany(method => method.GetParameters())
            .Should().NotContain(parameter => parameter.ParameterType == typeof(AgilityAlgorithm)
                || parameter.ParameterType == typeof(AgilityAlgorithm?));
    }
}
