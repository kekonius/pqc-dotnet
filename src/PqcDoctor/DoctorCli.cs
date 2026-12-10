namespace PqcDoctor;

/// <summary>
/// The command line: prints the report, and with <c>--require MLKem,MLDsa</c> exits non-zero
/// when a named capability is missing. CI calls it first on every runner.
/// </summary>
public static class DoctorCli
{
    public const int Ok = 0;
    public const int MissingCapability = 1;
    public const int UsageError = 2;

    private const string Usage = "usage: pqc-doctor [--require <capability>[,<capability>...]]";

    public static int Run(IReadOnlyList<string> args, CapabilityRecord record, TextWriter output, TextWriter error)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(record);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);

        if (!TryParseRequired(args, out string[] required))
        {
            error.WriteLine(Usage);
            return UsageError;
        }

        string[] unknown = required.Where(name => Find(record, name) is null).ToArray();
        if (unknown.Length > 0)
        {
            error.WriteLine($"pqc-doctor: unknown capability {string.Join(", ", unknown)}; " +
                $"known: {string.Join(", ", record.Capabilities.Select(c => c.Name))}");
            return UsageError;
        }

        output.Write(ReportRenderer.RenderText(record));

        string[] missing = required.Where(name => Find(record, name) is { IsSupported: false }).ToArray();
        if (missing.Length > 0)
        {
            error.WriteLine($"pqc-doctor: required but not supported: {string.Join(", ", missing)}");
            return MissingCapability;
        }

        return Ok;
    }

    private static bool TryParseRequired(IReadOnlyList<string> args, out string[] required)
    {
        required = [];
        if (args.Count == 0)
        {
            return true;
        }

        if (args.Count != 2 || args[0] != "--require")
        {
            return false;
        }

        required = args[1].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return required.Length > 0;
    }

    private static Capability? Find(CapabilityRecord record, string name) =>
        record.Capabilities.FirstOrDefault(c => string.Equals(c.Name, name, StringComparison.OrdinalIgnoreCase));
}
