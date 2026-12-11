namespace PqcDoctor;

/// <summary>
/// The command line: prints the report as text, or as JSON with <c>--json</c>, and with
/// <c>--require MLKem,MLDsa</c> exits non-zero when a named capability is missing. CI calls it
/// first on every runner.
/// </summary>
public static class DoctorCli
{
    public const int Ok = 0;
    public const int MissingCapability = 1;
    public const int UsageError = 2;

    public static int Run(IReadOnlyList<string> args, CapabilityRecord record, TextWriter output, TextWriter error)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(record);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(error);

        if (!TryParse(args, out bool json, out string[] required))
        {
            error.WriteLine($"usage: {record.Tool} [--json] [--require <capability>[,<capability>...]]");
            return UsageError;
        }

        string[] unknown = required.Where(name => Find(record, name) is null).ToArray();
        if (unknown.Length > 0)
        {
            error.WriteLine($"{record.Tool}: unknown capability {string.Join(", ", unknown)}; " +
                $"known: {string.Join(", ", record.Capabilities.Select(c => c.Name))}");
            return UsageError;
        }

        output.Write(json ? ReportRenderer.RenderJson(record) : ReportRenderer.RenderText(record));

        string[] missing = required.Where(name => Find(record, name) is { IsSupported: false }).ToArray();
        if (missing.Length > 0)
        {
            error.WriteLine($"{record.Tool}: required but not supported: {string.Join(", ", missing)}");
            return MissingCapability;
        }

        return Ok;
    }

    private static bool TryParse(IReadOnlyList<string> args, out bool json, out string[] required)
    {
        json = false;
        required = [];
        bool sawRequire = false;

        for (int i = 0; i < args.Count; i++)
        {
            if (args[i] == "--json" && !json)
            {
                json = true;
            }
            else if (args[i] == "--require" && !sawRequire && i + 1 < args.Count)
            {
                sawRequire = true;
                required = args[++i].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                if (required.Length == 0)
                {
                    return false;
                }
            }
            else
            {
                return false;
            }
        }

        return true;
    }

    private static Capability? Find(CapabilityRecord record, string name) =>
        record.Capabilities.FirstOrDefault(c => string.Equals(c.Name, name, StringComparison.OrdinalIgnoreCase));
}
