using System.Globalization;

namespace PqcDoctor;

/// <summary>An OpenSSL release, down to the patch level.</summary>
public readonly record struct OpenSslVersion(int Major, int Minor, int Patch)
{
    /// <summary>Whether this release is 3.5 or later, the first to carry ML-KEM and ML-DSA.</summary>
    public bool HasPqc => Major > 3 || (Major == 3 && Minor >= 5);

    /// <summary>
    /// Whether this release is in a range the OpenSSL advisory for CVE-2026-2673 lists as affected:
    /// 3.5.0 to 3.5.5 (fixed in 3.5.6) and 3.6.0 to 3.6.1 (fixed in 3.6.2).
    /// See docs/research/pqc-doctor-reasons.md.
    /// </summary>
    public bool IsAffectedByCve2026_2673 =>
        (Major, Minor) switch
        {
            (3, 5) => Patch < 6,
            (3, 6) => Patch < 2,
            _ => false,
        };

    /// <summary>Decodes OPENSSL_VERSION_NUMBER, which for OpenSSL 3 is 0xMNN00PP0.</summary>
    public static OpenSslVersion FromVersionNumber(long number) =>
        new((int)((number >> 28) & 0xF), (int)((number >> 20) & 0xFF), (int)((number >> 4) & 0xFF));

    /// <summary>Reads a version such as <c>OpenSSL 3.5.6</c> or <c>3.5.6</c>; a patch level is required.</summary>
    public static OpenSslVersion Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);

        string version = text.StartsWith("OpenSSL ", StringComparison.Ordinal) ? text["OpenSSL ".Length..] : text;
        string[] parts = version.Split(' ', 2)[0].Split('.');
        if (parts.Length != 3
            || !int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out int major)
            || !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out int minor)
            || !int.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out int patch))
        {
            throw new FormatException($"Not an OpenSSL version with a patch level: '{text}'.");
        }

        return new OpenSslVersion(major, minor, patch);
    }

    public override string ToString() => $"OpenSSL {Major}.{Minor}.{Patch}";
}
