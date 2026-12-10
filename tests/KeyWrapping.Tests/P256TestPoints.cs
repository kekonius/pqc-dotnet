using System.Numerics;

namespace KeyWrapping.Tests;

/// <summary>Test-side arithmetic on uncompressed P-256 points (0x04 ‖ X ‖ Y), on public data only.</summary>
internal static class P256TestPoints
{
    // FIPS 186-5 / SEC 2: the P-256 field prime.
    private static readonly BigInteger P = new(
        Convert.FromHexString("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF"),
        isUnsigned: true,
        isBigEndian: true);

    /// <summary>The negation of a point: same X, Y replaced by p − Y.</summary>
    public static byte[] Negate(ReadOnlySpan<byte> point)
    {
        var y = new BigInteger(point[33..65], isUnsigned: true, isBigEndian: true);
        byte[] negated = point.ToArray();
        (P - y).TryWriteBytes(negated.AsSpan(33, 32), out _, isUnsigned: true, isBigEndian: true);
        return negated;
    }

    /// <summary>The same point with Y increased by one: off the curve, X and Y still in range.</summary>
    public static byte[] OffCurve(ReadOnlySpan<byte> point)
    {
        var y = new BigInteger(point[33..65], isUnsigned: true, isBigEndian: true);
        byte[] moved = point.ToArray();
        Array.Clear(moved, 33, 32);
        ((y + 1) % P).TryWriteBytes(moved.AsSpan(33, 32), out _, isUnsigned: true, isBigEndian: true);
        return moved;
    }
}
