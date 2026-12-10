using System.Numerics;

namespace CryptoAgility.Tests;

/// <summary>Test-side arithmetic on uncompressed P-256 points (0x04 ‖ X ‖ Y), on public data only.</summary>
internal static class P256TestPoints
{
    // FIPS 186-5 / SEC 2: the P-256 field prime.
    private static readonly BigInteger P = new(
        Convert.FromHexString("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF"),
        isUnsigned: true,
        isBigEndian: true);

    /// <summary>The negation of a point: same X, Y replaced by p − Y.</summary>
    public static byte[] Negate(ReadOnlySpan<byte> point) => WithY(point, y => P - y);

    /// <summary>The same point with Y increased by one: off the curve, X and Y still in range.</summary>
    public static byte[] OffCurve(ReadOnlySpan<byte> point) => WithY(point, y => (y + 1) % P);

    private static byte[] WithY(ReadOnlySpan<byte> point, Func<BigInteger, BigInteger> change)
    {
        var y = new BigInteger(point[33..65], isUnsigned: true, isBigEndian: true);
        byte[] result = point.ToArray();
        WriteCoordinate(change(y), result.AsSpan(33, 32));
        return result;
    }

    // A coordinate is a fixed 32-byte big-endian field: a shorter number is left-padded with zeros.
    private static void WriteCoordinate(BigInteger value, Span<byte> destination)
    {
        int length = value.GetByteCount(isUnsigned: true);
        destination.Clear();
        value.TryWriteBytes(destination[(32 - length)..], out _, isUnsigned: true, isBigEndian: true);
    }
}
