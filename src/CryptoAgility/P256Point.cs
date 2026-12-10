using System.Numerics;
using System.Security.Cryptography;

namespace CryptoAgility;

/// <summary>
/// Validates an uncompressed P-256 public key (0x04 ‖ X ‖ Y) before any key agreement uses it.
/// </summary>
/// <remarks>
/// <para>
/// Key-wrapping threat T4 (invalid-curve attack): on read the ephemeral point comes from the
/// envelope header, and ECDH with the recipient's static private key runs before the AEAD tag
/// is checked. The recipe checks the point itself rather than relying on the platform's import
/// to do so. Copied from the key-wrapping recipe, not referenced, so each recipe lifts alone.
/// </para>
/// <para>
/// This is input validation on public data, not a primitive: no key agreement, signature or
/// cipher is implemented here. <see cref="BigInteger"/> is not constant-time, which is fine
/// because every value it sees is public. P-256 has cofactor 1, so a point on the curve is in
/// the prime-order group; the identity has no uncompressed encoding, so the prefix check
/// excludes it.
/// </para>
/// </remarks>
internal static class P256Point
{
    public const int Size = 65;

    // FIPS 186-5 / SEC 2 domain parameters for P-256: y² = x³ − 3x + b (mod p).
    private static readonly BigInteger P = ParseHex("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF");
    private static readonly BigInteger B = ParseHex("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B");

    public static bool IsValidUncompressed(ReadOnlySpan<byte> point)
    {
        if (point.Length != Size || point[0] != 0x04)
        {
            return false;
        }

        var x = new BigInteger(point[1..33], isUnsigned: true, isBigEndian: true);
        var y = new BigInteger(point[33..65], isUnsigned: true, isBigEndian: true);
        if (x >= P || y >= P)
        {
            return false;
        }

        BigInteger left = BigInteger.ModPow(y, 2, P);
        BigInteger right = Mod((BigInteger.ModPow(x, 3, P) - (3 * x) + B), P);
        return left == right;
    }

    /// <summary>Encodes a P-256 public point uncompressed, left-padding each coordinate to 32 bytes.</summary>
    public static byte[] Encode(ECPoint q)
    {
        byte[] point = new byte[Size];
        point[0] = 0x04;
        q.X.AsSpan().CopyTo(point.AsSpan(1 + 32 - q.X!.Length, q.X.Length));
        q.Y.AsSpan().CopyTo(point.AsSpan(33 + 32 - q.Y!.Length, q.Y.Length));
        return point;
    }

    /// <summary>The inverse of <see cref="Encode"/>, for a point already validated.</summary>
    public static ECParameters Decode(ReadOnlySpan<byte> point) => new()
    {
        Curve = ECCurve.NamedCurves.nistP256,
        Q = new ECPoint { X = point[1..33].ToArray(), Y = point[33..65].ToArray() },
    };

    private static BigInteger Mod(BigInteger value, BigInteger modulus)
    {
        BigInteger remainder = value % modulus;
        return remainder.Sign < 0 ? remainder + modulus : remainder;
    }

    private static BigInteger ParseHex(string hex) =>
        new(Convert.FromHexString(hex), isUnsigned: true, isBigEndian: true);
}
