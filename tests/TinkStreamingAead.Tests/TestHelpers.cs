using System.Security.Cryptography;

namespace TinkStreamingAead.Tests;

/// <summary>
/// Shared test utilities for TinkStreamingAead tests.
/// </summary>
public static class TestHelpers
{
    /// <summary>Decodes a hex string to a byte array.</summary>
    public static byte[] HexDecode(string hex)
    {
        hex = hex.Replace(" ", "").Replace("\n", "").Replace("\r", "");
        if (hex.Length % 2 != 0)
            throw new ArgumentException("Hex string must have even length.");
        byte[] bytes = new byte[hex.Length / 2];
        for (int i = 0; i < bytes.Length; i++)
            bytes[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
        return bytes;
    }

    /// <summary>Encodes a byte array to a hex string.</summary>
    public static string HexEncode(byte[] bytes)
        => BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();

    /// <summary>Creates a deterministic 32-byte test key.</summary>
    public static byte[] CreateTestKey(int seed = 42)
    {
        byte[] key = new byte[32];
        new Random(seed).NextBytes(key);
        return key;
    }

    /// <summary>Creates a deterministic plaintext of given size.</summary>
    public static byte[] CreatePlaintext(long size, int seed = 12345)
    {
        byte[] data = new byte[size];
        // Use a simple deterministic pattern based on position
        for (long i = 0; i < size; i++)
            data[i] = (byte)((i * 7 + seed) % 251 + 1); // avoid zeros for better testing
        return data;
    }

    /// <summary>
    /// Creates a deterministic plaintext that's easy to verify.
    /// Uses repeating 0x00-0xFF pattern.
    /// </summary>
    public static byte[] CreatePatternPlaintext(long size)
    {
        byte[] data = new byte[size];
        for (long i = 0; i < size; i++)
            data[i] = (byte)(i & 0xFF);
        return data;
    }

    /// <summary>Reads all bytes from a stream.</summary>
    public static byte[] ReadAll(Stream stream)
    {
        using var ms = new MemoryStream();
        stream.CopyTo(ms);
        return ms.ToArray();
    }

    /// <summary>Returns true if two byte arrays are equal using constant-time comparison.</summary>
    public static bool FixedTimeEquals(byte[]? a, byte[]? b)
    {
        if (a is null && b is null) return true;
        if (a is null || b is null) return false;
        if (a.Length != b.Length) return false;
#if NET6_0_OR_GREATER
        return CryptographicOperations.FixedTimeEquals(a, b);
#else
        // Constant-time comparison for .NET Framework
        int result = 0;
        for (int i = 0; i < a.Length; i++)
            result |= a[i] ^ b[i];
        return result == 0;
#endif
    }
}
