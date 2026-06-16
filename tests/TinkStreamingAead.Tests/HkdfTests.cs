using System.Security.Cryptography;
using Xunit;

namespace TinkStreamingAead.Tests;

/// <summary>
/// Unit tests for the <see cref="Hkdf"/> class, validated against
/// RFC 5869 test vectors (Appendix A).
/// </summary>
public class HkdfTests
{
    #region RFC 5869 Test Vectors (SHA-256)

    // Test Case 1: Basic test case with SHA-256
    private static readonly byte[] Ikm1 = HexDecode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    private static readonly byte[] Salt1 = HexDecode("000102030405060708090a0b0c");
    private static readonly byte[] Info1 = HexDecode("f0f1f2f3f4f5f6f7f8f9");
    private const int Length1 = 42;
    private static readonly byte[] ExpectedOkm1 = HexDecode(
        "3cb25f25faacd57a90434f64d0362f2a" +
        "2d2d0a90cf1a5a4c5db02d56ecc4c5bf" +
        "34007208d5b887185865");

    // Test Case 2: Test with SHA-256 and longer inputs/outputs
    private static readonly byte[] Ikm2 = HexDecode(
        "000102030405060708090a0b0c0d0e0f" +
        "101112131415161718191a1b1c1d1e1f" +
        "202122232425262728292a2b2c2d2e2f" +
        "303132333435363738393a3b3c3d3e3f" +
        "404142434445464748494a4b4c4d4e4f");
    private static readonly byte[] Salt2 = HexDecode(
        "606162636465666768696a6b6c6d6e6f" +
        "707172737475767778797a7b7c7d7e7f" +
        "808182838485868788898a8b8c8d8e8f" +
        "909192939495969798999a9b9c9d9e9f" +
        "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf");
    private static readonly byte[] Info2 = HexDecode(
        "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf" +
        "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf" +
        "d0d1d2d3d4d5d6d7d8d9dadbdcdddedf" +
        "e0e1e2e3e4e5e6e7e8e9eaebecedeeef" +
        "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    private const int Length2 = 82;
    private static readonly byte[] ExpectedOkm2 = HexDecode(
        "b11e398dc80327a1c8e7f78c596a4934" +
        "4f012eda2d4efad8a050cc4c19afa97c" +
        "59045a99cac7827271cb41c65e590e09" +
        "da3275600c2f09b8367793a9aca3db71" +
        "cc30c58179ec3e87c14c01d5c1f3434f" +
        "1d87");

    // Test Case 3: Test with SHA-256 and zero-length salt/info
    private static readonly byte[] Ikm3 = HexDecode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    private static readonly byte[] Salt3 = Array.Empty<byte>();
    private static readonly byte[] Info3 = Array.Empty<byte>();
    private const int Length3 = 42;
    private static readonly byte[] ExpectedOkm3 = HexDecode(
        "8da4e775a563c18f715f802a063c5a31" +
        "b8a11f5c5ee1879ec3454e5f3c738d2d" +
        "9d201395faa4b61a96c8");

    #endregion

    [Fact]
    public void Expand_ZeroLength_ReturnsEmpty()
    {
        byte[] prk = new byte[32];
        byte[] result = Hkdf.Expand(prk, Array.Empty<byte>(), 0);
        Assert.NotNull(result);
        Assert.Empty(result);
    }

    [Fact]
    public void Extract_NullIkm_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() => Hkdf.Extract(new byte[32], null!));
    }

    [Fact]
    public void Expand_NullPrk_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() => Hkdf.Expand(null!, Array.Empty<byte>(), 32));
    }

    [Fact]
    public void Expand_NegativeLength_ThrowsArgumentException()
    {
        byte[] prk = new byte[32];
        Assert.Throws<ArgumentException>(() => Hkdf.Expand(prk, Array.Empty<byte>(), -1));
    }

    [Fact]
    public void Expand_LengthExceedsMaximum_ThrowsArgumentException()
    {
        byte[] prk = new byte[32];
        int tooLarge = 256 * 32; // 8192 > 255*32 = 8160
        Assert.Throws<ArgumentException>(() => Hkdf.Expand(prk, Array.Empty<byte>(), tooLarge));
    }

    [Fact]
    public void Expand_InfoNull_DoesNotThrow()
    {
        byte[] prk = new byte[32];
        byte[] result = Hkdf.Expand(prk, null!, 32);
        Assert.NotNull(result);
        Assert.Equal(32, result.Length);
    }

    [Fact]
    public void Extract_SaltNullOrEmpty_UsesZeroSalt()
    {
        // Salt is null => should use 32 zero bytes
        byte[] prk1 = Hkdf.Extract(null!, Ikm1);
        // Salt is empty => should use 32 zero bytes
        byte[] prk2 = Hkdf.Extract(Array.Empty<byte>(), Ikm1);

        Assert.Equal(32, prk1.Length);
        Assert.Equal(32, prk2.Length);
        // Both should produce the same PRK
        Assert.Equal(prk1, prk2);
    }

    [Fact]
    public void Extract_WithSalt_ProducesDeterministicOutput()
    {
        byte[] prk1 = Hkdf.Extract(Salt1, Ikm1);
        byte[] prk2 = Hkdf.Extract(Salt1, Ikm1);
        Assert.Equal(prk1, prk2);
        Assert.Equal(32, prk1.Length);
    }

    // RFC 5869 Appendix A — Test Case 1
    [Fact]
    public void Rfc5869_TestCase1()
    {
        byte[] prk = Hkdf.Extract(Salt1, Ikm1);
        byte[] okm = Hkdf.Expand(prk, Info1, Length1);
        Assert.Equal(ExpectedOkm1, okm);
    }

    // RFC 5869 Appendix A — Test Case 2
    [Fact]
    public void Rfc5869_TestCase2()
    {
        byte[] prk = Hkdf.Extract(Salt2, Ikm2);
        byte[] okm = Hkdf.Expand(prk, Info2, Length2);
        Assert.Equal(ExpectedOkm2, okm);
    }

    // RFC 5869 Appendix A — Test Case 3
    [Fact]
    public void Rfc5869_TestCase3()
    {
        byte[] prk = Hkdf.Extract(Salt3, Ikm3);
        byte[] okm = Hkdf.Expand(prk, Info3, Length3);
        Assert.Equal(ExpectedOkm3, okm);
    }

    [Fact]
    public void DeriveKey_32ByteOutput_MatchesExtractThenExpand()
    {
        // Verify the convenience method produces the same result as two-step
        byte[] salt = HexDecode("a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf");
        byte[] ikm = HexDecode("deadbeefdeadbeefdeadbeefdeadbeef");
        byte[] info = System.Text.Encoding.ASCII.GetBytes("Tink_Streaming_Aead_AES256_GCM_HKDF_1MB");

        byte[] expected = Hkdf.Expand(Hkdf.Extract(salt, ikm), info, 32);
        byte[] actual = Hkdf.DeriveKey(salt, ikm, info, 32);

        Assert.Equal(expected, actual);
    }

    [Fact]
    public void Expand_OutputLengthExactlyHashLength_ReturnsSingleBlock()
    {
        byte[] prk = new byte[32];
        new Random(42).NextBytes(prk);
        byte[] info = System.Text.Encoding.ASCII.GetBytes("test-info");

        byte[] okm = Hkdf.Expand(prk, info, 32);
        Assert.Equal(32, okm.Length);
    }

    [Fact]
    public void Expand_OutputLengthGreaterThanHashLength_SpansMultipleBlocks()
    {
        byte[] prk = new byte[32];
        new Random(42).NextBytes(prk);
        byte[] info = System.Text.Encoding.ASCII.GetBytes("multi-block-test");

        // Request 80 bytes (spans 3 blocks: 32 + 32 + 16)
        byte[] okm = Hkdf.Expand(prk, info, 80);
        Assert.Equal(80, okm.Length);

        // Verify the first 32 bytes match a single-block expansion
        byte[] singleBlock = Hkdf.Expand(prk, info, 32);
        for (int i = 0; i < 32; i++)
            Assert.Equal(singleBlock[i], okm[i]);
    }

    [Fact]
    public void Expand_DifferentInfo_ProducesDifferentOutput()
    {
        byte[] prk = new byte[32];
        new Random(42).NextBytes(prk);

        byte[] infoA = System.Text.Encoding.ASCII.GetBytes("info-A");
        byte[] infoB = System.Text.Encoding.ASCII.GetBytes("info-B");

        byte[] okmA = Hkdf.Expand(prk, infoA, 32);
        byte[] okmB = Hkdf.Expand(prk, infoB, 32);

        Assert.NotEqual(okmA, okmB);
    }

    #region Helpers

    private static byte[] HexDecode(string hex)
    {
        if (hex.Length % 2 != 0)
            throw new ArgumentException("Hex string must have even length.", nameof(hex));

        byte[] bytes = new byte[hex.Length / 2];
        for (int i = 0; i < bytes.Length; i++)
        {
            bytes[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
        }
        return bytes;
    }

    #endregion
}
