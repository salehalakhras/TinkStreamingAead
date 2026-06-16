using Xunit;

namespace TinkStreamingAead.Tests;

/// <summary>
/// Round-trip encryption/decryption tests (synchronous).
/// Verifies data encrypted by the library can be decrypted by the library.
/// </summary>
public class RoundTripTests
{
    private static readonly byte[] Key = TestHelpers.CreateTestKey();

    [Fact]
    public void Empty_Plaintext()
    {
        var plain = Array.Empty<byte>();
        using var msCipher = new MemoryStream();
        Aes256GcmHkdf1MB.Encrypt(Key, new MemoryStream(plain), msCipher);

        msCipher.Position = 0;
        using var msPlain = new MemoryStream();
        Aes256GcmHkdf1MB.Decrypt(Key, msCipher, msPlain);

        Assert.Equal(plain, msPlain.ToArray());
    }

    [Fact]
    public void OneByte_Plaintext()
    {
        RoundTrip(1);
    }

    [Fact]
    public void Small_Plaintext_100Bytes()
    {
        RoundTrip(100);
    }

    [Fact]
    public void Small_Plaintext_1024Bytes()
    {
        RoundTrip(1024);
    }

    [Fact]
    public void Exactly_OneFullSegment_Seg0()
    {
        // Segment 0 plaintext max = 1,048,520 bytes
        RoundTrip(Aes256GcmHkdf1MB.Seg0Plaintext);
    }

    [Fact]
    public void OneByteLess_ThanFullSeg0()
    {
        RoundTrip(Aes256GcmHkdf1MB.Seg0Plaintext - 1);
    }

    [Fact]
    public void OneByteMore_ThanFullSeg0()
    {
        // This creates 2 segments: full seg0 + 1 byte in seg1
        RoundTrip(Aes256GcmHkdf1MB.Seg0Plaintext + 1);
    }

    [Fact]
    public void Exactly_OneRegularSegment()
    {
        // Segment 1+ plaintext max = 1,048,560 bytes
        RoundTrip(Aes256GcmHkdf1MB.Seg0Plaintext + Aes256GcmHkdf1MB.PlaintextSegment);
    }

    [Fact]
    public void Exactly_TwoRegularSegments()
    {
        RoundTrip(Aes256GcmHkdf1MB.Seg0Plaintext + 2 * Aes256GcmHkdf1MB.PlaintextSegment);
    }

    [Fact]
    public void Exactly_ThreeSegments_Total()
    {
        // seg0 full + seg1 full + seg2 full
        RoundTrip(Aes256GcmHkdf1MB.Seg0Plaintext + 2 * Aes256GcmHkdf1MB.PlaintextSegment);
    }

    [Fact]
    public void FiveMiB_LargeData()
    {
        RoundTrip(5 * 1024 * 1024);
    }

    [Fact]
    public void With_AssociatedData()
    {
        byte[] plain = TestHelpers.CreatePlaintext(5000);
        byte[] aad = System.Text.Encoding.UTF8.GetBytes("my-associated-data-context");

        using var msCipher = new MemoryStream();
        Aes256GcmHkdf1MB.Encrypt(Key, new MemoryStream(plain), msCipher, aad);

        msCipher.Position = 0;
        using var msPlain = new MemoryStream();
        Aes256GcmHkdf1MB.Decrypt(Key, msCipher, msPlain, aad);

        Assert.Equal(plain, msPlain.ToArray());
    }

    [Fact]
    public void Wrong_AssociatedData_Fails()
    {
        byte[] plain = TestHelpers.CreatePlaintext(5000);
        byte[] encryptAad = System.Text.Encoding.UTF8.GetBytes("correct-aad");
        byte[] decryptAad = System.Text.Encoding.UTF8.GetBytes("wrong-aad");

        using var msCipher = new MemoryStream();
        Aes256GcmHkdf1MB.Encrypt(Key, new MemoryStream(plain), msCipher, encryptAad);

        msCipher.Position = 0;
        using var msPlain = new MemoryStream();
        Assert.ThrowsAny<Exception>(() =>
            Aes256GcmHkdf1MB.Decrypt(Key, msCipher, msPlain, decryptAad));
    }

    [Fact]
    public void MultipleRounds_WithDifferentKeys()
    {
        for (int i = 0; i < 10; i++)
        {
            byte[] key = TestHelpers.CreateTestKey(i);
            byte[] plain = TestHelpers.CreatePlaintext(1000 + i * 100, i);
            RoundTrip(key, plain);
        }
    }

    [Fact]
    public void PatternData_PreservesExactBytes()
    {
        byte[] plain = TestHelpers.CreatePatternPlaintext(Aes256GcmHkdf1MB.Seg0Plaintext + 5000);
        RoundTrip(Key, plain);
    }

    // ── Helpers ───────────────────────────────────────────────────────────

    private static void RoundTrip(long plaintextSize)
    {
        byte[] plain = TestHelpers.CreatePlaintext(plaintextSize);
        RoundTrip(Key, plain);
    }

    private static void RoundTrip(byte[] key, byte[] plaintext)
    {
        using var msCipher = new MemoryStream();
        Aes256GcmHkdf1MB.Encrypt(key, new MemoryStream(plaintext), msCipher);

        msCipher.Position = 0;
        using var msPlain = new MemoryStream();
        Aes256GcmHkdf1MB.Decrypt(key, msCipher, msPlain);

        byte[] decrypted = msPlain.ToArray();
        Assert.Equal(plaintext.Length, decrypted.Length);
        Assert.True(TestHelpers.FixedTimeEquals(plaintext, decrypted),
            $"Round-trip failed for {plaintext.Length} bytes. First mismatch at: {FindFirstMismatch(plaintext, decrypted)}");
    }

    private static string FindFirstMismatch(byte[] expected, byte[] actual)
    {
        for (int i = 0; i < Math.Min(expected.Length, actual.Length); i++)
            if (expected[i] != actual[i])
                return $"byte {i}: expected 0x{expected[i]:X2}, got 0x{actual[i]:X2}";
        if (expected.Length != actual.Length)
            return $"length mismatch: expected {expected.Length}, got {actual.Length}";
        return "none (identical)";
    }
}
