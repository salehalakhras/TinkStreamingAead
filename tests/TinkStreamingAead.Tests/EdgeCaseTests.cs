using System.Security.Cryptography;
using Xunit;

namespace TinkStreamingAead.Tests;

/// <summary>
/// Edge case and error handling tests.
/// Verifies proper exceptions and behavior for invalid inputs.
/// </summary>
public class EdgeCaseTests
{
    private static readonly byte[] Key = TestHelpers.CreateTestKey();

    // ── Input Validation ──────────────────────────────────────────────────

    [Fact]
    public void Encrypt_NullKey_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() =>
            Aes256GcmHkdf1MB.Encrypt(null!, Stream.Null, Stream.Null));
    }

    [Fact]
    public void Encrypt_NullPlaintext_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() =>
            Aes256GcmHkdf1MB.Encrypt(Key, null!, Stream.Null));
    }

    [Fact]
    public void Encrypt_NullCiphertext_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() =>
            Aes256GcmHkdf1MB.Encrypt(Key, Stream.Null, null!));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(16)]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(64)]
    public void Encrypt_WrongKeySize_ThrowsArgumentException(int keySize)
    {
        byte[] badKey = new byte[keySize];
        Assert.Throws<ArgumentException>(() =>
            Aes256GcmHkdf1MB.Encrypt(badKey, Stream.Null, Stream.Null));
    }

    [Fact]
    public void Decrypt_NullKey_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() =>
            Aes256GcmHkdf1MB.Decrypt(null!, Stream.Null, Stream.Null));
    }

    [Fact]
    public void Decrypt_NullCiphertext_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() =>
            Aes256GcmHkdf1MB.Decrypt(Key, null!, Stream.Null));
    }

    [Fact]
    public void Decrypt_NullPlaintext_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() =>
            Aes256GcmHkdf1MB.Decrypt(Key, Stream.Null, null!));
    }

    // ── Malformed Ciphertext ──────────────────────────────────────────────

    [Fact]
    public void Decrypt_EmptyStream_ThrowsCryptographicException()
    {
        using var msEmpty = new MemoryStream(Array.Empty<byte>());
        using var msOut = new MemoryStream();
        Assert.Throws<CryptographicException>(() =>
            Aes256GcmHkdf1MB.Decrypt(Key, msEmpty, msOut));
    }

    [Fact]
    public void Decrypt_TooShortHeader_ThrowsCryptographicException()
    {
        using var msCipher = new MemoryStream(new byte[10]); // < 40 header
        using var msPlain = new MemoryStream();
        Assert.Throws<CryptographicException>(() =>
            Aes256GcmHkdf1MB.Decrypt(Key, msCipher, msPlain));
    }

    [Fact]
    public void Decrypt_WrongHeaderLengthByte_ThrowsCryptographicException()
    {
        // Header first byte should be 0x28 (40), but we use 0x18 (24)
        byte[] badHeader = new byte[Aes256GcmHkdf1MB.HeaderLen];
        badHeader[0] = 0x18; // Wrong length

        using var msCipher = new MemoryStream(badHeader);
        using var msPlain = new MemoryStream();
        Assert.Throws<CryptographicException>(() =>
            Aes256GcmHkdf1MB.Decrypt(Key, msCipher, msPlain));
    }

    [Fact]
    public void Decrypt_TruncatedSegment_MissingTag_ThrowsException()
    {
        // Encrypt some data
        byte[] plain = TestHelpers.CreatePlaintext(5000);
        byte[] cipher;
        using (var ms = new MemoryStream())
        {
            Aes256GcmHkdf1MB.Encrypt(Key, new MemoryStream(plain), ms);
            cipher = ms.ToArray();
        }

        // Truncate: remove 8 bytes from the end (partial tag)
        byte[] truncated = new byte[cipher.Length - 8];
        Array.Copy(cipher, truncated, truncated.Length);

        using var msCipher = new MemoryStream(truncated);
        using var msPlain = new MemoryStream();
        Assert.ThrowsAny<Exception>(() =>
            Aes256GcmHkdf1MB.Decrypt(Key, msCipher, msPlain));
    }

    [Fact]
    public void Decrypt_CorruptedCiphertext_ThrowsCryptographicException()
    {
        // Encrypt data
        byte[] plain = TestHelpers.CreatePlaintext(5000);
        byte[] cipher;
        using (var ms = new MemoryStream())
        {
            Aes256GcmHkdf1MB.Encrypt(Key, new MemoryStream(plain), ms);
            cipher = ms.ToArray();
        }

        // Corrupt a byte in the ciphertext (not header)
        cipher[Aes256GcmHkdf1MB.HeaderLen + 10] ^= 0xFF;

        using var msCipher = new MemoryStream(cipher);
        using var msPlain = new MemoryStream();
        Assert.ThrowsAny<Exception>(() =>
            Aes256GcmHkdf1MB.Decrypt(Key, msCipher, msPlain));
    }

    [Fact]
    public void Decrypt_CorruptedAssociatedData_ThrowsException()
    {
        byte[] plain = TestHelpers.CreatePlaintext(5000);
        byte[] aad = System.Text.Encoding.UTF8.GetBytes("my-aad");

        byte[] cipher;
        using (var ms = new MemoryStream())
        {
            Aes256GcmHkdf1MB.Encrypt(Key, new MemoryStream(plain), ms, aad);
            cipher = ms.ToArray();
        }

        // Decrypt with no associated data
        using var msCipher = new MemoryStream(cipher);
        using var msPlain = new MemoryStream();
        Assert.ThrowsAny<Exception>(() =>
            Aes256GcmHkdf1MB.Decrypt(Key, msCipher, msPlain)); // No AAD passed
    }

    [Fact]
    public void Decrypt_OnlyHeader_NoSegments_ThrowsException()
    {
        // A *valid* 40-byte header (correct length byte + random salt/nonce-prefix)
        // followed by zero segments. This is the case that matters: ReadHeader must
        // succeed, so the missing-segment detection — not a bad header length — is
        // what has to reject it. (Fill the random bytes first, THEN stamp the length
        // byte, otherwise NextBytes clobbers it and the test silently checks the wrong
        // path.)
        byte[] headerOnly = new byte[Aes256GcmHkdf1MB.HeaderLen];
        new Random(42).NextBytes(headerOnly);
        headerOnly[0] = (byte)Aes256GcmHkdf1MB.HeaderLen; // Valid header length

        using var msCipher = new MemoryStream(headerOnly);
        using var msPlain = new MemoryStream();
        // Header-only means no segment data at all, which is truncated
        Assert.Throws<CryptographicException>(() =>
            Aes256GcmHkdf1MB.Decrypt(Key, msCipher, msPlain));
    }

    [Fact]
    public async Task DecryptAsync_OnlyHeader_NoSegments_ThrowsException()
    {
        byte[] headerOnly = new byte[Aes256GcmHkdf1MB.HeaderLen];
        new Random(42).NextBytes(headerOnly);
        headerOnly[0] = (byte)Aes256GcmHkdf1MB.HeaderLen;

        using var msCipher = new MemoryStream(headerOnly);
        using var msPlain = new MemoryStream();
        await Assert.ThrowsAsync<CryptographicException>(async () =>
            await Aes256GcmHkdf1MB.DecryptAsync(Key, msCipher, msPlain));
    }

    [Fact]
    public void CreateDecryptStream_OnlyHeader_NoSegments_ThrowsException()
    {
        byte[] headerOnly = new byte[Aes256GcmHkdf1MB.HeaderLen];
        new Random(42).NextBytes(headerOnly);
        headerOnly[0] = (byte)Aes256GcmHkdf1MB.HeaderLen;

        using var msCipher = new MemoryStream(headerOnly);
        using var decryptor = Aes256GcmHkdf1MB.CreateDecryptStream(Key, msCipher);
        Assert.Throws<CryptographicException>(() =>
        {
            using var msPlain = new MemoryStream();
            decryptor.CopyTo(msPlain);
        });
    }

    [Fact]
    public void Decrypt_EmptyPlaintext_RoundTrips()
    {
        // The fix must NOT reject a *legitimate* empty ciphertext (header + tag-only
        // final segment = 56 bytes); only a header-only (40-byte) stream is invalid.
        byte[] cipher;
        using (var ms = new MemoryStream())
        {
            Aes256GcmHkdf1MB.Encrypt(Key, new MemoryStream(Array.Empty<byte>()), ms);
            cipher = ms.ToArray();
        }
        Assert.Equal(Aes256GcmHkdf1MB.HeaderLen + Aes256GcmHkdf1MB.TagSize, cipher.Length);

        using var msCipher = new MemoryStream(cipher);
        using var msPlain = new MemoryStream();
        Aes256GcmHkdf1MB.Decrypt(Key, msCipher, msPlain);
        Assert.Empty(msPlain.ToArray());
    }

    // ── CreateEncryptStream / CreateDecryptStream Validation ───────────────

    [Fact]
    public void CreateEncryptStream_NullKey_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() =>
            Aes256GcmHkdf1MB.CreateEncryptStream(null!, Stream.Null));
    }

    [Fact]
    public void CreateEncryptStream_NullStream_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() =>
            Aes256GcmHkdf1MB.CreateEncryptStream(Key, null!));
    }

    [Fact]
    public void CreateEncryptStream_WrongKeySize_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() =>
            Aes256GcmHkdf1MB.CreateEncryptStream(new byte[16], Stream.Null));
    }

    [Fact]
    public void CreateDecryptStream_NullKey_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() =>
            Aes256GcmHkdf1MB.CreateDecryptStream(null!, Stream.Null));
    }

    [Fact]
    public void CreateDecryptStream_NullStream_ThrowsArgumentNullException()
    {
        Assert.Throws<ArgumentNullException>(() =>
            Aes256GcmHkdf1MB.CreateDecryptStream(Key, null!));
    }

    // ── Async Validation ──────────────────────────────────────────────────

    [Fact]
    public async Task EncryptAsync_NullKey_ThrowsArgumentNullException()
    {
        await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await Aes256GcmHkdf1MB.EncryptAsync(null!, Stream.Null, Stream.Null));
    }

    [Fact]
    public async Task EncryptAsync_NullPlaintext_ThrowsArgumentNullException()
    {
        await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await Aes256GcmHkdf1MB.EncryptAsync(Key, null!, Stream.Null));
    }

    [Fact]
    public async Task EncryptAsync_NullCiphertext_ThrowsArgumentNullException()
    {
        await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await Aes256GcmHkdf1MB.EncryptAsync(Key, Stream.Null, null!));
    }

    [Fact]
    public async Task DecryptAsync_NullKey_ThrowsArgumentNullException()
    {
        await Assert.ThrowsAsync<ArgumentNullException>(async () =>
            await Aes256GcmHkdf1MB.DecryptAsync(null!, Stream.Null, Stream.Null));
    }

    [Fact]
    public async Task DecryptAsync_WrongKeySize_ThrowsArgumentException()
    {
        await Assert.ThrowsAsync<ArgumentException>(async () =>
            await Aes256GcmHkdf1MB.DecryptAsync(new byte[16], Stream.Null, Stream.Null));
    }

    // ── Segment Counter Boundary ──────────────────────────────────────────

    [Fact]
    public void Encrypt_ProducesCorrectCiphertextSize()
    {
        long[] testSizes = { 0, 1, 100, Aes256GcmHkdf1MB.Seg0Plaintext,
                            Aes256GcmHkdf1MB.Seg0Plaintext + 1,
                            Aes256GcmHkdf1MB.Seg0Plaintext + Aes256GcmHkdf1MB.PlaintextSegment };

        foreach (long size in testSizes)
        {
            byte[] plain = TestHelpers.CreatePlaintext(size);
            using var ms = new MemoryStream();
            Aes256GcmHkdf1MB.Encrypt(Key, new MemoryStream(plain), ms);

            long expectedSize = CalculateExpectedCiphertextSize(size);
            Assert.Equal(expectedSize, ms.Length);
        }
    }

    // ── Segment Counter Overflow Guard ────────────────────────────────────

    [Fact]
    public void EnsureCanAdvanceSegment_AtMaxValue_Throws()
    {
        // Advancing past uint.MaxValue would wrap the 32-bit segment counter and
        // reuse an AES-GCM nonce with the same derived key — must fail fast.
        Assert.Throws<InvalidOperationException>(() =>
            Aes256GcmHkdf1MB.EnsureCanAdvanceSegment(uint.MaxValue));
    }

    [Theory]
    [InlineData(0u)]
    [InlineData(1u)]
    [InlineData(uint.MaxValue - 1)]
    public void EnsureCanAdvanceSegment_BelowMax_DoesNotThrow(uint seg)
    {
        // Every successful multi-segment encryption passes its counter through this
        // guard, so the no-throw path is also exercised indirectly by the round-trip tests.
        Aes256GcmHkdf1MB.EnsureCanAdvanceSegment(seg);
    }

    // ── Helpers ───────────────────────────────────────────────────────────

    /// <summary>
    /// Calculates expected ciphertext size based on the segment structure.
    /// </summary>
    private static long CalculateExpectedCiphertextSize(long plaintextSize)
    {
        const long seg0 = Aes256GcmHkdf1MB.Seg0Plaintext;
        const long seg = Aes256GcmHkdf1MB.PlaintextSegment;
        const long tag = Aes256GcmHkdf1MB.TagSize;
        const long hdr = Aes256GcmHkdf1MB.HeaderLen;

        if (plaintextSize == 0)
            return hdr + tag; // empty last segment with just a tag

        long result = hdr;
        long remaining = plaintextSize;

        // Segment 0
        if (remaining <= seg0)
        {
            result += remaining + tag;
            return result;
        }
        result += seg0 + tag;
        remaining -= seg0;

        // Full segments
        long fullSegs = remaining / seg;
        result += fullSegs * (seg + tag);
        remaining -= fullSegs * seg;

        // Last segment
        if (remaining > 0)
            result += remaining + tag;

        return result;
    }
}
