using System.Security.Cryptography;
using Xunit;

namespace TinkStreamingAead.Tests;

/// <summary>
/// Tests for the exact-segment-boundary case (plaintext is an exact multiple of
/// the segment plaintext capacity). In Tink's canonical wire format, such a
/// plaintext is encoded as a single <b>full final segment</b> with the
/// last-segment flag set — there is NO trailing empty segment.
/// (See <c>tink_ct_exactly_seg0.bin</c>, which is exactly 1,048,576 bytes:
/// 40-byte header + 1,048,520 ciphertext + 16-byte tag.)
///
/// These tests exercise the paths that historically diverged from that format:
/// the lazy decrypt stream (must detect a full final segment as "last") and the
/// lazy encrypt stream (must emit the canonical full-final-segment form rather
/// than an extra empty segment).
/// </summary>
public class SegmentBoundaryInteropTests
{
    private static readonly byte[] Key = TestHelpers.CreateTestKey(0x5E); // deterministic per-suite key

    // Well-known interop key matching generate_tink_vectors.py / TinkInteropTests
    private static readonly byte[] TinkKey = TestHelpers.HexDecode(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");

    private static string TestDataPath(string file) =>
        Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "TestData", file);

    // Plaintext sizes whose final segment is exactly full.
    public static readonly TheoryData<long> ExactMultipleSizes = new()
    {
        Aes256GcmHkdf1MB.Seg0Plaintext,                                       // one full seg0
        Aes256GcmHkdf1MB.Seg0Plaintext + Aes256GcmHkdf1MB.PlaintextSegment,   // seg0 + one full seg
        Aes256GcmHkdf1MB.Seg0Plaintext + 2 * Aes256GcmHkdf1MB.PlaintextSegment,
    };

    // ── Lazy decrypt must handle a full final segment (Tink/blocking format) ──

    [Fact]
    public void LazyDecrypt_RealTinkExactlySeg0_FullFinalSegment()
    {
        byte[] ciphertext = File.ReadAllBytes(TestDataPath("tink_ct_exactly_seg0.bin"));
        Assert.Equal(1_048_576, ciphertext.Length); // single full final segment, no trailing empty segment

        byte[] expected = System.Text.Encoding.UTF8.GetBytes(
            new string('X', Aes256GcmHkdf1MB.Seg0Plaintext));

        using var msCipher = new MemoryStream(ciphertext);
        using var dec = Aes256GcmHkdf1MB.CreateDecryptStream(TinkKey, msCipher);
        byte[] actual = TestHelpers.ReadAll(dec);

        Assert.True(TestHelpers.FixedTimeEquals(expected, actual),
            $"Lazy decrypt of a full final segment failed ({expected.Length} bytes).");
    }

    [Theory]
    [MemberData(nameof(ExactMultipleSizes))]
    public void LazyDecrypt_BlockingEncryptedExactMultiple_RoundTrips(long size)
    {
        byte[] plain = TestHelpers.CreatePlaintext(size);

        // Encrypt with the blocking API → canonical format (full final segment).
        byte[] cipher;
        using (var ms = new MemoryStream())
        {
            Aes256GcmHkdf1MB.Encrypt(Key, new MemoryStream(plain), ms);
            cipher = ms.ToArray();
        }

        // Decrypt with the lazy stream → must detect the full final segment as last.
        using var dec = Aes256GcmHkdf1MB.CreateDecryptStream(Key, new MemoryStream(cipher));
        byte[] actual = TestHelpers.ReadAll(dec);

        Assert.True(TestHelpers.FixedTimeEquals(plain, actual),
            $"Lazy decrypt of blocking exact-multiple ciphertext failed ({size} bytes).");
    }

    [Theory]
    [MemberData(nameof(ExactMultipleSizes))]
    public void LazyDecrypt_BlockingEncryptedExactMultiple_IncrementalReads(long size)
    {
        byte[] plain = TestHelpers.CreatePlaintext(size);
        byte[] cipher;
        using (var ms = new MemoryStream())
        {
            Aes256GcmHkdf1MB.Encrypt(Key, new MemoryStream(plain), ms);
            cipher = ms.ToArray();
        }

        using var dec = Aes256GcmHkdf1MB.CreateDecryptStream(Key, new MemoryStream(cipher));
        byte[] actual = new byte[size];
        int offset = 0;
        var rng = new Random(7);
        while (offset < actual.Length)
        {
            int ask = Math.Min(rng.Next(1, 9973), actual.Length - offset);
            int n = dec.Read(actual, offset, ask);
            if (n == 0) break;
            offset += n;
        }

        Assert.Equal(size, offset);
        Assert.True(TestHelpers.FixedTimeEquals(plain, actual));
    }

    // ── Lazy encrypt must emit the canonical full-final-segment form ──────────

    [Theory]
    [InlineData(0L)]
    [InlineData(1L)]
    [InlineData(100L)]
    public void LazyEncrypt_Length_MatchesCanonical_SmallSizes(long size) => AssertLazyEncryptLength(size);

    [Theory]
    [MemberData(nameof(ExactMultipleSizes))]
    public void LazyEncrypt_Length_MatchesCanonical_ExactMultiples(long size) => AssertLazyEncryptLength(size);

    [Fact]
    public void LazyEncrypt_Length_MatchesCanonical_Seg0PlusOne()
        => AssertLazyEncryptLength(Aes256GcmHkdf1MB.Seg0Plaintext + 1);

    /// <summary>
    /// The lazy encrypt stream must produce a ciphertext of exactly the same
    /// length as the blocking API and <see cref="Aes256GcmHkdf1MB.GetCiphertextLength"/>.
    /// For exact-multiple plaintexts this catches the "extra empty segment" bug.
    /// </summary>
    private static void AssertLazyEncryptLength(long size)
    {
        byte[] plain = TestHelpers.CreatePlaintext(size);

        long predicted = Aes256GcmHkdf1MB.GetCiphertextLength(size);

        // Blocking reference output length.
        long blockingLen;
        using (var ms = new MemoryStream())
        {
            Aes256GcmHkdf1MB.Encrypt(Key, new MemoryStream(plain), ms);
            blockingLen = ms.Length;
        }
        Assert.Equal(predicted, blockingLen);

        // Lazy output length.
        var msLazy = new MemoryStream();
        using (var enc = Aes256GcmHkdf1MB.CreateEncryptStream(Key, new NonDisposing(msLazy)))
        {
            if (size > 0) enc.Write(plain, 0, plain.Length);
        }
        long lazyLen = msLazy.Length;

        Assert.True(predicted == lazyLen,
            $"Lazy encrypt length {lazyLen} != canonical {predicted} for {size} bytes " +
            $"(diff {lazyLen - predicted}). Lazy stream must not emit an extra empty trailing segment.");
    }

    // ── Lazy-encrypt output is decryptable by the blocking API and vice versa ─

    [Theory]
    [MemberData(nameof(ExactMultipleSizes))]
    public void LazyEncrypt_ExactMultiple_DecryptsWithBlocking(long size)
    {
        byte[] plain = TestHelpers.CreatePlaintext(size);

        var ms = new MemoryStream();
        using (var enc = Aes256GcmHkdf1MB.CreateEncryptStream(Key, new NonDisposing(ms)))
        {
            enc.Write(plain, 0, plain.Length);
        }
        byte[] cipher = ms.ToArray();

        using var msPlain = new MemoryStream();
        Aes256GcmHkdf1MB.Decrypt(Key, new MemoryStream(cipher), msPlain);
        Assert.True(TestHelpers.FixedTimeEquals(plain, msPlain.ToArray()));
    }

    [Theory]
    [MemberData(nameof(ExactMultipleSizes))]
    public void LazyEncrypt_ExactMultiple_DecryptsWithLazy(long size)
    {
        byte[] plain = TestHelpers.CreatePlaintext(size);

        var ms = new MemoryStream();
        using (var enc = Aes256GcmHkdf1MB.CreateEncryptStream(Key, new NonDisposing(ms)))
        {
            enc.Write(plain, 0, plain.Length);
        }
        byte[] cipher = ms.ToArray();

        using var dec = Aes256GcmHkdf1MB.CreateDecryptStream(Key, new MemoryStream(cipher));
        Assert.True(TestHelpers.FixedTimeEquals(plain, TestHelpers.ReadAll(dec)));
    }

    /// <summary>Wraps a stream but does not dispose it (so the caller can read it back).</summary>
    private sealed class NonDisposing : Stream
    {
        private readonly Stream _inner;
        public NonDisposing(Stream inner) => _inner = inner;
        public override bool CanRead => _inner.CanRead;
        public override bool CanSeek => _inner.CanSeek;
        public override bool CanWrite => _inner.CanWrite;
        public override long Length => _inner.Length;
        public override long Position { get => _inner.Position; set => _inner.Position = value; }
        public override void Flush() => _inner.Flush();
        public override int Read(byte[] b, int o, int c) => _inner.Read(b, o, c);
        public override long Seek(long o, SeekOrigin org) => _inner.Seek(o, org);
        public override void SetLength(long v) => _inner.SetLength(v);
        public override void Write(byte[] b, int o, int c) => _inner.Write(b, o, c);
        protected override void Dispose(bool disposing) { /* do not dispose inner */ }
    }
}
