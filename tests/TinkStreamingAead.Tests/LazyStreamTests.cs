using System.IO.Compression;
using Xunit;

namespace TinkStreamingAead.Tests;

/// <summary>
/// Tests for lazy encrypting/decrypting streams, including composition
/// with other stream types (GZipStream, FileStream, CryptoStream, etc.).
/// </summary>
public class LazyStreamTests
{
    private static readonly byte[] Key = TestHelpers.CreateTestKey(55);

    [Fact]
    public void EncryptStream_BasicRoundTrip()
    {
        byte[] plain = TestHelpers.CreatePlaintext(5000);

        // Use NonDisposingStream so the encrypt stream doesn't dispose the
        // underlying MemoryStream — we need to read its contents afterward.
        var msCipher = new MemoryStream();
        var nonDisposingCipher = new NonDisposingStream(msCipher);
        using (var enc = Aes256GcmHkdf1MB.CreateEncryptStream(Key, nonDisposingCipher))
        {
            enc.Write(plain, 0, plain.Length);
        }
        // enc disposed → flushes + disposes nonDisposingCipher (which does NOT dispose msCipher)

        byte[] cipher = msCipher.ToArray();
        msCipher.Dispose();

        // Decrypt and verify
        using var msPlain = new MemoryStream();
        Aes256GcmHkdf1MB.Decrypt(Key, new MemoryStream(cipher), msPlain);

        Assert.True(TestHelpers.FixedTimeEquals(plain, msPlain.ToArray()));
    }

    [Fact]
    public void EncryptStream_Disposes_InnerStream()
    {
        bool disposed = false;
        var trackingStream = new TrackingStream(new MemoryStream(), () => disposed = true);

        var enc = Aes256GcmHkdf1MB.CreateEncryptStream(Key, trackingStream);
        byte[] data = TestHelpers.CreatePlaintext(100);
        enc.Write(data, 0, data.Length);
        enc.Dispose();

        Assert.True(disposed, "Inner stream should be disposed when encrypt stream is disposed.");
    }

    [Fact]
    public void DecryptStream_Disposes_InnerStream()
    {
        bool disposed = false;

        // First encrypt some data
        byte[] plain = TestHelpers.CreatePlaintext(1000);
        byte[] cipher;
        using (var ms = new MemoryStream())
        {
            Aes256GcmHkdf1MB.Encrypt(Key, new MemoryStream(plain), ms);
            cipher = ms.ToArray();
        }

        var msCipher = new MemoryStream(cipher);
        var trackingStream = new TrackingStream(msCipher, () => disposed = true);

        var dec = Aes256GcmHkdf1MB.CreateDecryptStream(Key, trackingStream);
        byte[] buf = new byte[4096];
        int total = 0;
        while (total < plain.Length)
        {
            int n = dec.Read(buf, 0, buf.Length);
            if (n == 0) break;
            total += n;
        }
        dec.Dispose();

        Assert.Equal(plain.Length, total);
        Assert.True(disposed, "Inner stream should be disposed when decrypt stream is disposed.");
    }

    [Fact]
    public void EncryptStream_ComposesWithGZipStream()
    {
        byte[] plain = TestHelpers.CreatePlaintext(50000);

        // Compress then encrypt
        using var msEnc = new MemoryStream();
        using (var enc = Aes256GcmHkdf1MB.CreateEncryptStream(Key, msEnc))
        using (var gzip = new GZipStream(enc, CompressionLevel.Fastest))
        {
            gzip.Write(plain, 0, plain.Length);
        }

        // Decrypt then decompress — use blocking API since lazy stream disposes inner
        byte[] cipher = msEnc.ToArray();
        using var msDec = new MemoryStream();
        Aes256GcmHkdf1MB.Decrypt(Key, new MemoryStream(cipher), msDec);

        msDec.Position = 0;
        using var gzipDec = new GZipStream(msDec, CompressionMode.Decompress);
        using var msResult = new MemoryStream();
        gzipDec.CopyTo(msResult);

        Assert.True(TestHelpers.FixedTimeEquals(plain, msResult.ToArray()));
    }

    [Fact]
    public void EncryptStream_MultipleWriteCalls_AcrossSegmentBoundary()
    {
        // Write data in chunks that span segment boundary
        byte[] plain = TestHelpers.CreatePlaintext(Aes256GcmHkdf1MB.Seg0Plaintext + 50000);

        using var msCipher = new MemoryStream();
        using (var enc = Aes256GcmHkdf1MB.CreateEncryptStream(Key, msCipher))
        {
            int offset = 0;
            var rng = new Random(42);
            while (offset < plain.Length)
            {
                int chunk = rng.Next(1, 10000);
                chunk = Math.Min(chunk, plain.Length - offset);
                enc.Write(plain, offset, chunk);
                offset += chunk;
            }
        }

        byte[] cipher = msCipher.ToArray();

        using var msPlain = new MemoryStream();
        Aes256GcmHkdf1MB.Decrypt(Key, new MemoryStream(cipher), msPlain);

        Assert.True(TestHelpers.FixedTimeEquals(plain, msPlain.ToArray()));
    }

    [Fact]
    public void LazyStream_EmptyWrite_StillWritesHeader()
    {
        var msCipher = new MemoryStream();
        var nonDisposingCipher = new NonDisposingStream(msCipher);
        using (var enc = Aes256GcmHkdf1MB.CreateEncryptStream(Key, nonDisposingCipher))
        {
            // Write nothing, just dispose
        }

        byte[] output = msCipher.ToArray();
        msCipher.Dispose();

        // Empty plaintext: header (40) + empty segment tag (16) = 56 bytes
        Assert.Equal(Aes256GcmHkdf1MB.HeaderLen + Aes256GcmHkdf1MB.TagSize, output.Length);
        // Header first byte should be 0x28 (40)
        Assert.Equal((byte)Aes256GcmHkdf1MB.HeaderLen, output[0]);

        // Verify it decrypts to empty
        using var msPlain = new MemoryStream();
        Aes256GcmHkdf1MB.Decrypt(Key, new MemoryStream(output), msPlain);
        Assert.Empty(msPlain.ToArray());
    }

    [Fact]
    public void LazyStream_FlushDoesNotWritePartialSegment()
    {
        // Flush should not write a partial segment as "last".
        // Only Dispose writes the final partial segment.
        byte[] plain = TestHelpers.CreatePlaintext(5000);

        using var msCipher = new MemoryStream();
        using (var enc = Aes256GcmHkdf1MB.CreateEncryptStream(Key, msCipher))
        {
            enc.Write(plain, 0, plain.Length / 2);
            enc.Flush(); // Should NOT write partial segment
            enc.Write(plain, plain.Length / 2, plain.Length - plain.Length / 2);
        }
        // Dispose writes the entire segment as last

        byte[] cipher = msCipher.ToArray();

        using var msPlain = new MemoryStream();
        Aes256GcmHkdf1MB.Decrypt(Key, new MemoryStream(cipher), msPlain);

        Assert.True(TestHelpers.FixedTimeEquals(plain, msPlain.ToArray()));
    }

    [Fact]
    public void DecryptStream_IncrementalRead()
    {
        byte[] plain = TestHelpers.CreatePlaintext(100000);

        byte[] cipher;
        using (var ms = new MemoryStream())
        {
            Aes256GcmHkdf1MB.Encrypt(Key, new MemoryStream(plain), ms);
            cipher = ms.ToArray();
        }

        using var msCipher = new MemoryStream(cipher);
        using var dec = Aes256GcmHkdf1MB.CreateDecryptStream(Key, msCipher);

        byte[] result = new byte[plain.Length];
        int offset = 0;
        var rng = new Random(99);
        while (offset < plain.Length)
        {
            int ask = rng.Next(1, 1000);
            int n = dec.Read(result, offset, ask);
            if (n == 0) break;
            offset += n;
        }

        Assert.Equal(plain.Length, offset);
        Assert.True(TestHelpers.FixedTimeEquals(plain, result));
    }

    // ── Security Fix: Buffer Overflow Regression (Multi-Segment) ─────────

    [Fact]
    public void EncryptStream_MultiSegment_BeyondSeg0_DoesNotOverflow()
    {
        // This test verifies the fix for the buffer overflow bug where
        // _buf was sized as Seg0Plaintext (1,048,520) but segment 1+
        // writes up to PlaintextSegment (1,048,560) bytes.
        //
        // Write exactly Seg0Plaintext + PlaintextSegment bytes =
        // two full segments, the second of which would overflow the old buffer.
        long totalSize = Aes256GcmHkdf1MB.Seg0Plaintext + Aes256GcmHkdf1MB.PlaintextSegment;
        byte[] plain = TestHelpers.CreatePlaintext(totalSize);

        using var msCipher = new MemoryStream();
        using var nonDisposing = new NonDisposingStream(msCipher);
        using (var enc = Aes256GcmHkdf1MB.CreateEncryptStream(Key, nonDisposing))
        {
            enc.Write(plain, 0, plain.Length);
        }

        byte[] cipher = msCipher.ToArray();
        msCipher.Dispose();

        // Decrypt and verify
        using var msPlain = new MemoryStream();
        Aes256GcmHkdf1MB.Decrypt(Key, new MemoryStream(cipher), msPlain);

        Assert.True(TestHelpers.FixedTimeEquals(plain, msPlain.ToArray()),
            $"Multi-segment lazy encrypt round-trip failed for {totalSize} bytes.");
    }

    [Fact]
    public void EncryptStream_ThreeSegments_DoesNotOverflow()
    {
        // Seg0 + 2 full regular segments — ensures second and third segments
        // both use PlaintextSegment (larger than the old buffer)
        long totalSize = Aes256GcmHkdf1MB.Seg0Plaintext + 2 * Aes256GcmHkdf1MB.PlaintextSegment;
        byte[] plain = TestHelpers.CreatePlaintext(totalSize);

        using var msCipher = new MemoryStream();
        using var nonDisposing = new NonDisposingStream(msCipher);
        using (var enc = Aes256GcmHkdf1MB.CreateEncryptStream(Key, nonDisposing))
        {
            enc.Write(plain, 0, plain.Length);
        }

        byte[] cipher = msCipher.ToArray();
        msCipher.Dispose();

        using var msPlain = new MemoryStream();
        Aes256GcmHkdf1MB.Decrypt(Key, new MemoryStream(cipher), msPlain);

        Assert.True(TestHelpers.FixedTimeEquals(plain, msPlain.ToArray()),
            $"Three-segment lazy encrypt round-trip failed for {totalSize} bytes.");
    }

    // ── Security Fix: IAsyncDisposable ───────────────────────────────────

#if NET6_0_OR_GREATER
    [Fact]
    public async Task EncryptStream_DisposeAsync_Works()
    {
        byte[] plain = TestHelpers.CreatePlaintext(50000);

        var msCipher = new MemoryStream();
        var nonDisposing = new NonDisposingStream(msCipher);
        var enc = Aes256GcmHkdf1MB.CreateEncryptStream(Key, nonDisposing);
        enc.Write(plain, 0, plain.Length);
        await enc.DisposeAsync();

        byte[] cipher = msCipher.ToArray();
        msCipher.Dispose();

        using var msPlain = new MemoryStream();
        Aes256GcmHkdf1MB.Decrypt(Key, new MemoryStream(cipher), msPlain);

        Assert.True(TestHelpers.FixedTimeEquals(plain, msPlain.ToArray()));
    }

    [Fact]
    public async Task DecryptStream_DisposeAsync_Works()
    {
        byte[] plain = TestHelpers.CreatePlaintext(50000);
        byte[] cipher;
        using (var ms = new MemoryStream())
        {
            Aes256GcmHkdf1MB.Encrypt(Key, new MemoryStream(plain), ms);
            cipher = ms.ToArray();
        }

        var msCipher = new MemoryStream(cipher);
        var dec = Aes256GcmHkdf1MB.CreateDecryptStream(Key, msCipher);
        byte[] buf = new byte[4096];
        int total = 0;
        while (total < plain.Length)
        {
            int n = dec.Read(buf, 0, buf.Length);
            if (n == 0) break;
            total += n;
        }
        await dec.DisposeAsync();

        Assert.Equal(plain.Length, total);
    }

    [Fact]
    public async Task EncryptStream_AwaitUsing_EmptyPlaintext_Works()
    {
        await using var enc = Aes256GcmHkdf1MB.CreateEncryptStream(Key, new MemoryStream());
        // Nothing written — DisposeAsync should write header + empty segment tag
        await enc.FlushAsync();
    }
#endif

    // ── Tracking Stream ───────────────────────────────────────────────────

    private sealed class TrackingStream : Stream
    {
        private readonly Stream _inner;
        private readonly Action _onDispose;

        public TrackingStream(Stream inner, Action onDispose)
        { _inner = inner; _onDispose = onDispose; }

        public override bool CanRead => _inner.CanRead;
        public override bool CanSeek => _inner.CanSeek;
        public override bool CanWrite => _inner.CanWrite;
        public override long Length => _inner.Length;
        public override long Position { get => _inner.Position; set => _inner.Position = value; }
        public override void Flush() => _inner.Flush();
        public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);
        public override long Seek(long offset, SeekOrigin origin) => _inner.Seek(offset, origin);
        public override void SetLength(long value) => _inner.SetLength(value);
        public override void Write(byte[] buffer, int offset, int count) => _inner.Write(buffer, offset, count);
#if NET6_0_OR_GREATER
        public override async ValueTask DisposeAsync() { await _inner.DisposeAsync(); _onDispose(); }
#endif
        protected override void Dispose(bool disposing) { if (disposing) { _inner.Dispose(); _onDispose(); } }
    }

    /// <summary>
    /// Wraps a stream but does NOT dispose it. Used for testing lazy streams
    /// that take ownership of the inner stream — we want to read the inner
    /// stream's contents after the lazy stream is disposed.
    /// </summary>
    private sealed class NonDisposingStream : Stream
    {
        private readonly Stream _inner;

        public NonDisposingStream(Stream inner) => _inner = inner;

        public override bool CanRead => _inner.CanRead;
        public override bool CanSeek => _inner.CanSeek;
        public override bool CanWrite => _inner.CanWrite;
        public override long Length => _inner.Length;
        public override long Position { get => _inner.Position; set => _inner.Position = value; }
        public override void Flush() => _inner.Flush();
        public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);
        public override long Seek(long offset, SeekOrigin origin) => _inner.Seek(offset, origin);
        public override void SetLength(long value) => _inner.SetLength(value);
        public override void Write(byte[] buffer, int offset, int count) => _inner.Write(buffer, offset, count);
        // Intentionally do NOT dispose the inner stream
        protected override void Dispose(bool disposing) { /* no-op: do not dispose inner */ }
    }
}
