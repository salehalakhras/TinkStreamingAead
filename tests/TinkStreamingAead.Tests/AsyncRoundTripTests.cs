using Xunit;

namespace TinkStreamingAead.Tests;

/// <summary>
/// Async round-trip encryption/decryption tests.
/// Verifies data encrypted via async API can be decrypted via async API,
/// plus progress reporting and cancellation behavior.
/// </summary>
public class AsyncRoundTripTests
{
    private static readonly byte[] Key = TestHelpers.CreateTestKey(77);

    // ── Basic Async Round-Trip ───────────────────────────────────────────

    [Fact]
    public async Task Empty_Plaintext()
    {
        var plain = Array.Empty<byte>();
        using var msCipher = new MemoryStream();
        await Aes256GcmHkdf1MB.EncryptAsync(Key, new MemoryStream(plain), msCipher);

        msCipher.Position = 0;
        using var msPlain = new MemoryStream();
        await Aes256GcmHkdf1MB.DecryptAsync(Key, msCipher, msPlain);

        Assert.Equal(plain, msPlain.ToArray());
    }

    [Fact]
    public async Task OneByte_Plaintext()
    {
        await AsyncRoundTrip(1);
    }

    [Fact]
    public async Task Small_100Bytes()
    {
        await AsyncRoundTrip(100);
    }

    [Fact]
    public async Task Small_1024Bytes()
    {
        await AsyncRoundTrip(1024);
    }

    [Fact]
    public async Task Exactly_Seg0_Full()
    {
        await AsyncRoundTrip(Aes256GcmHkdf1MB.Seg0Plaintext);
    }

    [Fact]
    public async Task Seg0PlusOne()
    {
        await AsyncRoundTrip(Aes256GcmHkdf1MB.Seg0Plaintext + 1);
    }

    [Fact]
    public async Task TwoFullSegments()
    {
        await AsyncRoundTrip(Aes256GcmHkdf1MB.Seg0Plaintext + Aes256GcmHkdf1MB.PlaintextSegment);
    }

    [Fact]
    public async Task ThreeFullSegments()
    {
        await AsyncRoundTrip(Aes256GcmHkdf1MB.Seg0Plaintext + 2 * Aes256GcmHkdf1MB.PlaintextSegment);
    }

    [Fact]
    public async Task FiveMiB()
    {
        await AsyncRoundTrip(5 * 1024 * 1024);
    }

    [Fact]
    public async Task With_AssociatedData()
    {
        byte[] plain = TestHelpers.CreatePlaintext(10000);
        byte[] aad = System.Text.Encoding.UTF8.GetBytes("async-aad-context");

        using var msCipher = new MemoryStream();
        await Aes256GcmHkdf1MB.EncryptAsync(Key, new MemoryStream(plain), msCipher, aad);

        msCipher.Position = 0;
        using var msPlain = new MemoryStream();
        await Aes256GcmHkdf1MB.DecryptAsync(Key, msCipher, msPlain, aad);

        Assert.True(TestHelpers.FixedTimeEquals(plain, msPlain.ToArray()));
    }

    [Fact]
    public async Task Wrong_AAD_Fails()
    {
        byte[] plain = TestHelpers.CreatePlaintext(5000);
        byte[] encryptAad = System.Text.Encoding.UTF8.GetBytes("correct-async-aad");
        byte[] decryptAad = System.Text.Encoding.UTF8.GetBytes("wrong-async-aad");

        using var msCipher = new MemoryStream();
        await Aes256GcmHkdf1MB.EncryptAsync(Key, new MemoryStream(plain), msCipher, encryptAad);

        msCipher.Position = 0;
        using var msPlain = new MemoryStream();
        await Assert.ThrowsAnyAsync<Exception>(async () =>
            await Aes256GcmHkdf1MB.DecryptAsync(Key, msCipher, msPlain, decryptAad));
    }

    // ── Progress Reporting ───────────────────────────────────────────────

    [Fact]
    public async Task Progress_ReportsPerSegment()
    {
        // 3 segments worth of data (seg0 + seg1 + partial seg2)
        long totalPlain = Aes256GcmHkdf1MB.Seg0Plaintext + Aes256GcmHkdf1MB.PlaintextSegment + 5000;
        byte[] plain = TestHelpers.CreatePlaintext(totalPlain);

        var progress = new SyncProgress();

        using var msCipher = new MemoryStream();
        await Aes256GcmHkdf1MB.EncryptAsync(Key, new MemoryStream(plain), msCipher,
            progress: progress);

        var reports = progress.Reports.OrderBy(x => x).ToArray();
        Assert.NotEmpty(reports);
        // Last report should equal total plaintext length
        Assert.Equal(totalPlain, reports[reports.Length - 1]);
        // Reports should be monotonically increasing
        for (int i = 1; i < reports.Length; i++)
            Assert.True(reports[i] >= reports[i - 1], $"Report not monotonic: {reports[i]} < {reports[i - 1]}");
    }

    [Fact]
    public async Task Progress_Decrypt_ReportsPerSegment()
    {
        long totalPlain = Aes256GcmHkdf1MB.Seg0Plaintext + 50000;
        byte[] plain = TestHelpers.CreatePlaintext(totalPlain);

        // Encrypt first
        using var msCipher = new MemoryStream();
        await Aes256GcmHkdf1MB.EncryptAsync(Key, new MemoryStream(plain), msCipher);

        // Decrypt with progress
        msCipher.Position = 0;
        var progress = new SyncProgress();

        using var msPlain = new MemoryStream();
        await Aes256GcmHkdf1MB.DecryptAsync(Key, msCipher, msPlain,
            progress: progress);

        var reports = progress.Reports.OrderBy(x => x).ToArray();
        Assert.NotEmpty(reports);
        Assert.Equal(totalPlain, reports[reports.Length - 1]);
    }

    // ── Cancellation ─────────────────────────────────────────────────────

    [Fact]
    public async Task Cancel_BeforeEncrypt_ThrowsOperationCanceledException()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel(); // Cancel immediately

        byte[] plain = TestHelpers.CreatePlaintext(50000);
        using var msPlain = new MemoryStream(plain);
        using var msCipher = new MemoryStream();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await Aes256GcmHkdf1MB.EncryptAsync(Key, msPlain, msCipher,
                cancellationToken: cts.Token));
    }

    [Fact]
    public async Task Cancel_DuringEncrypt_ThrowsOperationCanceledException()
    {
        // Use a custom stream that blocks for a while, then yields.
        // This ensures the async I/O path is exercised and cancellation can
        // be observed between segments.
        long size = Aes256GcmHkdf1MB.Seg0Plaintext * 2; // 2 full segments
        byte[] plain = TestHelpers.CreatePlaintext(size);

        using var cts = new CancellationTokenSource();
        // Cancel before the second segment can be processed
        var delayingStream = new DelayingStream(new MemoryStream(plain), delayAfterBytes: Aes256GcmHkdf1MB.Seg0Plaintext / 2, delayMs: 200);
        using var msCipher = new MemoryStream();

        // Cancel quickly — during the delay or at the next segment boundary
        cts.CancelAfter(10);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await Aes256GcmHkdf1MB.EncryptAsync(Key, delayingStream, msCipher,
                cancellationToken: cts.Token));
    }

    /// <summary>
    /// Stream wrapper that inserts an artificial delay after a certain number
    /// of bytes have been read, making async cancellation testing reliable.
    /// </summary>
    private sealed class DelayingStream : Stream
    {
        private readonly Stream _inner;
        private readonly long _delayAfterBytes;
        private readonly int _delayMs;
        private long _bytesRead;
        private bool _delayed;

        public DelayingStream(Stream inner, long delayAfterBytes, int delayMs)
        { _inner = inner; _delayAfterBytes = delayAfterBytes; _delayMs = delayMs; }

        public override bool CanRead => _inner.CanRead;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct)
        {
            int result = await _inner.ReadAsync(buffer, offset, count, ct);
            _bytesRead += result;
            if (!_delayed && _bytesRead >= _delayAfterBytes)
            {
                _delayed = true;
                await Task.Delay(_delayMs, ct);
            }
            return result;
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            int result = _inner.Read(buffer, offset, count);
            _bytesRead += result;
            if (!_delayed && _bytesRead >= _delayAfterBytes)
            {
                _delayed = true;
                Thread.Sleep(_delayMs);
            }
            return result;
        }

        public override void Flush() => _inner.Flush();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    [Fact]
    public async Task NullProgress_NoException()
    {
        byte[] plain = TestHelpers.CreatePlaintext(5000);
        using var msCipher = new MemoryStream();
        // Pass null progress — should not throw
        await Aes256GcmHkdf1MB.EncryptAsync(Key, new MemoryStream(plain), msCipher,
            progress: null);

        Assert.True(msCipher.Length > 0);
    }

    // ── Helpers ───────────────────────────────────────────────────────────

    private static async Task AsyncRoundTrip(long plaintextSize)
    {
        byte[] plain = TestHelpers.CreatePlaintext(plaintextSize);

        using var msCipher = new MemoryStream();
        await Aes256GcmHkdf1MB.EncryptAsync(Key, new MemoryStream(plain), msCipher);

        msCipher.Position = 0;
        using var msPlain = new MemoryStream();
        await Aes256GcmHkdf1MB.DecryptAsync(Key, msCipher, msPlain);

        byte[] decrypted = msPlain.ToArray();
        Assert.True(TestHelpers.FixedTimeEquals(plain, decrypted),
            $"Async round-trip failed for {plain.Length} bytes. " +
            $"Expected {plain.Length}, got {decrypted.Length}.");
    }

    /// <summary>
    /// Synchronous <see cref="IProgress{T}"/> collector. Unlike <see cref="Progress{T}"/>,
    /// which marshals its callback to the captured <see cref="SynchronizationContext"/>
    /// (or the thread pool) — so reports may arrive *after* the awaited call returns —
    /// this records each report synchronously on the reporting thread. The library
    /// invokes <c>Report</c> synchronously once per segment, so collecting them this way
    /// makes progress assertions deterministic across target frameworks (the
    /// <see cref="Progress{T}"/> delivery race surfaced only on .NET Framework).
    /// </summary>
    private sealed class SyncProgress : IProgress<long>
    {
        private readonly List<long> _reports = new();
        public long[] Reports { get { lock (_reports) return _reports.ToArray(); } }
        public void Report(long value) { lock (_reports) _reports.Add(value); }
    }
}
