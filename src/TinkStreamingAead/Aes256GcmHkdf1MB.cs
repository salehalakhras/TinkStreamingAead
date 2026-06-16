using System;
using System.Buffers;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace TinkStreamingAead;

/// <summary>
/// AES-256-GCM-HKDF Streaming AEAD implementation fully interoperable with
/// Google Tink's AES256_GCM_HKDF_1MB wire format.
/// </summary>
/// <remarks>
/// <b>Wire format:</b> <c>Header || segment_0 || segment_1 || ... || segment_k</c><br/>
/// <b>Header (40 bytes):</b> <c>1B header_len(0x28) || 32B salt || 7B nonce_prefix</c><br/>
/// <b>Key derivation:</b> <c>HKDF-SHA256(ikm=master_key, salt, info=associated_data) → 32B derived_key</c><br/>
/// <b>Per-segment nonce:</b> <c>nonce_prefix(7B) || counter(4B BE) || last_flag(1B)</c><br/>
/// <b>AES-256-GCM per segment:</b> AAD=empty, tag=16B appended<br/>
/// <b>Segment plaintext max:</b> seg0=1,048,520, seg1+=1,048,560
/// </remarks>
public static class Aes256GcmHkdf1MB
{
    internal const int KeySize = 32;
    internal const int CiphertextSegment = 1_048_576;
    internal const int TagSize = 16;
    internal const int PlaintextSegment = CiphertextSegment - TagSize;            // 1,048,560
    internal const int NoncePrefixLen = 7;
    internal const int NonceLen = 12;
    internal const int HeaderLen = 1 + KeySize + NoncePrefixLen;                  // 40
    internal const int Seg0Plaintext = CiphertextSegment - HeaderLen - 0 - TagSize; // 1,048,520

    private const int CopyBuf = 65536;

    // ═══════════════════════════════════════════════════════════════════════
    //  Blocking API
    // ═══════════════════════════════════════════════════════════════════════

    /// <summary>Encrypts <paramref name="plaintext"/> to <paramref name="ciphertext"/> (synchronous).</summary>
    public static void Encrypt(byte[] key, Stream plaintext, Stream ciphertext, byte[]? aad = null)
    {
        Validate(key, plaintext, ciphertext);
        byte[] salt, noncePrefix;
        GenerateHeader(out salt, out noncePrefix, ciphertext);
        byte[] dk = Derive(salt, key, aad);
        try { ProcessEncrypt(dk, noncePrefix, plaintext, ciphertext, null, CancellationToken.None).GetAwaiter().GetResult(); }
        finally { Crypto.Zero(dk); }
    }

    /// <summary>Decrypts <paramref name="ciphertext"/> to <paramref name="plaintext"/> (synchronous).</summary>
    public static void Decrypt(byte[] key, Stream ciphertext, Stream plaintext, byte[]? aad = null)
    {
        Validate(key, ciphertext, plaintext);
        ReadHeader(ciphertext, out byte[] salt, out byte[] noncePrefix);
        byte[] dk = Derive(salt, key, aad);
        try { ProcessDecrypt(dk, noncePrefix, ciphertext, plaintext, null, CancellationToken.None).GetAwaiter().GetResult(); }
        finally { Crypto.Zero(dk); }
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  Async API
    // ═══════════════════════════════════════════════════════════════════════

    /// <summary>
    /// Encrypts <paramref name="plaintext"/> to <paramref name="ciphertext"/> asynchronously.
    /// </summary>
    /// <param name="key">32-byte master key.</param>
    /// <param name="plaintext">Readable plaintext stream.</param>
    /// <param name="ciphertext">Writable ciphertext stream.</param>
    /// <param name="aad">Optional associated data.</param>
    /// <param name="progress">Optional progress reporter (cumulative plaintext bytes per segment).</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    public static
#if NET6_0_OR_GREATER
        ValueTask
#else
        Task
#endif
        EncryptAsync(byte[] key, Stream plaintext, Stream ciphertext,
                     byte[]? aad = null, IProgress<long>? progress = null,
                     CancellationToken cancellationToken = default)
    {
        Validate(key, plaintext, ciphertext);
        return EncryptAsyncImpl(key, plaintext, ciphertext, aad, progress, cancellationToken);
    }

    private static async
#if NET6_0_OR_GREATER
        ValueTask
#else
        Task
#endif
        EncryptAsyncImpl(byte[] key, Stream plaintext, Stream ciphertext,
                         byte[]? aad, IProgress<long>? progress, CancellationToken ct)
    {
        byte[] salt, noncePrefix;
        GenerateHeader(out salt, out noncePrefix, ciphertext);
        byte[] dk = Derive(salt, key, aad);
        try { await ProcessEncrypt(dk, noncePrefix, plaintext, ciphertext, progress, ct).ConfigureAwait(false); }
        finally { Crypto.Zero(dk); }
    }

    /// <summary>
    /// Decrypts <paramref name="ciphertext"/> to <paramref name="plaintext"/> asynchronously.
    /// </summary>
    /// <param name="key">32-byte master key.</param>
    /// <param name="ciphertext">Readable ciphertext stream.</param>
    /// <param name="plaintext">Writable plaintext stream.</param>
    /// <param name="aad">Optional associated data.</param>
    /// <param name="progress">Optional progress reporter (cumulative plaintext bytes per segment).</param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    public static
#if NET6_0_OR_GREATER
        ValueTask
#else
        Task
#endif
        DecryptAsync(byte[] key, Stream ciphertext, Stream plaintext,
                     byte[]? aad = null, IProgress<long>? progress = null,
                     CancellationToken cancellationToken = default)
    {
        Validate(key, ciphertext, plaintext);
        return DecryptAsyncImpl(key, ciphertext, plaintext, aad, progress, cancellationToken);
    }

    private static async
#if NET6_0_OR_GREATER
        ValueTask
#else
        Task
#endif
        DecryptAsyncImpl(byte[] key, Stream ciphertext, Stream plaintext,
                         byte[]? aad, IProgress<long>? progress, CancellationToken ct)
    {
        ReadHeader(ciphertext, out byte[] salt, out byte[] noncePrefix);
        byte[] dk = Derive(salt, key, aad);
        try { await ProcessDecrypt(dk, noncePrefix, ciphertext, plaintext, progress, ct).ConfigureAwait(false); }
        finally { Crypto.Zero(dk); }
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  Lazy Stream API
    // ═══════════════════════════════════════════════════════════════════════

    /// <summary>Creates a writable encrypting stream. Disposing it disposes <paramref name="ciphertext"/>.</summary>
    public static Stream CreateEncryptStream(byte[] key, Stream ciphertext, byte[]? aad = null)
    {
        ValidateKey(key);
        if (ciphertext is null) throw new ArgumentNullException(nameof(ciphertext));
        return new EncryptLazyStream(key, ciphertext, aad);
    }

    /// <summary>Creates a readable decrypting stream. Disposing it disposes <paramref name="ciphertext"/>.</summary>
    public static Stream CreateDecryptStream(byte[] key, Stream ciphertext, byte[]? aad = null)
    {
        ValidateKey(key);
        if (ciphertext is null) throw new ArgumentNullException(nameof(ciphertext));
        return new DecryptLazyStream(key, ciphertext, aad);
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  Core Processing
    // ═══════════════════════════════════════════════════════════════════════

    private static async
#if NET6_0_OR_GREATER
        ValueTask
#else
        Task
#endif
        ProcessEncrypt(byte[] dk, byte[] np, Stream src, Stream dst,
                       IProgress<long>? progress, CancellationToken ct)
    {
        byte[] plain = ArrayPool<byte>.Shared.Rent(PlaintextSegment + 1); // +1 for peek
        byte[] cipher = ArrayPool<byte>.Shared.Rent(CiphertextSegment);
        byte[] tag = new byte[TagSize];
        try
        {
            uint seg = 0;
            long total = 0;
            byte carry = 0;
            bool hasCarry = false;

            while (true)
            {
                ct.ThrowIfCancellationRequested();
                int max = seg == 0 ? Seg0Plaintext : (int)PlaintextSegment;

                // Read segment data
                int read = 0;
                if (hasCarry) { plain[0] = carry; read = 1; hasCarry = false; }
                while (read < max)
                {
                    int n = await src.ReadAsync(plain, read, max - read, ct).ConfigureAwait(false);
                    if (n == 0) break;
                    read += n;
                }

                bool last;
                if (read < max)
                    last = true;
                else if (read == 0 && seg == 0)
                    last = true; // empty plaintext
                else
                {
                    // Peek one byte
                    int peek = await src.ReadAsync(plain, read, 1, ct).ConfigureAwait(false);
                    if (peek == 0) last = true;
                    else { last = false; carry = plain[read]; hasCarry = true; }
                }

                if (read == 0 && seg > 0) break;

                EncryptOne(dk, np, seg, last, plain, read, cipher, tag);
                await dst.WriteAsync(cipher, 0, read, ct).ConfigureAwait(false);
                await dst.WriteAsync(tag, 0, TagSize, ct).ConfigureAwait(false);
                total += read;
                progress?.Report(total);
                if (last) break;
                EnsureCanAdvanceSegment(seg);
                seg++;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(plain);
            ArrayPool<byte>.Shared.Return(cipher);
        }
    }

    private static async
#if NET6_0_OR_GREATER
        ValueTask
#else
        Task
#endif
        ProcessDecrypt(byte[] dk, byte[] np, Stream src, Stream dst,
                       IProgress<long>? progress, CancellationToken ct)
    {
        byte[] cipher = ArrayPool<byte>.Shared.Rent(CiphertextSegment + 1); // +1 for peek
        byte[] plain = ArrayPool<byte>.Shared.Rent(PlaintextSegment);
        try
        {
            uint seg = 0;
            long total = 0;
            byte carry = 0;
            bool hasCarry = false;

            while (true)
            {
                ct.ThrowIfCancellationRequested();
                int expect = seg == 0 ? (Seg0Plaintext + TagSize) : CiphertextSegment;

                int read = 0;
                if (hasCarry) { cipher[0] = carry; read = 1; hasCarry = false; }
                while (read < expect)
                {
                    int n = await src.ReadAsync(cipher, read, expect - read, ct).ConfigureAwait(false);
                    if (n == 0) break;
                    read += n;
                }
                if (read == 0)
                {
                    // A well-formed Tink ciphertext always contains at least one segment —
                    // even an empty plaintext is encoded as the 40-byte header plus a final
                    // segment holding just the 16-byte tag. Reaching here with no segment
                    // bytes means every segment was stripped (header-only ciphertext) or the
                    // stream was truncated at a non-final segment boundary. Either way the
                    // data was never authenticated, so fail instead of returning empty/partial
                    // plaintext as if decryption succeeded.
                    throw new CryptographicException(
                        "Truncated ciphertext: expected at least one segment after the header.");
                }

                bool last;
                if (read < expect)
                    last = true;
                else
                {
                    // Read full expected segment — peek to see if more data exists
                    int peek = await src.ReadAsync(cipher, read, 1, ct).ConfigureAwait(false);
                    if (peek == 0)
                        last = true;
                    else
                    {
                        last = false;
                        carry = cipher[read];
                        hasCarry = true;
                    }
                }

                if (read < TagSize) throw new CryptographicException("Truncated ciphertext segment.");

                int plen = read - TagSize;
                DecryptOne(dk, np, seg, last, cipher, read, plain, plen);
                await dst.WriteAsync(plain, 0, plen, ct).ConfigureAwait(false);
                total += plen;
                progress?.Report(total);
                seg++;
                if (last) break;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(cipher);
            ArrayPool<byte>.Shared.Return(plain);
        }
    }

    private static void EncryptOne(byte[] dk, byte[] np, uint seg, bool last,
                                   byte[] plain, int plainLen, byte[] cipher, byte[] tag)
    {
        byte[] nonce = MakeNonce(np, seg, last);
#if NET8_0_OR_GREATER
        using var aes = new AesGcm(dk, TagSize);
#elif NET6_0_OR_GREATER
        using var aes = new AesGcm(dk);
#endif
#if NET6_0_OR_GREATER
        aes.Encrypt(nonce, plain.AsSpan(0, plainLen), cipher.AsSpan(0, plainLen), tag.AsSpan());
#else
        AesGcmBouncy(true, dk, nonce, plain, plainLen, cipher, tag);
#endif
    }

    private static void DecryptOne(byte[] dk, byte[] np, uint seg, bool last,
                                   byte[] cipher, int cipherLen, byte[] plain, int plainLen)
    {
        byte[] nonce = MakeNonce(np, seg, last);
#if NET8_0_OR_GREATER
        using var aes = new AesGcm(dk, TagSize);
#elif NET6_0_OR_GREATER
        using var aes = new AesGcm(dk);
#endif
#if NET6_0_OR_GREATER
        aes.Decrypt(nonce, cipher.AsSpan(0, plainLen), cipher.AsSpan(plainLen, TagSize), plain.AsSpan(0, plainLen));
#else
        AesGcmBouncy(false, dk, nonce, cipher, cipherLen, plain, null);
#endif
    }

#if !NET6_0_OR_GREATER
    private static void AesGcmBouncy(bool encrypt, byte[] key, byte[] nonce,
                                     byte[] input, int inputLen, byte[] output, byte[]? tagOut)
    {
        var engine = new Org.BouncyCastle.Crypto.Engines.AesEngine();
        var gcm = new Org.BouncyCastle.Crypto.Modes.GcmBlockCipher(engine);
        var par = new Org.BouncyCastle.Crypto.Parameters.AeadParameters(
            new Org.BouncyCastle.Crypto.Parameters.KeyParameter(key), TagSize * 8, nonce, null);
        gcm.Init(encrypt, par);
        byte[] buf = new byte[gcm.GetOutputSize(inputLen)];
        int len = gcm.ProcessBytes(input, 0, inputLen, buf, 0);
        try
        {
            gcm.DoFinal(buf, len);
        }
        catch (Org.BouncyCastle.Crypto.InvalidCipherTextException ex)
        {
            // Normalize to the exception type thrown by the .NET 6+ AesGcm path so
            // the documented contract (CryptographicException on tag mismatch) holds
            // on every target framework. Only decryption verifies the tag.
            throw new CryptographicException(
                "Authentication tag mismatch: the ciphertext is corrupt or truncated, " +
                "or the key/associated data is incorrect.", ex);
        }
        if (encrypt)
        {
            Buffer.BlockCopy(buf, 0, output, 0, inputLen);
            Buffer.BlockCopy(buf, inputLen, tagOut!, 0, TagSize);
        }
        else
        {
            Buffer.BlockCopy(buf, 0, output, 0, inputLen - TagSize);
        }
    }
#endif

    // ═══════════════════════════════════════════════════════════════════════
    //  Header / Key Derivation
    // ═══════════════════════════════════════════════════════════════════════

    private static void GenerateHeader(out byte[] salt, out byte[] noncePrefix, Stream dst)
    {
        salt = new byte[KeySize];
        noncePrefix = new byte[NoncePrefixLen];
        using var rng = RandomNumberGenerator.Create();
        rng.GetBytes(salt);
        rng.GetBytes(noncePrefix);
        dst.WriteByte((byte)HeaderLen);
        dst.Write(salt, 0, salt.Length);
        dst.Write(noncePrefix, 0, noncePrefix.Length);
    }

    private static void ReadHeader(Stream src, out byte[] salt, out byte[] np)
    {
        int b = src.ReadByte();
        if (b < 0) throw new CryptographicException("Unexpected end of ciphertext: header missing or truncated.");
        if (b != HeaderLen) throw new CryptographicException($"Bad header length: expected {HeaderLen}, got {b}.");
        salt = new byte[KeySize]; np = new byte[NoncePrefixLen];
        Fill(salt, src); Fill(np, src);
    }

    private static byte[] Derive(byte[] salt, byte[] key, byte[]? aad)
        => Hkdf.DeriveKey(salt, key, aad ?? Array.Empty<byte>(), KeySize);

    private static byte[] MakeNonce(byte[] np, uint seg, bool last)
    {
        byte[] n = new byte[NonceLen];
        Buffer.BlockCopy(np, 0, n, 0, NoncePrefixLen);
        n[7] = (byte)(seg >> 24); n[8] = (byte)(seg >> 16);
        n[9] = (byte)(seg >> 8);  n[10] = (byte)seg;
        n[11] = (byte)(last ? 0x01 : 0x00);
        return n;
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  Ciphertext Length Prediction
    // ═══════════════════════════════════════════════════════════════════════

    /// <summary>
    /// Calculates the total ciphertext length (in bytes) that would be produced
    /// when encrypting <paramref name="plaintextLength"/> bytes of plaintext.
    /// Useful for pre-allocating storage or validating expected stream sizes.
    /// </summary>
    /// <param name="plaintextLength">Number of plaintext bytes.</param>
    /// <returns>Total ciphertext length including the 40-byte header and all segment tags.</returns>
    public static long GetCiphertextLength(long plaintextLength)
    {
        if (plaintextLength < 0)
            throw new ArgumentOutOfRangeException(nameof(plaintextLength), "Plaintext length must be non-negative.");

        // Empty stream: header (40) + empty segment with tag (16) = 56
        if (plaintextLength == 0)
            return HeaderLen + TagSize;

        // Segment 0: holds up to Seg0Plaintext bytes (1,048,520)
        if (plaintextLength <= Seg0Plaintext)
            return HeaderLen + plaintextLength + TagSize;

        // First segment full, count remaining
        long remaining = plaintextLength - Seg0Plaintext;
        long fullSegments = remaining / PlaintextSegment;
        long partial = remaining % PlaintextSegment;

        long total = HeaderLen                           // header
                   + Seg0Plaintext + TagSize             // segment 0 (ciphertext + tag)
                   + fullSegments * (PlaintextSegment + TagSize)  // full subsequent segments
                   + (partial > 0 ? partial + TagSize : 0);     // final partial segment

        return total;
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  Helpers
    // ═══════════════════════════════════════════════════════════════════════

    internal static void ValidateKey(byte[] key)
    {
        if (key is null) throw new ArgumentNullException(nameof(key));
        if (key.Length != KeySize) throw new ArgumentException($"Key must be {KeySize} bytes.", nameof(key));
    }

    /// <summary>
    /// Guards against AES-GCM nonce reuse via segment-counter overflow. The Tink
    /// streaming format uses a 32-bit big-endian segment counter, so a stream may
    /// contain at most 2^32 segments. Advancing past <see cref="uint.MaxValue"/>
    /// would wrap the counter to 0 and reuse a nonce with the same derived key —
    /// catastrophic for AES-GCM — so encryption fails fast instead. Called only
    /// before advancing to a further (non-final) segment.
    /// </summary>
    internal static void EnsureCanAdvanceSegment(uint currentSegment)
    {
        if (currentSegment == uint.MaxValue)
            throw new InvalidOperationException(
                "Input too large: the AES-256-GCM-HKDF streaming format supports at most " +
                "2^32 segments (~4 PiB per stream). Split the input across multiple streams/keys.");
    }

    private static void Validate(byte[] key, Stream a, Stream b)
    {
        ValidateKey(key);
        if (a is null) throw new ArgumentNullException(nameof(a));
        if (b is null) throw new ArgumentNullException(nameof(b));
    }

    private static void Fill(byte[] buf, Stream s)
    {
        int off = 0;
        while (off < buf.Length)
        {
            int n = s.Read(buf, off, buf.Length - off);
            if (n == 0) throw new CryptographicException("Truncated ciphertext: header incomplete.");
            off += n;
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  Crypto Zero helper
    // ═══════════════════════════════════════════════════════════════════════

    private static class Crypto
    {
        public static void Zero(byte[] buf)
        {
            if (buf != null)
            {
#if NET6_0_OR_GREATER
                CryptographicOperations.ZeroMemory(buf);
#else
                Array.Clear(buf, 0, buf.Length);
#endif
            }
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  Lazy Encrypt Stream
    // ═══════════════════════════════════════════════════════════════════════

#if NET6_0_OR_GREATER
    private sealed class EncryptLazyStream : Stream, IAsyncDisposable
#else
    private sealed class EncryptLazyStream : Stream
#endif
    {
        private readonly byte[] _key;
        private readonly Stream _inner;
        private readonly byte[]? _aad;
        private byte[]? _dk, _np;
        private byte[] _buf;
        private int _pos;
        private uint _seg;
        private bool _hdr;
        private bool _disposed;

        public EncryptLazyStream(byte[] key, Stream inner, byte[]? aad)
        {
            _key = key; _inner = inner; _aad = aad;
            _buf = ArrayPool<byte>.Shared.Rent(PlaintextSegment);
        }

        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Write(byte[] buffer, int offset, int count)
        {
            if (count == 0) return;
            EnsureHeader();
            while (count > 0)
            {
                int max = _seg == 0 ? Seg0Plaintext : PlaintextSegment;
                if (_pos == max)
                {
                    // The segment buffer is full and more data is arriving, so this
                    // segment cannot be the last one — flush it as a non-last segment.
                    // A full buffer is only flushed as the LAST segment at Dispose,
                    // so exact-multiple plaintexts produce Tink's canonical
                    // full-final-segment form (no extra empty trailing segment).
                    FlushSegment(false);
                    EnsureCanAdvanceSegment(_seg);
                    _pos = 0; _seg++;
                    max = _seg == 0 ? Seg0Plaintext : PlaintextSegment;
                }
                int n = Math.Min(max - _pos, count);
                Buffer.BlockCopy(buffer, offset, _buf, _pos, n);
                _pos += n; offset += n; count -= n;
            }
        }

        public override void Flush()
        {
            // Only flush the underlying stream; partial segments are only
            // written on Dispose/Close (as the final segment with last=true).
            // This matches Tink's behavior where flush() does not force
            // a partial segment write.
            if (_hdr) _inner.Flush();
        }

        private void FlushSegment(bool last)
        {
            byte[] c = ArrayPool<byte>.Shared.Rent(CiphertextSegment);
            byte[] t = new byte[TagSize];
            try
            {
                EncryptOne(_dk!, _np!, _seg, last, _buf, _pos, c, t);
                _inner.Write(c, 0, _pos);
                _inner.Write(t, 0, TagSize);
            }
            finally { ArrayPool<byte>.Shared.Return(c); }
        }

        private void EnsureHeader()
        {
            if (_hdr) return;
            byte[] salt; GenerateHeader(out salt, out _np, _inner);
            _dk = Derive(salt, _key, _aad);
            _hdr = true;
        }

        private void CleanupSensitive()
        {
            if (_buf != null!) { ArrayPool<byte>.Shared.Return(_buf); _buf = null!; }
            if (_dk != null) { Crypto.Zero(_dk); _dk = null; }
        }

        private void FinalizeSegment()
        {
            if (!_hdr)
            {
                // Nothing was ever written. Per the Tink spec, empty plaintext
                // produces header + empty last segment (40 + 16 = 56 bytes).
                EnsureHeader();
                FlushSegment(true);
                _seg++;
                return;
            }

            // At least one Write occurred. With delayed flushing the buffer always
            // holds the trailing bytes of the stream (1..max for non-empty input),
            // so emit it as the final segment with the last-segment flag set. This
            // yields a full final segment for exact-multiple plaintexts — matching
            // the blocking API, GetCiphertextLength, and Tink — instead of an
            // extra empty trailing segment.
            FlushSegment(true);
            _pos = 0; _seg++;
        }

        protected override void Dispose(bool disposing)
        {
            if (!_disposed && disposing)
            {
                FinalizeSegment();
                _inner.Dispose();
                CleanupSensitive();
                _disposed = true;
            }
            base.Dispose(disposing);
        }

#if NET6_0_OR_GREATER
        public override async ValueTask DisposeAsync()
        {
            if (!_disposed)
            {
                FinalizeSegment();
                await _inner.DisposeAsync().ConfigureAwait(false);
                CleanupSensitive();
                _disposed = true;
            }
            GC.SuppressFinalize(this);
        }
#endif

        public override int Read(byte[] b, int o, int c) => throw new NotSupportedException();
        public override long Seek(long o, SeekOrigin org) => throw new NotSupportedException();
        public override void SetLength(long v) => throw new NotSupportedException();
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  Lazy Decrypt Stream
    // ═══════════════════════════════════════════════════════════════════════

#if NET6_0_OR_GREATER
    private sealed class DecryptLazyStream : Stream, IAsyncDisposable
#else
    private sealed class DecryptLazyStream : Stream
#endif
    {
        private readonly byte[] _key;
        private readonly Stream _inner;
        private readonly byte[]? _aad;
        private byte[]? _dk, _np;
        private byte[]? _outBuf;
        private int _outPos, _outLen;
        private uint _seg;
        private bool _hdr, _eof;
        private bool _disposed;
        private byte _carry;     // one look-ahead byte of the next segment
        private bool _hasCarry;

        public DecryptLazyStream(byte[] key, Stream inner, byte[]? aad)
        { _key = key; _inner = inner; _aad = aad; _outBuf = null!; }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (count == 0) return 0;
            EnsureHeader();
            int total = 0;
            while (count > 0)
            {
                if (_outLen > 0)
                {
                    int n = Math.Min(_outLen, count);
                    Buffer.BlockCopy(_outBuf!, _outPos, buffer, offset, n);
                    _outPos += n; _outLen -= n; offset += n; count -= n; total += n;
                    if (_outLen == 0) _outPos = 0;
                    if (count == 0) break;
                }
                if (_eof) break;
                if (!ReadNextSegment()) break;
            }
            return total;
        }

        private bool ReadNextSegment()
        {
            int expect = _seg == 0 ? (Seg0Plaintext + TagSize) : CiphertextSegment;
            byte[] c = ArrayPool<byte>.Shared.Rent(expect + 1); // +1 to hold the look-ahead byte
            try
            {
                int off = 0;
                if (_hasCarry) { c[0] = _carry; off = 1; _hasCarry = false; }
                while (off < expect)
                {
                    int n = _inner.Read(c, off, expect - off);
                    if (n == 0) break;
                    off += n;
                }
                if (off == 0)
                {
                    // No segment bytes after the header. A valid Tink ciphertext always has
                    // at least one (authenticated) segment — empty plaintext is header + a
                    // 16-byte tag-only final segment — so a header-only stream is forged or
                    // truncated and must fail rather than report a successful empty read.
                    // (For seg > 0 the one-byte look-ahead guarantees a carry byte is already
                    // buffered, so off is never 0 there; this only triggers on a header-only
                    // ciphertext.)
                    throw new CryptographicException(
                        "Truncated ciphertext: expected at least one segment after the header.");
                }

                // A full-sized segment is the last one only if no more ciphertext
                // follows. We must look ahead by one byte to distinguish a full
                // FINAL segment (Tink's canonical encoding for exact-multiple
                // plaintexts) from a full non-final segment — otherwise the
                // last-segment flag in the nonce is wrong and the GCM tag fails.
                bool last;
                if (off < expect)
                {
                    last = true;
                }
                else
                {
                    int peek = _inner.Read(c, off, 1);
                    if (peek == 0) { last = true; }
                    else { last = false; _carry = c[off]; _hasCarry = true; }
                }

                if (off < TagSize) throw new CryptographicException("Truncated ciphertext segment.");

                int plen = off - TagSize;
                if (_outBuf == null) _outBuf = ArrayPool<byte>.Shared.Rent(PlaintextSegment);
                DecryptOne(_dk!, _np!, _seg, last, c, off, _outBuf!, plen);
                _outPos = 0; _outLen = plen;
                _seg++;
                if (last) _eof = true;
                return true;
            }
            finally { ArrayPool<byte>.Shared.Return(c); }
        }

        private void EnsureHeader()
        {
            if (_hdr) return;
            ReadHeader(_inner, out byte[] salt, out _np);
            _dk = Derive(salt, _key, _aad);
            _hdr = true;
        }

        private void CleanupSensitive()
        {
            if (_outBuf != null) { ArrayPool<byte>.Shared.Return(_outBuf); _outBuf = null; }
            if (_dk != null) { Crypto.Zero(_dk); _dk = null; }
        }

        protected override void Dispose(bool disposing)
        {
            if (!_disposed && disposing)
            {
                _inner.Dispose();
                CleanupSensitive();
                _disposed = true;
            }
            base.Dispose(disposing);
        }

#if NET6_0_OR_GREATER
        public override async ValueTask DisposeAsync()
        {
            if (!_disposed)
            {
                await _inner.DisposeAsync().ConfigureAwait(false);
                CleanupSensitive();
                _disposed = true;
            }
            GC.SuppressFinalize(this);
        }
#endif

        public override void Flush() => throw new NotSupportedException();
        public override void Write(byte[] b, int o, int c) => throw new NotSupportedException();
        public override long Seek(long o, SeekOrigin org) => throw new NotSupportedException();
        public override void SetLength(long v) => throw new NotSupportedException();
    }
}
