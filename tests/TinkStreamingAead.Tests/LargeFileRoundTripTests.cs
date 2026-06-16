using System.Security.Cryptography;
#if NET6_0_OR_GREATER
using System.IO.Pipelines;
#endif
using Xunit;
using Xunit.Abstractions;

namespace TinkStreamingAead.Tests;

/// <summary>
/// Round-trip tests with files ranging from 1 byte to 4 GB.
/// Uses a deterministic stream that generates data on-the-fly to avoid
/// allocating huge in-memory arrays. Each test encrypts with both the
/// library's native API and TinkCrypto, then verifies correctness.
/// </summary>
public class LargeFileRoundTripTests : IDisposable
{
    private const string TempDirPrefix = "tink_large_tests_";

    /// <summary>
    /// The multi-gigabyte cases (~1 GB and ~4 GB) write several gigabytes of
    /// transient temp files and are skipped by default. Set the environment
    /// variable <c>TINK_RUN_HUGE_TESTS=1</c> to opt in (e.g. on a machine with
    /// ample free disk).
    /// </summary>
    private static bool RunHugeTests =>
        string.Equals(Environment.GetEnvironmentVariable("TINK_RUN_HUGE_TESTS"), "1", StringComparison.Ordinal);

    private readonly ITestOutputHelper _output;
    private readonly byte[] _key;
    private readonly TinkCrypto _crypto;
    private readonly string _tempDir;

    /// <summary>
    /// One-time best-effort cleanup of temp directories left behind by previous
    /// (possibly crashed or interrupted) runs, so leaked large files do not
    /// accumulate on disk across runs.
    /// </summary>
    static LargeFileRoundTripTests()
    {
        try
        {
            foreach (string dir in Directory.EnumerateDirectories(Path.GetTempPath(), TempDirPrefix + "*"))
            {
                try { Directory.Delete(dir, recursive: true); } catch { /* in use / best effort */ }
            }
        }
        catch { /* best effort */ }
    }

    public LargeFileRoundTripTests(ITestOutputHelper output)
    {
        _output = output;
        _key = TestHelpers.CreateTestKey(0x4F1E);
        _tempDir = Path.Combine(Path.GetTempPath(), $"{TempDirPrefix}{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);

        _crypto = new TinkCrypto(_key);
    }

    public void Dispose()
    {
        // Remove the whole per-instance temp directory (covers any files a test
        // failed to delete in its own finally block).
        try { Directory.Delete(_tempDir, true); } catch { /* best effort */ }
        _crypto.Dispose();
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  Key sizes to test (powers of ten + boundary cases)
    // ═══════════════════════════════════════════════════════════════════════

    public static TheoryData<long, string> TestSizes
    {
        get
        {
            var data = new TheoryData<long, string>
            {
                { 1,                         "1 byte" },
                { 10,                        "10 bytes" },
                { 100,                       "100 bytes" },
                { 1024,                      "1 KiB" },
                { 10_000,                    "10 KB" },
                { 100_000,                   "100 KB" },
                { 1_000_000,                 "1 MB" },
                { 1_048_520,                 "exact seg0 max" },
                { 1_048_521,                 "seg0 + 1 byte" },
                { 2_097_080,                 "seg0 + seg1" },
                { 10_000_000,                "~10 MB" },
                { 100_000_000,               "~100 MB" },
            };

            // The multi-gigabyte cases are disk-heavy (each writes plaintext +
            // ciphertext + decrypted copies). Only include them when opted in.
            if (RunHugeTests)
            {
                data.Add(1_000_000_000L, "~1 GB");
                data.Add(4_000_000_000L, "~4 GB");
            }

            return data;
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  Round-trip via Aes256GcmHkdf1MB (static API)
    // ═══════════════════════════════════════════════════════════════════════

    [Theory]
    [MemberData(nameof(TestSizes))]
    public void RoundTrip_StaticApi(long size, string label)
    {
        _output.WriteLine($"Testing static API round-trip: {label} ({size:N0} bytes)");

        string plainFile = Path.Combine(_tempDir, $"plain_{size}.dat");
        string cipherFile = Path.Combine(_tempDir, $"cipher_{size}.enc");
        string decryptedFile = Path.Combine(_tempDir, $"decrypted_{size}.dat");

        try
        {
            GenerateTestFile(plainFile, size, 0x12345678);

            var sw = System.Diagnostics.Stopwatch.StartNew();
            using (var inStream = new FileStream(plainFile, FileMode.Open, FileAccess.Read, FileShare.Read, 65536))
            using (var outStream = new FileStream(cipherFile, FileMode.Create, FileAccess.Write, FileShare.None, 65536))
            {
                Aes256GcmHkdf1MB.Encrypt(_key, inStream, outStream);
            }
            sw.Stop();
            _output.WriteLine($"  Encrypt: {sw.Elapsed.TotalSeconds:F2}s ({size / Math.Max(1, sw.Elapsed.TotalSeconds) / 1024 / 1024:N0} MB/s)");

            sw.Restart();
            using (var inStream = new FileStream(cipherFile, FileMode.Open, FileAccess.Read, FileShare.Read, 65536))
            using (var outStream = new FileStream(decryptedFile, FileMode.Create, FileAccess.Write, FileShare.None, 65536))
            {
                Aes256GcmHkdf1MB.Decrypt(_key, inStream, outStream);
            }
            sw.Stop();
            _output.WriteLine($"  Decrypt: {sw.Elapsed.TotalSeconds:F2}s ({size / Math.Max(1, sw.Elapsed.TotalSeconds) / 1024 / 1024:N0} MB/s)");

            TryDelete(cipherFile); // ciphertext consumed — free it before verifying
            VerifyFilesEqual(plainFile, decryptedFile, size);
            _output.WriteLine($"  PASS: Files match ({new FileInfo(decryptedFile).Length:N0} bytes)");
        }
        finally
        {
            TryDelete(plainFile, cipherFile, decryptedFile);
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  Round-trip via TinkCrypto (file helpers)
    // ═══════════════════════════════════════════════════════════════════════

    [Theory]
    [MemberData(nameof(TestSizes))]
    public void RoundTrip_TinkCrypto_FileApi(long size, string label)
    {
        _output.WriteLine($"Testing TinkCrypto file API round-trip: {label} ({size:N0} bytes)");

        string plainFile = Path.Combine(_tempDir, $"tc_plain_{size}.dat");
        string cipherFile = Path.Combine(_tempDir, $"tc_cipher_{size}.enc");
        string decryptedFile = Path.Combine(_tempDir, $"tc_decrypted_{size}.dat");

        try
        {
            GenerateTestFile(plainFile, size, 0x9ABCDEF0);

            var sw = System.Diagnostics.Stopwatch.StartNew();
            _crypto.Encrypt(plainFile, cipherFile);
            sw.Stop();
            _output.WriteLine($"  TinkCrypto Encrypt: {sw.Elapsed.TotalSeconds:F2}s");

            sw.Restart();
            _crypto.Decrypt(cipherFile, decryptedFile);
            sw.Stop();
            _output.WriteLine($"  TinkCrypto Decrypt: {sw.Elapsed.TotalSeconds:F2}s");

            VerifyFilesEqual(plainFile, decryptedFile, size);
            _output.WriteLine($"  PASS: Files match");
        }
        finally
        {
            TryDelete(plainFile, cipherFile, decryptedFile);
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  Round-trip via TinkCrypto (stream API)
    // ═══════════════════════════════════════════════════════════════════════

    [Theory]
    [MemberData(nameof(TestSizes))]
    public void RoundTrip_TinkCrypto_StreamApi(long size, string label)
    {
        _output.WriteLine($"Testing TinkCrypto stream API round-trip: {label} ({size:N0} bytes)");

        string plainFile = Path.Combine(_tempDir, $"tcs_plain_{size}.dat");
        string cipherFile = Path.Combine(_tempDir, $"tcs_cipher_{size}.enc");
        string decryptedFile = Path.Combine(_tempDir, $"tcs_decrypted_{size}.dat");

        try
        {
            GenerateTestFile(plainFile, size, 0xDEADBEEF);

            using (var inStream = new FileStream(plainFile, FileMode.Open, FileAccess.Read, FileShare.Read, 65536))
            using (var outStream = new FileStream(cipherFile, FileMode.Create, FileAccess.Write, FileShare.None, 65536))
            {
                _crypto.EncryptStream(inStream, outStream);
            }

            using (var inStream = new FileStream(cipherFile, FileMode.Open, FileAccess.Read, FileShare.Read, 65536))
            using (var outStream = new FileStream(decryptedFile, FileMode.Create, FileAccess.Write, FileShare.None, 65536))
            {
                _crypto.DecryptStream(inStream, outStream);
            }

            VerifyFilesEqual(plainFile, decryptedFile, size);
            _output.WriteLine($"  PASS: Files match");
        }
        finally
        {
            TryDelete(plainFile, cipherFile, decryptedFile);
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  Round-trip via TinkCrypto (bytes API - small sizes only)
    // ═══════════════════════════════════════════════════════════════════════

    [Theory]
    [InlineData(1)]
    [InlineData(100)]
    [InlineData(1024)]
    [InlineData(10_000)]
    [InlineData(100_000)]
    public void RoundTrip_TinkCrypto_BytesApi(int size)
    {
        _output.WriteLine($"Testing TinkCrypto bytes API: {size:N0} bytes");

        byte[] plain = TestHelpers.CreatePlaintext(size, 0xB0B);

        byte[] cipher = _crypto.EncryptBytes(plain);
        byte[] decrypted = _crypto.DecryptBytes(cipher);

        Assert.True(TestHelpers.FixedTimeEquals(plain, decrypted),
            $"Bytes round-trip failed for {size} bytes.");
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  Cross-check: TinkCrypto output can be decrypted by static API
    // ═══════════════════════════════════════════════════════════════════════

    [Theory]
    [MemberData(nameof(TestSizes))]
    public void TinkCrypto_Interop_WithStaticApi(long size, string label)
    {
        _output.WriteLine($"Testing TinkCrypto ↔ static API interop: {label} ({size:N0} bytes)");

        string plainFile = Path.Combine(_tempDir, $"interop_plain_{size}.dat");
        string cipherFile = Path.Combine(_tempDir, $"interop_cipher_{size}.enc");
        string decryptedFile = Path.Combine(_tempDir, $"interop_decrypted_{size}.dat");

        try
        {
            GenerateTestFile(plainFile, size, 0xCAFE1234);

            // Encrypt with TinkCrypto
            _crypto.Encrypt(plainFile, cipherFile);

            // Decrypt with static API (should work with same key)
            using (var inStream = new FileStream(cipherFile, FileMode.Open, FileAccess.Read, FileShare.Read, 65536))
            using (var outStream = new FileStream(decryptedFile, FileMode.Create, FileAccess.Write, FileShare.None, 65536))
            {
                Aes256GcmHkdf1MB.Decrypt(_key, inStream, outStream);
            }

            VerifyFilesEqual(plainFile, decryptedFile, size);
            _output.WriteLine($"  PASS: TinkCrypto → static API interop works");

            // Free round-1 intermediates before the reverse round to limit peak disk usage.
            TryDelete(cipherFile, decryptedFile);

            // Now the reverse: encrypt with static API, decrypt with TinkCrypto
            string cipherFile2 = Path.Combine(_tempDir, $"interop_cipher2_{size}.enc");
            string decryptedFile2 = Path.Combine(_tempDir, $"interop_decrypted2_{size}.dat");

            try
            {
                using (var inStream = new FileStream(plainFile, FileMode.Open, FileAccess.Read, FileShare.Read, 65536))
                using (var outStream = new FileStream(cipherFile2, FileMode.Create, FileAccess.Write, FileShare.None, 65536))
                {
                    Aes256GcmHkdf1MB.Encrypt(_key, inStream, outStream);
                }

                _crypto.Decrypt(cipherFile2, decryptedFile2);

                VerifyFilesEqual(plainFile, decryptedFile2, size);
                _output.WriteLine($"  PASS: Static API → TinkCrypto interop works");
            }
            finally { TryDelete(cipherFile2, decryptedFile2); }
        }
        finally
        {
            TryDelete(plainFile, cipherFile, decryptedFile);
        }
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  TinkCrypto instance edge cases
    // ═══════════════════════════════════════════════════════════════════════

    [Fact]
    public void TinkCrypto_Disposed_ThrowsObjectDisposedException()
    {
        var crypto = new TinkCrypto(_key);
        crypto.Dispose();

        Assert.Throws<ObjectDisposedException>(() =>
            crypto.EncryptBytes(new byte[] { 1, 2, 3 }));

        Assert.Throws<ObjectDisposedException>(() =>
            crypto.DecryptBytes(new byte[] { 1, 2, 3 }));
    }

    [Fact]
    public void TinkCrypto_Constructor_KeyValidation()
    {
        Assert.Throws<ArgumentNullException>(() => new TinkCrypto(null!));
        Assert.Throws<ArgumentException>(() => new TinkCrypto(new byte[16]));
        Assert.Throws<ArgumentException>(() => new TinkCrypto(new byte[64]));

        // 32 bytes is valid
        var crypto = new TinkCrypto(_key);
        Assert.Equal(32, crypto.Key.Length);
        crypto.Dispose();
    }

    [Fact]
    public void TinkCrypto_GenerateKey_ProducesValidKey()
    {
        byte[] key = TinkCrypto.GenerateKey();
        Assert.Equal(32, key.Length);

        int nonZero = 0;
        foreach (byte b in key) if (b != 0) nonZero++;
        Assert.True(nonZero > 0, "Generated key should not be all zeros");
    }

    [Fact]
    public void TinkCrypto_WithAssociatedData()
    {
        string plainFile = Path.Combine(_tempDir, "aad_plain.dat");
        string cipherFile = Path.Combine(_tempDir, "aad_cipher.enc");
        string decryptedFile = Path.Combine(_tempDir, "aad_decrypted.dat");
        string decryptedWrongFile = Path.Combine(_tempDir, "aad_wrong.dat");

        try
        {
            GenerateTestFile(plainFile, 100_000, 0x42);

            byte[] aad = System.Text.Encoding.UTF8.GetBytes("tink-crypto-test-aad");

            // Encrypt with AAD
            _crypto.AssociatedData = aad;
            _crypto.Encrypt(plainFile, cipherFile);

            // Decrypt with same AAD → works
            _crypto.Decrypt(cipherFile, decryptedFile);
            VerifyFilesEqual(plainFile, decryptedFile, 100_000);

            // Decrypt with wrong AAD → fails
            _crypto.AssociatedData = System.Text.Encoding.UTF8.GetBytes("wrong-aad");
            Assert.ThrowsAny<Exception>(() =>
                _crypto.Decrypt(cipherFile, decryptedWrongFile));

            _output.WriteLine("PASS: AAD authentication works correctly");
        }
        finally
        {
            _crypto.AssociatedData = null;
            TryDelete(plainFile, cipherFile, decryptedFile, decryptedWrongFile);
        }
    }

    [Fact]
    public void TinkCrypto_Dispose_ClearsKey()
    {
        var crypto = new TinkCrypto(_key);
        byte[] keyBeforeDispose = crypto.Key;

        // Before dispose: key copy is valid and matches
        Assert.True(TestHelpers.FixedTimeEquals(_key, keyBeforeDispose));

        crypto.Dispose();

        // After dispose: Key property throws ObjectDisposedException
        Assert.Throws<ObjectDisposedException>(() => crypto.Key);

        // Pre-dispose copy still has the original key (caller must zero it)
        Assert.True(TestHelpers.FixedTimeEquals(_key, keyBeforeDispose));

        // Clean up
        Array.Clear(keyBeforeDispose, 0, keyBeforeDispose.Length);
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  GetCiphertextLength tests
    // ═══════════════════════════════════════════════════════════════════════

    [Fact]
    public void GetCiphertextLength_Empty_Returns56()
    {
        // Empty: header (40) + tag (16) = 56
        Assert.Equal(56, Aes256GcmHkdf1MB.GetCiphertextLength(0));
    }

    [Theory]
    [InlineData(1, 57)]         // 40 + 1 + 16
    [InlineData(100, 156)]      // 40 + 100 + 16
    [InlineData(1_048_520, 1_048_576)]  // 40 + 1_048_520 + 16 = exactly 1 segment
    public void GetCiphertextLength_SingleSegment(long plainLen, long expectedCipherLen)
    {
        Assert.Equal(expectedCipherLen, Aes256GcmHkdf1MB.GetCiphertextLength(plainLen));
    }

    [Fact]
    public void GetCiphertextLength_MultipleSegments()
    {
        // Segment 0: 1_048_520 plain, cipher = 40 + 1_048_520 + 16 = 1_048_576
        // Just beyond: 1_048_521 plain
        // remaining = 1 byte → partial last segment: 1 + 16 = 17
        // total = 1_048_576 + 17 = 1_048_593
        Assert.Equal(1_048_593, Aes256GcmHkdf1MB.GetCiphertextLength(1_048_521));

        // 2 full segments of plaintext
        // seg0: 1_048_520, seg1: 1_048_560 → total plain = 2_097_080
        long full = 2_097_080;
        long expected = 40 + 1_048_520 + 16 + 1_048_560 + 16; // header + seg0 + seg1
        Assert.Equal(expected, Aes256GcmHkdf1MB.GetCiphertextLength(full));
    }

    [Fact]
    public void GetCiphertextLength_RoundTrip_MatchesActual()
    {
        // Verify prediction against actual encryption for various sizes
        long[] sizes = { 0, 1, 100, 1024, 1_048_520, 1_048_521, 2_097_080, 10_000_000 };

        foreach (long size in sizes)
        {
            long predicted = Aes256GcmHkdf1MB.GetCiphertextLength(size);

            using var msIn = new MemoryStream(new byte[size]);
            using var msOut = new MemoryStream();
            Aes256GcmHkdf1MB.Encrypt(_key, msIn, msOut);

            Assert.Equal(predicted, msOut.Length);
        }
    }

    [Fact]
    public void GetCiphertextLength_Negative_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            Aes256GcmHkdf1MB.GetCiphertextLength(-1));
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  ExtractKeyFromJsonKeyset tests
    // ═══════════════════════════════════════════════════════════════════════

    [Fact]
    public void ExtractKeyFromJsonKeyset_ValidKeyset()
    {
        // Build a valid AesGcmHkdfStreamingKey protobuf:
        // field 1 (version=0): 0x08 0x00
        // field 2 (key_value):  0x12 0x20 + 32 bytes of key
        // field 3 (params):     0x1A ... (nested, skipped)

        byte[] key = TestHelpers.CreateTestKey(0xCAFE);
        byte[] proto = BuildTinkKeyProtobuf(key);
        string b64 = Convert.ToBase64String(proto);
        string json = BuildTinkKeysetJson(b64);

        byte[] extracted = TinkCrypto.ExtractKeyFromJsonKeyset(json);
        Assert.True(TestHelpers.FixedTimeEquals(key, extracted));
    }

    [Fact]
    public void ExtractKeyFromJsonKeyset_Null_Throws()
    {
        Assert.Throws<ArgumentNullException>(() =>
            TinkCrypto.ExtractKeyFromJsonKeyset(null!));
    }

    [Fact]
    public void ExtractKeyFromJsonKeyset_NoValueField_Throws()
    {
        Assert.Throws<FormatException>(() =>
            TinkCrypto.ExtractKeyFromJsonKeyset("{}"));
    }

    [Fact]
    public void ExtractKeyFromJsonKeyset_InvalidBase64_Throws()
    {
        Assert.Throws<FormatException>(() =>
            TinkCrypto.ExtractKeyFromJsonKeyset("{\"value\":\"!!!not-base64!!!\"}"));
    }

    [Fact]
    public void ExtractKeyFromJsonKeyset_WrongKeySize_Throws()
    {
        // Protobuf with 16-byte key (wrong size)
        byte[] proto = new byte[] {
            0x08, 0x00,           // field 1 (version = 0)
            0x12, 0x10,           // field 2 (key_value), length = 16
            0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15  // 16 bytes
        };
        string b64 = Convert.ToBase64String(proto);
        string json = $"{{\"value\":\"{b64}\"}}";

        Assert.Throws<FormatException>(() =>
            TinkCrypto.ExtractKeyFromJsonKeyset(json));
    }

    [Fact]
    public void ExtractKeyFromJsonKeyset_ThenDecrypt_Works()
    {
        // Full integration: extract key from keyset, then encrypt/decrypt
        byte[] key = TestHelpers.CreateTestKey(0xBEEF);
        byte[] proto = BuildTinkKeyProtobuf(key);
        string json = BuildTinkKeysetJson(Convert.ToBase64String(proto));

        byte[] extracted = TinkCrypto.ExtractKeyFromJsonKeyset(json);

        using var crypto = new TinkCrypto(extracted);
        byte[] plain = TestHelpers.CreatePlaintext(5000, 0x42);
        byte[] cipher = crypto.EncryptBytes(plain);
        byte[] decrypted = crypto.DecryptBytes(cipher);

        Assert.True(TestHelpers.FixedTimeEquals(plain, decrypted));
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  Security Fix: TinkCrypto.Key returns clone, not internal reference
    // ═══════════════════════════════════════════════════════════════════════

    [Fact]
    public void TinkCrypto_Key_Property_ReturnsCopy()
    {
        byte[] originalKey = TestHelpers.CreateTestKey(0xC0DE);
        using var crypto = new TinkCrypto(originalKey);

        byte[] keyFromProperty = crypto.Key;

        // The returned key should have the same VALUE as the original
        Assert.True(TestHelpers.FixedTimeEquals(originalKey, keyFromProperty));

        // But it should be a DIFFERENT array (not the same reference)
        Assert.NotSame(crypto.Key, crypto.Key);
    }

    [Fact]
    public void TinkCrypto_Key_Property_MutatingReturnedCopy_DoesNotAffectInternalKey()
    {
        byte[] originalKey = TestHelpers.CreateTestKey(0xFEED);
        using var crypto = new TinkCrypto(originalKey);

        // Get a copy and mutate it
        byte[] keyCopy = crypto.Key;
        for (int i = 0; i < keyCopy.Length; i++)
            keyCopy[i] = 0xFF;

        // Encrypt/decrypt should still work with the original key
        byte[] plain = TestHelpers.CreatePlaintext(1000, 0x42);
        byte[] cipher = crypto.EncryptBytes(plain);
        byte[] decrypted = crypto.DecryptBytes(cipher);

        Assert.True(TestHelpers.FixedTimeEquals(plain, decrypted),
            "Mutating Key property copy should not affect internal key state.");
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  Lazy File Stream tests
    // ═══════════════════════════════════════════════════════════════════════

    [Theory]
    [InlineData(1)]
    [InlineData(100)]
    [InlineData(1024)]
    [InlineData(10_000)]
    [InlineData(1_048_520)]
    [InlineData(1_048_521)]
    public void CreateEncryptFileStream_RoundTrip(int size)
    {
        string plainFile = Path.Combine(_tempDir, "lfs_plain.dat");
        string cipherFile = Path.Combine(_tempDir, "lfs_cipher.enc");

        try
        {
            byte[] original = TestHelpers.CreatePlaintext(size, 0xABCD);
            File.WriteAllBytes(plainFile, original);

            // Encrypt via lazy file stream
            using (var encryptStream = _crypto.CreateEncryptFileStream(cipherFile))
            {
                byte[] plainBytes = File.ReadAllBytes(plainFile);
                encryptStream.Write(plainBytes, 0, plainBytes.Length);
            }

            // Decrypt via lazy file stream
            using (var decryptStream = _crypto.CreateDecryptFileStream(cipherFile))
            using (var msOut = new MemoryStream())
            {
                decryptStream.CopyTo(msOut);
                byte[] decrypted = msOut.ToArray();
                Assert.True(TestHelpers.FixedTimeEquals(original, decrypted),
                    $"Lazy file stream round-trip failed for {size} bytes.");
            }
        }
        finally
        {
            TryDelete(plainFile, cipherFile);
        }
    }

    [Fact]
    public void CreateEncryptFileStream_EmptyFile()
    {
        string cipherFile = Path.Combine(_tempDir, "lfs_empty.enc");

        try
        {
            using (var encryptStream = _crypto.CreateEncryptFileStream(cipherFile))
            {
                // Write nothing — dispose should still write header + empty segment
            }

            // Should be decryptable (produces empty plaintext)
            using (var decryptStream = _crypto.CreateDecryptFileStream(cipherFile))
            using (var msOut = new MemoryStream())
            {
                decryptStream.CopyTo(msOut);
                Assert.Empty(msOut.ToArray());
            }
        }
        finally
        {
            TryDelete(cipherFile);
        }
    }

    [Fact]
    public void CreateDecryptFileStream_FileNotFound_Throws()
    {
        string missingFile = Path.Combine(_tempDir, "does_not_exist.enc");
        Assert.Throws<FileNotFoundException>(() =>
            _crypto.CreateDecryptFileStream(missingFile));
    }

#if NET6_0_OR_GREATER
    // ═══════════════════════════════════════════════════════════════════════
    //  Streaming round-trip with no disk and bounded memory (in-memory pipe)
    // ═══════════════════════════════════════════════════════════════════════

    /// <summary>
    /// Round-trips a very large payload (default 100 GiB) entirely in memory with
    /// bounded RAM and zero disk. Plaintext is generated on the fly, encrypted on a
    /// producer task, piped as ciphertext straight into the decryptor, and the
    /// decrypted output is compared against the same seeded sequence — so neither
    /// the plaintext nor the ciphertext is ever materialized. Memory stays at
    /// roughly one segment (~1 MiB) per side plus the pipe's backpressure buffer.
    /// This exercises thousands of segments, the segment-counter increment, the
    /// non-last/last-flag transition, and GCM tag verification on every segment.
    /// </summary>
    /// <remarks>
    /// Gated behind <c>TINK_RUN_HUGE_TESTS=1</c> (it pushes ~100 GiB through
    /// AES-GCM and takes minutes). Override the size in bytes with
    /// <c>TINK_HUGE_SIZE_BYTES</c> — set it small to smoke-test the harness.
    /// </remarks>
    [Fact]
    public async Task RoundTrip_Streaming_NoDisk_Huge()
    {
        if (!RunHugeTests)
            return;

        long size = 100L * 1024 * 1024 * 1024; // 100 GiB
        string? sizeOverride = Environment.GetEnvironmentVariable("TINK_HUGE_SIZE_BYTES");
        if (!string.IsNullOrEmpty(sizeOverride) && long.TryParse(sizeOverride, out long parsed) && parsed >= 0)
            size = parsed;

        const ulong seed = 0xC0FFEE123456789UL;
        byte[] key = TinkCrypto.GenerateKey();

        _output.WriteLine($"Streaming no-disk round-trip: {size:N0} bytes ({size / 1024.0 / 1024 / 1024:F2} GiB)");
        var sw = System.Diagnostics.Stopwatch.StartNew();

        var pipe = new Pipe();

        // Producer task: generate plaintext on the fly -> encrypt -> ciphertext into the pipe.
        Task producer = Task.Run(async () =>
        {
            await using Stream enc = Aes256GcmHkdf1MB.CreateEncryptStream(key, pipe.Writer.AsStream());
            using var plaintext = new SeededDataStream(size, seed);
            await plaintext.CopyToAsync(enc);
            // Disposing 'enc' writes the final segment and completes the pipe writer (EOF).
        });

        // Consumer: decrypt from the pipe and compare against the same seeded sequence.
        long verified = 0;
        await using (Stream dec = Aes256GcmHkdf1MB.CreateDecryptStream(key, pipe.Reader.AsStream()))
        using (var expected = new SeededDataStream(size, seed))
        {
            byte[] got = new byte[1 << 20];
            byte[] exp = new byte[1 << 20];
            int n;
            while ((n = await dec.ReadAsync(got)) > 0)
            {
                int off = 0;
                while (off < n) off += expected.Read(exp, off, n - off);
                if (!got.AsSpan(0, n).SequenceEqual(exp.AsSpan(0, n)))
                    Assert.Fail($"Plaintext mismatch at offset {verified}.");
                verified += n;
            }
        }

        await producer; // surface any encrypt-side exception
        sw.Stop();

        Assert.Equal(size, verified);
        double gib = size / 1024.0 / 1024 / 1024;
        _output.WriteLine($"  PASS: {verified:N0} bytes round-tripped in {sw.Elapsed.TotalSeconds:F1}s " +
                          $"({(sw.Elapsed.TotalSeconds > 0 ? gib / sw.Elapsed.TotalSeconds : 0):F2} GiB/s)");
    }

    /// <summary>
    /// Deterministic, length-bounded pseudo-random byte source (xorshift64*). The
    /// produced sequence depends only on the total number of bytes read, not on how
    /// reads are chunked, so two instances created with the same seed yield identical
    /// streams — letting us compare decrypted output without ever storing the plaintext.
    /// </summary>
    private sealed class SeededDataStream : Stream
    {
        private long _remaining;
        private ulong _state;
        private readonly byte[] _block = new byte[8];
        private int _blockPos = 8;

        public SeededDataStream(long length, ulong seed)
        {
            _remaining = length;
            _state = seed == 0 ? 0x9E3779B97F4A7C15UL : seed; // xorshift must not start at 0
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_remaining <= 0) return 0;
            int n = (int)Math.Min(count, _remaining);
            for (int i = 0; i < n; i++)
            {
                if (_blockPos == 8)
                {
                    _state ^= _state >> 12;
                    _state ^= _state << 25;
                    _state ^= _state >> 27;
                    ulong v = _state * 0x2545F4914F6CDD1DUL;
                    for (int b = 0; b < 8; b++) _block[b] = (byte)(v >> (b * 8));
                    _blockPos = 0;
                }
                buffer[offset + i] = _block[_blockPos++];
            }
            _remaining -= n;
            return n;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override void Flush() { }
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
#endif

    // ═══════════════════════════════════════════════════════════════════════
    //  Helpers
    // ═══════════════════════════════════════════════════════════════════════

    /// <summary>
    /// Builds a minimal AesGcmHkdfStreamingKey protobuf.
    /// </summary>
    private static byte[] BuildTinkKeyProtobuf(byte[] key)
    {
        using var ms = new MemoryStream();
        // Field 1: version = 0 (varint)
        ms.WriteByte(0x08);
        ms.WriteByte(0x00);
        // Field 2: key_value = 32 bytes (tag 0x12, varint length 0x20)
        ms.WriteByte(0x12);
        ms.WriteByte(0x20);
        ms.Write(key, 0, key.Length);
        return ms.ToArray();
    }

    /// <summary>
    /// Builds a minimal Tink JSON keyset containing the given base64-encoded protobuf value.
    /// </summary>
    private static string BuildTinkKeysetJson(string base64Value)
    {
        return $@"{{
  ""primaryKeyId"": 12345,
  ""key"": [
    {{
      ""keyData"": {{
        ""typeUrl"": ""type.googleapis.com/google.crypto.tink.AesGcmHkdfStreamingKey"",
        ""value"": ""{base64Value}"",
        ""keyMaterialType"": ""SYMMETRIC""
      }},
      ""keyId"": 12345,
      ""outputPrefixType"": ""RAW"",
      ""status"": ""ENABLED""
    }}
  ]
}}";
    }

    /// <summary>
    /// Generates a file with deterministic pseudo-random data using xorshift32.
    /// </summary>
    private static void GenerateTestFile(string path, long size, uint seed)
    {
        using var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None, 65536);
        byte[] buffer = new byte[65536];
        long remaining = size;
        uint state = seed;

        while (remaining > 0)
        {
            int chunk = (int)Math.Min(buffer.Length, remaining);
            FillBufferXorShift(buffer, chunk, ref state);
            fs.Write(buffer, 0, chunk);
            remaining -= chunk;
        }
    }

    private static void FillBufferXorShift(byte[] buffer, int count, ref uint state)
    {
        for (int i = 0; i < count; i++)
        {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            buffer[i] = (byte)(state & 0xFF);
        }
    }

    private static void VerifyFilesEqual(string expectedPath, string actualPath, long expectedSize)
    {
        var fi = new FileInfo(actualPath);
        Assert.Equal(expectedSize, fi.Length);

        if (expectedSize <= 100_000_000)
        {
            VerifyByteByByte(expectedPath, actualPath);
        }
        else
        {
            VerifyByHash(expectedPath, actualPath);
        }
    }

    private static void VerifyByteByByte(string expectedPath, string actualPath)
    {
        using var fs1 = new FileStream(expectedPath, FileMode.Open, FileAccess.Read, FileShare.Read, 65536);
        using var fs2 = new FileStream(actualPath, FileMode.Open, FileAccess.Read, FileShare.Read, 65536);

        byte[] buf1 = new byte[65536];
        byte[] buf2 = new byte[65536];
        long position = 0;

        while (true)
        {
            int n1 = fs1.Read(buf1, 0, buf1.Length);
            int n2 = fs2.Read(buf2, 0, buf2.Length);

            Assert.Equal(n1, n2);

            if (n1 == 0) break;

            for (int i = 0; i < n1; i++)
            {
                if (buf1[i] != buf2[i])
                {
                    Assert.Fail(
                        $"File mismatch at byte offset {position + i}: " +
                        $"expected 0x{buf1[i]:X2}, got 0x{buf2[i]:X2}");
                }
            }

            position += n1;
        }
    }

    private static void VerifyByHash(string expectedPath, string actualPath)
    {
        byte[] hash1, hash2;
        using (var sha = SHA256.Create())
        {
            using var fs1 = new FileStream(expectedPath, FileMode.Open, FileAccess.Read, FileShare.Read, 65536);
            hash1 = sha.ComputeHash(fs1);

            using var fs2 = new FileStream(actualPath, FileMode.Open, FileAccess.Read, FileShare.Read, 65536);
            hash2 = sha.ComputeHash(fs2);
        }

        Assert.True(TestHelpers.FixedTimeEquals(hash1, hash2),
            $"Hash mismatch!\n  Expected: {TestHelpers.HexEncode(hash1)}\n  Actual:   {TestHelpers.HexEncode(hash2)}");
    }

    private static void TryDelete(params string[] paths)
    {
        foreach (string path in paths)
        {
            try { File.Delete(path); } catch { /* best effort */ }
        }
    }
}
