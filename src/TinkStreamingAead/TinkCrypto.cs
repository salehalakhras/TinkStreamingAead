using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace TinkStreamingAead;

/// <summary>
/// A user-friendly wrapper around <see cref="Aes256GcmHkdf1MB"/> that holds
/// the key and optional associated data, enabling one-liner encrypt/decrypt
/// calls without passing the key every time.
/// </summary>
/// <remarks>
/// <para><b>Quick start:</b></para>
/// <code>
/// // Generate a key (save this securely!)
/// byte[] key = TinkCrypto.GenerateKey();
///
/// // Create a crypto instance
/// var crypto = new TinkCrypto(key);
///
/// // Encrypt/decrypt files with a single line
/// crypto.EncryptFile("document.pdf", "document.pdf.enc");
/// crypto.DecryptFile("document.pdf.enc", "document_decrypted.pdf");
///
/// // Or work with in-memory data
/// byte[] ciphertext = crypto.EncryptBytes(plaintext);
/// byte[] decrypted = crypto.DecryptBytes(ciphertext);
///
/// // For multi-threaded scenarios, create one instance per thread
/// var workerCrypto = new TinkCrypto(key);
/// </code>
/// <para><b>Thread safety:</b> Each instance is safe to use from a single
/// thread at a time. For multi-threaded scenarios, create one instance per
/// thread sharing the same key, or use <see cref="Aes256GcmHkdf1MB"/> directly
/// with per-call keys.</para>
/// </remarks>
public class TinkCrypto : IDisposable
{
    private byte[] _key;
    private byte[]? _associatedData;
    private bool _disposed;

    /// <summary>
    /// Creates a new <see cref="TinkCrypto"/> instance with the given key
    /// and optional associated data.
    /// </summary>
    /// <param name="key">A 32-byte AES-256 master key.</param>
    /// <param name="associatedData">
    /// Optional associated data (AAD) that will be authenticated during
    /// encryption but not kept secret. Can be changed later via
    /// <see cref="AssociatedData"/>.
    /// </param>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="key"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">Thrown if <paramref name="key"/> is not exactly 32 bytes.</exception>
    public TinkCrypto(byte[] key, byte[]? associatedData = null)
    {
        Aes256GcmHkdf1MB.ValidateKey(key);
        _key = (byte[])key.Clone();
        _associatedData = associatedData;
    }

    /// <summary>
    /// Returns a copy of the 32-byte AES-256 master key.
    /// Callers should zero the returned array after use.
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if this instance has been disposed.</exception>
    public byte[] Key => _key is not null
        ? (byte[])_key.Clone()
        : throw new ObjectDisposedException(nameof(TinkCrypto));

    /// <summary>
    /// Optional associated data (AAD) that will be authenticated during
    /// encryption but not kept secret. Must match between encryption and
    /// decryption, otherwise decryption will fail with a cryptographic error.
    /// Set to <c>null</c> if you don't need it.
    /// </summary>
    public byte[]? AssociatedData
    {
        get => _associatedData;
        set => _associatedData = value;
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  File Encryption / Decryption (Blocking)
    // ═══════════════════════════════════════════════════════════════════════

    /// <summary>
    /// Encrypts a file and writes the ciphertext to another file.
    /// </summary>
    /// <param name="inputFilePath">Path to the plaintext file.</param>
    /// <param name="outputFilePath">Path where the encrypted file will be written.</param>
    /// <exception cref="ObjectDisposedException">Thrown if this instance has been disposed.</exception>
    /// <exception cref="FileNotFoundException">Thrown if the input file does not exist.</exception>
    public void EncryptFile(string inputFilePath, string outputFilePath)
    {
        RequireNotDisposed();
        using var input = new FileStream(inputFilePath, FileMode.Open, FileAccess.Read, FileShare.Read, 65536);
        using var output = new FileStream(outputFilePath, FileMode.Create, FileAccess.Write, FileShare.None, 65536);
        Aes256GcmHkdf1MB.Encrypt(_key, input, output, _associatedData);
    }

    /// <summary>
    /// Decrypts a file and writes the plaintext to another file.
    /// </summary>
    /// <param name="inputFilePath">Path to the encrypted file.</param>
    /// <param name="outputFilePath">Path where the decrypted file will be written.</param>
    /// <exception cref="ObjectDisposedException">Thrown if this instance has been disposed.</exception>
    /// <exception cref="FileNotFoundException">Thrown if the input file does not exist.</exception>
    /// <exception cref="CryptographicException">
    /// Thrown if decryption fails (wrong key, corrupted data, or wrong associated data).
    /// </exception>
    public void DecryptFile(string inputFilePath, string outputFilePath)
    {
        RequireNotDisposed();
        using var input = new FileStream(inputFilePath, FileMode.Open, FileAccess.Read, FileShare.Read, 65536);
        using var output = new FileStream(outputFilePath, FileMode.Create, FileAccess.Write, FileShare.None, 65536);
        Aes256GcmHkdf1MB.Decrypt(_key, input, output, _associatedData);
    }

    /// <summary>
    /// Shorter alias for <see cref="EncryptFile"/>.
    /// </summary>
    public void Encrypt(string inputFilePath, string outputFilePath)
        => EncryptFile(inputFilePath, outputFilePath);

    /// <summary>
    /// Shorter alias for <see cref="DecryptFile"/>.
    /// </summary>
    public void Decrypt(string inputFilePath, string outputFilePath)
        => DecryptFile(inputFilePath, outputFilePath);

    // ═══════════════════════════════════════════════════════════════════════
    //  File Encryption / Decryption (Async)
    // ═══════════════════════════════════════════════════════════════════════

    /// <summary>
    /// Encrypts a file asynchronously and writes the ciphertext to another file.
    /// </summary>
    /// <param name="inputFilePath">Path to the plaintext file.</param>
    /// <param name="outputFilePath">Path where the encrypted file will be written.</param>
    /// <param name="progress">
    /// Optional progress reporter. Called after each ~1 MB segment with the
    /// cumulative number of plaintext bytes processed.
    /// </param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <exception cref="ObjectDisposedException">Thrown if this instance has been disposed.</exception>
    public
#if NET6_0_OR_GREATER
        ValueTask
#else
        Task
#endif
        EncryptFileAsync(string inputFilePath, string outputFilePath,
                         IProgress<long>? progress = null,
                         CancellationToken cancellationToken = default)
    {
        RequireNotDisposed();
        return EncryptFileAsyncImpl(inputFilePath, outputFilePath, progress, cancellationToken);
    }

    private async
#if NET6_0_OR_GREATER
        ValueTask
#else
        Task
#endif
        EncryptFileAsyncImpl(string input, string output,
                             IProgress<long>? progress, CancellationToken ct)
    {
#if NET6_0_OR_GREATER
        await using var inStream = new FileStream(input, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, FileOptions.Asynchronous);
        await using var outStream = new FileStream(output, FileMode.Create, FileAccess.Write, FileShare.None, 65536, FileOptions.Asynchronous);
#else
        using var inStream = new FileStream(input, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, true);
        using var outStream = new FileStream(output, FileMode.Create, FileAccess.Write, FileShare.None, 65536, true);
#endif
        await Aes256GcmHkdf1MB.EncryptAsync(_key, inStream, outStream, _associatedData, progress, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Decrypts a file asynchronously and writes the plaintext to another file.
    /// </summary>
    /// <param name="inputFilePath">Path to the encrypted file.</param>
    /// <param name="outputFilePath">Path where the decrypted file will be written.</param>
    /// <param name="progress">
    /// Optional progress reporter. Called after each ~1 MB segment with the
    /// cumulative number of plaintext bytes processed.
    /// </param>
    /// <param name="cancellationToken">Optional cancellation token.</param>
    /// <exception cref="ObjectDisposedException">Thrown if this instance has been disposed.</exception>
    public
#if NET6_0_OR_GREATER
        ValueTask
#else
        Task
#endif
        DecryptFileAsync(string inputFilePath, string outputFilePath,
                         IProgress<long>? progress = null,
                         CancellationToken cancellationToken = default)
    {
        RequireNotDisposed();
        return DecryptFileAsyncImpl(inputFilePath, outputFilePath, progress, cancellationToken);
    }

    private async
#if NET6_0_OR_GREATER
        ValueTask
#else
        Task
#endif
        DecryptFileAsyncImpl(string input, string output,
                             IProgress<long>? progress, CancellationToken ct)
    {
#if NET6_0_OR_GREATER
        await using var inStream = new FileStream(input, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, FileOptions.Asynchronous);
        await using var outStream = new FileStream(output, FileMode.Create, FileAccess.Write, FileShare.None, 65536, FileOptions.Asynchronous);
#else
        using var inStream = new FileStream(input, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, true);
        using var outStream = new FileStream(output, FileMode.Create, FileAccess.Write, FileShare.None, 65536, true);
#endif
        await Aes256GcmHkdf1MB.DecryptAsync(_key, inStream, outStream, _associatedData, progress, ct).ConfigureAwait(false);
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  Buffer / In-Memory Encryption
    // ═══════════════════════════════════════════════════════════════════════

    /// <summary>
    /// Encrypts a byte array and returns the ciphertext as a new byte array.
    /// </summary>
    /// <param name="plaintext">The data to encrypt.</param>
    /// <returns>The encrypted data (header + segments).</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this instance has been disposed.</exception>
    public byte[] EncryptBytes(byte[] plaintext)
    {
        RequireNotDisposed();
        using var msIn = new MemoryStream(plaintext);
        using var msOut = new MemoryStream();
        Aes256GcmHkdf1MB.Encrypt(_key, msIn, msOut, _associatedData);
        return msOut.ToArray();
    }

    /// <summary>
    /// Decrypts a byte array and returns the plaintext as a new byte array.
    /// </summary>
    /// <param name="ciphertext">The encrypted data (header + segments).</param>
    /// <returns>The decrypted plaintext.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this instance has been disposed.</exception>
    /// <exception cref="CryptographicException">Thrown if decryption fails.</exception>
    public byte[] DecryptBytes(byte[] ciphertext)
    {
        RequireNotDisposed();
        using var msIn = new MemoryStream(ciphertext);
        using var msOut = new MemoryStream();
        Aes256GcmHkdf1MB.Decrypt(_key, msIn, msOut, _associatedData);
        return msOut.ToArray();
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  Stream Encryption / Decryption (Blocking)
    // ═══════════════════════════════════════════════════════════════════════

    /// <summary>
    /// Encrypts data from <paramref name="plaintext"/> and writes the
    /// ciphertext to <paramref name="ciphertext"/>. Neither stream is
    /// disposed by this method.
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if this instance has been disposed.</exception>
    public void EncryptStream(Stream plaintext, Stream ciphertext)
    {
        RequireNotDisposed();
        Aes256GcmHkdf1MB.Encrypt(_key, plaintext, ciphertext, _associatedData);
    }

    /// <summary>
    /// Decrypts data from <paramref name="ciphertext"/> and writes the
    /// plaintext to <paramref name="plaintext"/>. Neither stream is
    /// disposed by this method.
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if this instance has been disposed.</exception>
    public void DecryptStream(Stream ciphertext, Stream plaintext)
    {
        RequireNotDisposed();
        Aes256GcmHkdf1MB.Decrypt(_key, ciphertext, plaintext, _associatedData);
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  Stream Encryption / Decryption (Async)
    // ═══════════════════════════════════════════════════════════════════════

    /// <summary>
    /// Encrypts data from <paramref name="plaintext"/> to
    /// <paramref name="ciphertext"/> asynchronously.
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if this instance has been disposed.</exception>
    public
#if NET6_0_OR_GREATER
        ValueTask
#else
        Task
#endif
        EncryptStreamAsync(Stream plaintext, Stream ciphertext,
                           IProgress<long>? progress = null,
                           CancellationToken cancellationToken = default)
    {
        RequireNotDisposed();
        return Aes256GcmHkdf1MB.EncryptAsync(_key, plaintext, ciphertext, _associatedData, progress, cancellationToken);
    }

    /// <summary>
    /// Decrypts data from <paramref name="ciphertext"/> to
    /// <paramref name="plaintext"/> asynchronously.
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if this instance has been disposed.</exception>
    public
#if NET6_0_OR_GREATER
        ValueTask
#else
        Task
#endif
        DecryptStreamAsync(Stream ciphertext, Stream plaintext,
                           IProgress<long>? progress = null,
                           CancellationToken cancellationToken = default)
    {
        RequireNotDisposed();
        return Aes256GcmHkdf1MB.DecryptAsync(_key, ciphertext, plaintext, _associatedData, progress, cancellationToken);
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  Lazy Streaming API
    // ═══════════════════════════════════════════════════════════════════════

    /// <summary>
    /// Creates a writable encrypting stream. When you write plaintext to it,
    /// encrypted data is written to <paramref name="ciphertext"/>.
    /// Disposing the returned stream also disposes <paramref name="ciphertext"/>.
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if this instance has been disposed.</exception>
    public Stream CreateEncryptStream(Stream ciphertext)
    {
        RequireNotDisposed();
        return Aes256GcmHkdf1MB.CreateEncryptStream(_key, ciphertext, _associatedData);
    }

    /// <summary>
    /// Creates a readable decrypting stream. When you read from it, decrypted
    /// plaintext is read from <paramref name="ciphertext"/> on-the-fly.
    /// Disposing the returned stream also disposes <paramref name="ciphertext"/>.
    /// </summary>
    /// <exception cref="ObjectDisposedException">Thrown if this instance has been disposed.</exception>
    public Stream CreateDecryptStream(Stream ciphertext)
    {
        RequireNotDisposed();
        return Aes256GcmHkdf1MB.CreateDecryptStream(_key, ciphertext, _associatedData);
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  Lazy File Stream API
    // ═══════════════════════════════════════════════════════════════════════

    /// <summary>
    /// Opens a file for writing and returns a lazy encrypting stream.
    /// Plaintext written to the returned stream is encrypted and written to
    /// the file. Disposing the returned stream closes the file.
    /// </summary>
    /// <param name="filePath">Path to the output ciphertext file.</param>
    /// <param name="bufferSize">Optional buffer size for the underlying <see cref="FileStream"/> (default: 64 KiB).</param>
    /// <returns>A writable <see cref="Stream"/> that encrypts data to the file.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this instance has been disposed.</exception>
    public Stream CreateEncryptFileStream(string filePath, int bufferSize = 65536)
    {
        RequireNotDisposed();
        var fs = new FileStream(filePath, FileMode.Create, FileAccess.Write, FileShare.None, bufferSize);
        return Aes256GcmHkdf1MB.CreateEncryptStream(_key, fs, _associatedData);
    }

    /// <summary>
    /// Opens a file for reading and returns a lazy decrypting stream.
    /// Data read from the returned stream is decrypted on-the-fly from the
    /// encrypted file. Disposing the returned stream closes the file.
    /// </summary>
    /// <param name="filePath">Path to the encrypted input file.</param>
    /// <param name="bufferSize">Optional buffer size for the underlying <see cref="FileStream"/> (default: 64 KiB).</param>
    /// <returns>A readable <see cref="Stream"/> that decrypts data from the file.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if this instance has been disposed.</exception>
    /// <exception cref="FileNotFoundException">Thrown if the file does not exist.</exception>
    public Stream CreateDecryptFileStream(string filePath, int bufferSize = 65536)
    {
        RequireNotDisposed();
        var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize);
        return Aes256GcmHkdf1MB.CreateDecryptStream(_key, fs, _associatedData);
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  Static Utilities
    // ═══════════════════════════════════════════════════════════════════════

    /// <summary>
    /// Generates a cryptographically random 32-byte key suitable for AES-256.
    /// </summary>
    /// <returns>A new random 32-byte key.</returns>
    public static byte[] GenerateKey()
    {
        byte[] key = new byte[Aes256GcmHkdf1MB.KeySize];
        using var rng = RandomNumberGenerator.Create();
        rng.GetBytes(key);
        return key;
    }

    /// <summary>
    /// Extracts the raw 32-byte AES-256 key from a Google Tink JSON keyset.
    /// </summary>
    /// <param name="jsonKeyset">
    /// A Tink keyset in JSON format. Must contain at least one enabled
    /// key of type <c>AesGcmHkdfStreamingKey</c>.
    /// </param>
    /// <returns>The raw 32-byte key material.</returns>
    /// <exception cref="ArgumentNullException">
    /// Thrown if <paramref name="jsonKeyset"/> is <c>null</c>.
    /// </exception>
    /// <exception cref="FormatException">
    /// Thrown if the JSON is malformed, contains no suitable key, or the
    /// key material is not exactly 32 bytes.
    /// </exception>
    /// <remarks>
    /// <para>
    /// Tink keysets use protocol buffers for the key material. This method
    /// parses the base64-encoded protobuf in the <c>value</c> field without
    /// requiring a protobuf library dependency.
    /// </para>
    /// <para>
    /// The keyset JSON looks like:
    /// </para>
    /// <code>
    /// {
    ///   "primaryKeyId": 12345,
    ///   "key": [
    ///     {
    ///       "keyData": {
    ///         "typeUrl": "type.googleapis.com/google.crypto.tink.AesGcmHkdfStreamingKey",
    ///         "value": "EgQKAiA...",
    ///         "keyMaterialType": "SYMMETRIC"
    ///       },
    ///       "keyId": 12345,
    ///       "outputPrefixType": "RAW",
    ///       "status": "ENABLED"
    ///     }
    ///   ]
    /// }
    /// </code>
    /// </remarks>
    public static byte[] ExtractKeyFromJsonKeyset(string jsonKeyset)
    {
        if (jsonKeyset is null)
            throw new ArgumentNullException(nameof(jsonKeyset));

        // Find the first "value" field in the JSON
        // We look for: "value": "base64string"
        const string valueTag = "\"value\"";
        int valueIdx = jsonKeyset.IndexOf(valueTag, StringComparison.Ordinal);
        if (valueIdx < 0)
            throw new FormatException("No 'value' field found in the Tink keyset JSON.");

        // Find the colon after "value"
        int colonIdx = jsonKeyset.IndexOf(':', valueIdx + valueTag.Length);
        if (colonIdx < 0)
            throw new FormatException("Malformed Tink keyset JSON.");

        // Find the opening quote of the base64 string
        int openQuote = jsonKeyset.IndexOf('"', colonIdx + 1);
        if (openQuote < 0)
            throw new FormatException("Malformed Tink keyset JSON: expected opening quote.");

        int closeQuote = jsonKeyset.IndexOf('"', openQuote + 1);
        if (closeQuote < 0)
            throw new FormatException("Malformed Tink keyset JSON: expected closing quote.");

        string base64Value = jsonKeyset.Substring(openQuote + 1, closeQuote - openQuote - 1);
        if (string.IsNullOrEmpty(base64Value))
            throw new FormatException("Empty value field in Tink keyset JSON.");

        byte[] protobuf;
        try
        {
            protobuf = Convert.FromBase64String(base64Value);
        }
        catch (FormatException ex)
        {
            throw new FormatException("Invalid base64 in Tink keyset value field.", ex);
        }

        return ParseAesGcmHkdfStreamingKey(protobuf);
    }

    /// <summary>
    /// Parses the AesGcmHkdfStreamingKey protobuf to extract the raw key material.
    ///
    /// Proto definition:
    ///   message AesGcmHkdfStreamingKey {
    ///     uint32 version = 1;                // field 1, wire type 0 (varint), tag = 0x08
    ///     bytes  key_value = 2;              // field 2, wire type 2 (length-delimited), tag = 0x12
    ///     AesGcmHkdfStreamingParams params = 3;  // field 3, wire type 2, tag = 0x1A
    ///   }
    /// </summary>
    private static byte[] ParseAesGcmHkdfStreamingKey(byte[] protobuf)
    {
        int pos = 0;
        while (pos < protobuf.Length)
        {
            if (pos >= protobuf.Length)
                break;

            // Read varint tag
            (int fieldNumber, int wireType) = ReadVarintTag(protobuf, ref pos);

            if (fieldNumber == 2 && wireType == 2)
            {
                // key_value field — length-delimited
                (int length, _) = ReadVarint(protobuf, ref pos);
                if (pos + length > protobuf.Length)
                    throw new FormatException("Truncated key_value field in Tink keyset protobuf.");

                if (length != Aes256GcmHkdf1MB.KeySize)
                    throw new FormatException(
                        $"Expected key_value of {Aes256GcmHkdf1MB.KeySize} bytes, got {length}.");

                byte[] key = new byte[length];
                Buffer.BlockCopy(protobuf, pos, key, 0, length);
                return key;
            }
            else if (wireType == 0)
            {
                // Varint field — skip the value
                ReadVarint(protobuf, ref pos);
            }
            else if (wireType == 2)
            {
                // Length-delimited field — skip
                (int length, _) = ReadVarint(protobuf, ref pos);
                pos += length;
            }
            else
            {
                throw new FormatException($"Unsupported protobuf wire type: {wireType}");
            }
        }

        throw new FormatException("key_value field (field 2) not found in Tink keyset protobuf.");
    }

    /// <summary>
    /// Reads a protobuf varint and returns (value, wireType).
    /// The tag is encoded as: (field_number &lt;&lt; 3) | wire_type.
    /// </summary>
    private static (int fieldNumber, int wireType) ReadVarintTag(byte[] data, ref int pos)
    {
        (int tag, _) = ReadVarint(data, ref pos);
        int wireType = tag & 0x07;
        int fieldNumber = tag >> 3;
        return (fieldNumber, wireType);
    }

    /// <summary>
    /// Reads a protobuf varint from the byte array starting at pos.
    /// Returns (value, bytesRead) and advances pos.
    /// </summary>
    private static (int value, int bytesRead) ReadVarint(byte[] data, ref int pos)
    {
        int value = 0;
        int shift = 0;
        int bytesRead = 0;
        while (pos < data.Length)
        {
            byte b = data[pos++];
            bytesRead++;
            value |= (b & 0x7F) << shift;
            if ((b & 0x80) == 0)
                break;
            shift += 7;
        }
        return (value, bytesRead);
    }

    // ═══════════════════════════════════════════════════════════════════════
    //  Disposal
    // ═══════════════════════════════════════════════════════════════════════

    /// <summary>
    /// Zeroes the key material and disposes this instance.
    /// </summary>
    public void Dispose()
    {
        if (!_disposed)
        {
            if (_key is not null)
            {
#if NET6_0_OR_GREATER
                CryptographicOperations.ZeroMemory(_key);
#else
                Array.Clear(_key, 0, _key.Length);
#endif
                _key = null!;
            }
            _associatedData = null;
            _disposed = true;
        }
        GC.SuppressFinalize(this);
    }

    private void RequireNotDisposed()
    {
        if (_disposed)
            throw new ObjectDisposedException(nameof(TinkCrypto),
                "This TinkCrypto instance has been disposed and can no longer be used.");
    }
}
