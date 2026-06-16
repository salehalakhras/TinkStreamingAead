using System;
using System.Security.Cryptography;

namespace TinkStreamingAead;

/// <summary>
/// Implements HKDF (HMAC-based Key Derivation Function) as defined in RFC 5869,
/// using HMAC-SHA256 as the underlying hash function.
/// </summary>
/// <remarks>
/// <para>
/// HKDF consists of two phases:
/// </para>
/// <list type="number">
///   <item><description><c>Extract</c> — derives a pseudo-random key (PRK) from the input key material and an optional salt.</description></item>
///   <item><description><c>Expand</c> — expands the PRK into one or more output keying material (OKM) blocks using application-specific info.</description></item>
/// </list>
/// <para>
/// This implementation is self-contained (using <see cref="HMACSHA256"/> directly)
/// to ensure compatibility with .NET Framework 4.8 / netstandard2.0, where the
/// modern <c>HKDF</c> class is not available.
/// </para>
/// </remarks>
internal static class Hkdf
{
    /// <summary>
    /// The fixed output length of HMAC-SHA256 in bytes.
    /// </summary>
    private const int HashLength = 32;

    /// <summary>
    /// Performs the HKDF-Extract step (RFC 5869 §2.2).
    /// </summary>
    /// <param name="salt">
    /// Optional salt value (a non-secret random value). If <c>null</c> or empty,
    /// a string of <see cref="HashLength"/> zero bytes is used as per the RFC.
    /// </param>
    /// <param name="inputKeyMaterial">
    /// The input keying material (IKM) — for Tink Streaming AEAD, this is the master key.
    /// </param>
    /// <returns>
    /// A 32-byte pseudo-random key (PRK) derived from the IKM and salt.
    /// </returns>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="inputKeyMaterial"/> is <c>null</c>.</exception>
    public static byte[] Extract(byte[] salt, byte[] inputKeyMaterial)
    {
        if (inputKeyMaterial is null)
            throw new ArgumentNullException(nameof(inputKeyMaterial));

        // Per RFC 5869 §2.2: if salt is not provided, use a string of zeros
        // equal to the hash length as the HMAC key.
        byte[] effectiveSalt = salt is not null && salt.Length > 0
            ? salt
            : new byte[HashLength];

        using var hmac = new HMACSHA256(effectiveSalt);
        byte[] prk = hmac.ComputeHash(inputKeyMaterial);

        return prk;
    }

    /// <summary>
    /// Performs the HKDF-Expand step (RFC 5869 §2.3).
    /// </summary>
    /// <param name="prk">
    /// The pseudo-random key from the Extract step. Must be non-<c>null</c>.
    /// </param>
    /// <param name="info">
    /// Optional context and application-specific information.
    /// For Tink Streaming AEAD this is the user-supplied <c>associatedData</c>
    /// (an empty array when none is provided), which binds the associated data
    /// to the derived key — not a hard-coded protocol identifier string.
    /// </param>
    /// <param name="outputLength">
    /// The number of bytes of output keying material to produce.
    /// Must not exceed <c>255 * 32 = 8,160</c> bytes (HMAC-SHA256 limit per RFC 5869).
    /// </param>
    /// <returns>
    /// The requested number of bytes of output keying material (OKM).
    /// </returns>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="prk"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">
    /// Thrown if <paramref name="outputLength"/> is negative or exceeds the maximum allowed length.
    /// </exception>
    public static byte[] Expand(byte[] prk, byte[] info, int outputLength)
    {
        if (prk is null)
            throw new ArgumentNullException(nameof(prk));
        if (outputLength < 0)
            throw new ArgumentException("Output length must be non-negative.", nameof(outputLength));

        int maxOutputLength = 255 * HashLength;
        if (outputLength > maxOutputLength)
        {
            throw new ArgumentException(
                $"Output length exceeds the maximum of {maxOutputLength} bytes (255 * hash length).",
                nameof(outputLength));
        }

        if (outputLength == 0)
            return Array.Empty<byte>();

        info ??= Array.Empty<byte>();

        byte[] result = new byte[outputLength];

        // T(0) = empty
        byte[] tPrevious = Array.Empty<byte>();

        using var hmac = new HMACSHA256(prk);

        int iterations = (outputLength + HashLength - 1) / HashLength;
        int offset = 0;

        for (byte counter = 1; counter <= iterations; counter++)
        {
            // Build the input for this iteration: T(i-1) || info || i
            byte[] hmacInput = new byte[tPrevious.Length + info.Length + 1];
            Buffer.BlockCopy(tPrevious, 0, hmacInput, 0, tPrevious.Length);
            Buffer.BlockCopy(info, 0, hmacInput, tPrevious.Length, info.Length);
            hmacInput[hmacInput.Length - 1] = counter;

            byte[] tCurrent = hmac.ComputeHash(hmacInput);

            // Copy as many bytes as needed from this block
            int bytesToCopy = Math.Min(HashLength, outputLength - offset);
            Buffer.BlockCopy(tCurrent, 0, result, offset, bytesToCopy);
            offset += bytesToCopy;

            // T(i) becomes T(i-1) for the next iteration
            tPrevious = tCurrent;
        }

        return result;
    }

    /// <summary>
    /// Convenience overload: performs both Extract and Expand in a single call.
    /// </summary>
    /// <param name="salt">Optional salt value.</param>
    /// <param name="inputKeyMaterial">The input keying material.</param>
    /// <param name="info">Application-specific context info.</param>
    /// <param name="outputLength">Number of bytes of output keying material to produce.</param>
    /// <returns>The derived key material.</returns>
    public static byte[] DeriveKey(byte[] salt, byte[] inputKeyMaterial, byte[] info, int outputLength)
    {
        byte[] prk = Extract(salt, inputKeyMaterial);
        try
        {
            return Expand(prk, info, outputLength);
        }
        finally
        {
            // Zero the PRK — it is derived directly from the master key
            Array.Clear(prk, 0, prk.Length);
        }
    }
}
