# Security Policy

## Audit status

**This library has not undergone an independent third-party security audit.**

It is a from-scratch .NET implementation of Google Tink's `AES256_GCM_HKDF_1MB`
streaming AEAD wire format. Correctness against the reference is established by an
automated test suite that:

- decrypts ciphertexts produced by **Google Tink (Python)** (`TinkInteropTests`),
- verifies byte-level **golden vectors** computed independently with the Python
  `cryptography` library (`GoldenVectorTests`),
- checks **HKDF** against the RFC 5869 SHA-256 test vectors (`HkdfTests`), and
- round-trips sizes from 0 bytes through multi-segment inputs, including the
  segment-boundary cases (`RoundTripTests`, `SegmentBoundaryInteropTests`).

Interop is the strongest correctness signal here, but it is **not** a substitute
for a cryptographic audit. Evaluate accordingly before using it for
high-assurance workloads.

## Reporting a vulnerability

Please report suspected vulnerabilities privately to **salehalakhras56@gmail.com**
(or via a GitHub private security advisory on the repository) rather than opening
a public issue. Include a description, affected versions, and a reproduction if
possible. You can expect an initial acknowledgement within a reasonable window.

## What this library does and does not protect

### Provides
- **Confidentiality and integrity** of the plaintext via AES-256-GCM, one
  authenticated 1 MiB segment at a time.
- **Truncation and reordering resistance.** The final segment is marked with a
  last-block flag in its nonce and the segment counter is part of every nonce, so
  dropping, truncating, duplicating, or reordering segments causes GCM tag
  verification to fail. A ciphertext that is only a header (no segments) is
  rejected — a valid empty plaintext is encoded as header + a tag-only final
  segment (56 bytes), never 40.
- **Header binding.** The 32-byte salt feeds HKDF and the 7-byte nonce prefix
  feeds every nonce, so tampering with the header changes the derived key or
  nonce and the first segment fails to authenticate.
- **Associated-data binding.** The AAD is the HKDF `info` input, so the wrong AAD
  derives a different key and decryption fails.

### Does NOT provide / caller responsibilities
- **Key management.** You must generate (`TinkCrypto.GenerateKey()` uses a CSPRNG),
  store, and distribute the 32-byte master key securely. The library never
  persists keys. `TinkCrypto.Dispose()` zeroes the in-memory copy, but it cannot
  protect against swapping, memory dumps, or a hostile process.
- **A signature / non-repudiation.** GCM is symmetric; anyone with the key can
  forge ciphertexts. Use a signature scheme if you need authorship proof.
- **Metadata hiding.** Ciphertext length reveals approximate plaintext length
  (see `GetCiphertextLength`). The header and nonce prefix are not secret.
- **Side-channel hardening beyond the platform.** GCM is performed by the
  platform `System.Security.Cryptography.AesGcm` on .NET 6+ (hardware-accelerated
  where available) and by `Portable.BouncyCastle` on `netstandard2.0`. Timing
  characteristics are inherited from those implementations.

## Nonce-reuse safety (why one master key is fine for many streams)

AES-GCM is catastrophically broken by nonce reuse under the same key. This format
avoids it on two levels:

- **Within a stream:** the 32-bit big-endian segment counter makes every
  per-segment nonce unique. Advancing past 2³² segments would wrap the counter,
  so encryption fails fast instead (`EnsureCanAdvanceSegment`). One stream is
  therefore capped at ~4 PiB.
- **Across streams:** each encryption draws a fresh random 32-byte salt, so HKDF
  derives an effectively unique key per stream. Two streams reusing a nonce would
  also need a 256-bit salt collision, which is negligible. You can encrypt a very
  large number of independent streams under a single master key safely.

## Supported versions

Security fixes are applied to the latest released version. There is no long-term
support commitment for older versions at this time.
