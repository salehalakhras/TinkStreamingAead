"""
Creates a DETERMINISTIC golden vector for AES256_GCM_HKDF_1MB.

Uses fixed salt + nonce_prefix to produce a known ciphertext.
This allows exact byte-level verification between Tink and the .NET library.
"""
import os, io, hashlib, hmac, struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

h2b = lambda h: bytes.fromhex(h)
b2h = lambda d: d.hex()

OUTPUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "TinkStreamingAead.Tests", "TestData")

# ── Fixed parameters ──
MASTER_KEY = h2b("000102030405060708090a0b0c0d0e0f"
                 "101112131415161718191a1b1c1d1e1f")
FIXED_SALT = h2b("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
                 "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf")
FIXED_NONCE_PREFIX = h2b("c0c1c2c3c4c5c6")  # 7 bytes
PLAINTEXT = b"Hello, World from .NET Tink!"
AAD = b"tink-interop-test"
HEADER_LEN = 40  # 1 + 32 + 7
SEGMENT_SIZE = 1048576
TAG_SIZE = 16


def hkdf_sha256_extract(salt: bytes, ikm: bytes) -> bytes:
    if not salt or len(salt) == 0:
        salt = b'\x00' * 32
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_sha256_expand(prk: bytes, info: bytes, length: int) -> bytes:
    n = (length + 31) // 32
    t = b''
    result = b''
    for i in range(1, n + 1):
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        result += t
    return result[:length]


def make_nonce(prefix: bytes, segment: int, is_last: bool) -> bytes:
    return prefix + struct.pack('>I', segment) + (b'\x01' if is_last else b'\x00')


def encrypt_segment(key: bytes, nonce: bytes, plaintext: bytes) -> bytes:
    aesgcm = AESGCM(key)
    return aesgcm.encrypt(nonce, plaintext, None)


def main():
    # Step 1: HKDF key derivation
    prk = hkdf_sha256_extract(FIXED_SALT, MASTER_KEY)
    derived_key = hkdf_sha256_expand(prk, AAD, 32)

    print(f"Master Key:  {b2h(MASTER_KEY)}")
    print(f"Salt:        {b2h(FIXED_SALT)}")
    print(f"NoncePrefix: {b2h(FIXED_NONCE_PREFIX)}")
    print(f"AAD:         {AAD!r}")
    print(f"PRK:         {b2h(prk)}")
    print(f"DerivedKey:  {b2h(derived_key)}")
    print(f"Plaintext:   {PLAINTEXT!r} ({len(PLAINTEXT)} bytes)")

    # Step 2: Build header
    header = bytes([HEADER_LEN]) + FIXED_SALT + FIXED_NONCE_PREFIX
    print(f"Header:      {b2h(header)}")

    # Step 3: Encrypt segment 0 (last=True because all data fits in one segment)
    nonce = make_nonce(FIXED_NONCE_PREFIX, 0, True)
    print(f"Nonce seg0:  {b2h(nonce)}")

    ciphertext_segment = encrypt_segment(derived_key, nonce, PLAINTEXT)
    print(f"CT+Tag:      {b2h(ciphertext_segment)}")
    print(f"CT size:     {len(ciphertext_segment)} = {len(PLAINTEXT)} + {TAG_SIZE}")

    # Step 4: Full ciphertext
    full_ct = header + ciphertext_segment
    print(f"Full CT:     {b2h(full_ct)}")
    print(f"Full size:   {len(full_ct)} = {HEADER_LEN} + {len(ciphertext_segment)}")

    # Save
    ct_path = os.path.join(OUTPUT_DIR, "golden_vector.bin")
    with open(ct_path, "wb") as f:
        f.write(full_ct)
    print(f"\nSaved to: {ct_path}")

    # Also save the gold params as JSON for the .NET test
    import json
    gold = {
        "master_key": b2h(MASTER_KEY),
        "fixed_salt": b2h(FIXED_SALT),
        "fixed_nonce_prefix": b2h(FIXED_NONCE_PREFIX),
        "derived_key": b2h(derived_key),
        "prk": b2h(prk),
        "plaintext": b2h(PLAINTEXT),
        "plaintext_str": PLAINTEXT.decode(),
        "aad": b2h(AAD),
        "aad_str": AAD.decode(),
        "header": b2h(header),
        "nonce_seg0": b2h(nonce),
        "ciphertext_segment": b2h(ciphertext_segment),
        "full_ciphertext": b2h(full_ct),
        "full_ciphertext_len": len(full_ct),
    }
    gold_path = os.path.join(OUTPUT_DIR, "golden_vector.json")
    with open(gold_path, "w") as f:
        json.dump(gold, f, indent=2)
    print(f"Golden manifest: {gold_path}")


if __name__ == "__main__":
    main()
