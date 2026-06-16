"""
Generates test vectors using Google Tink (Python) for AES256_GCM_HKDF_1MB.
Encrypts plaintext with known key + AAD and saves ciphertext + manifest for .NET interop tests.

Usage:
    python generate_tink_vectors.py
"""
import os
import io
import binascii

import tink
from tink import streaming_aead, cleartext_keyset_handle, BinaryKeysetReader
from tink.proto import aes_gcm_hkdf_streaming_pb2, common_pb2, tink_pb2

streaming_aead.register()
h2b = binascii.a2b_hex
b2h = lambda d: binascii.b2a_hex(d).decode()


class NonClosingBytesIO(io.BytesIO):
    """BytesIO that survives close()."""
    def close(self):
        self.flush()

    def _close(self):
        super().close()


def make_keyset(key: bytes) -> tink_pb2.Keyset:
    key_proto = aes_gcm_hkdf_streaming_pb2.AesGcmHkdfStreamingKey(
        version=0,
        key_value=key,
        params=aes_gcm_hkdf_streaming_pb2.AesGcmHkdfStreamingParams(
            ciphertext_segment_size=1048576,
            derived_key_size=32,
            hkdf_hash_type=common_pb2.HashType.SHA256,
        ),
    )
    return tink_pb2.Keyset(
        primary_key_id=1,
        key=[tink_pb2.Keyset.Key(
            key_data=tink_pb2.KeyData(
                type_url='type.googleapis.com/google.crypto.tink.AesGcmHkdfStreamingKey',
                value=key_proto.SerializeToString(),
                key_material_type=tink_pb2.KeyData.SYMMETRIC,
            ),
            output_prefix_type=tink_pb2.OutputPrefixType.RAW,
            status=tink_pb2.KeyStatusType.ENABLED,
            key_id=1,
        )],
    )


def create_saead(keyset: tink_pb2.Keyset):
    reader = BinaryKeysetReader(keyset.SerializeToString())
    handle = cleartext_keyset_handle.read(reader)
    return handle.primitive(streaming_aead.StreamingAead)


def encrypt_with_tink(key_hex: str, plaintext: bytes, aad: bytes) -> bytes:
    key = h2b(key_hex)
    saead = create_saead(make_keyset(key))

    ct_buf = NonClosingBytesIO()
    pt_stream = io.BytesIO(plaintext)
    enc = saead.new_encrypting_stream(ct_buf, aad)

    chunk = 65536
    while True:
        data = pt_stream.read(chunk)
        if not data:
            break
        enc.write(data)

    enc.close()
    ciphertext = ct_buf.getvalue()
    ct_buf._close()
    return ciphertext


def decrypt_with_tink(key_hex: str, ciphertext: bytes, aad: bytes) -> bytes:
    key = h2b(key_hex)
    saead = create_saead(make_keyset(key))
    b = saead.new_decrypting_stream(io.BytesIO(ciphertext), aad).read()
    return b


def main():
    output_dir = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "TinkStreamingAead.Tests", "TestData"
    )
    os.makedirs(output_dir, exist_ok=True)

    # Well-known test key
    key_hex = (
        "000102030405060708090a0b0c0d0e0f"
        "101112131415161718191a1b1c1d1e1f"
    )

    test_cases = [
        ("empty", b"", b""),
        ("hello_world", b"Hello, World!", b""),
        ("with_aad", b"Secret message with associated data", b"my-aad-context"),
        ("small_binary", bytes(range(256)), b"binary-aad"),
        ("one_kb", b"A" * 1024, b""),
        ("_10kb", b"B" * 10240, b"ten-kb-aad"),
        ("exactly_seg0", b"X" * 1048520, b""),   # max segment 0 plaintext
        ("seg0_plus_one", b"Y" * 1048521, b""),  # seg0 + 1 byte -> 2 segments
    ]

    results = []
    for name, plaintext, aad in test_cases:
        ct = encrypt_with_tink(key_hex, plaintext, aad)

        # Write binary ciphertext
        ct_path = os.path.join(output_dir, f"tink_ct_{name}.bin")
        with open(ct_path, "wb") as f:
            f.write(ct)

        # Verify Tink can decrypt it
        pt = decrypt_with_tink(key_hex, ct, aad)
        assert pt == plaintext, f"Tink self-verify failed for {name}"

        results.append({
            "name": name,
            "key_hex": key_hex,
            "plaintext_hex": b2h(plaintext),
            "aad_hex": b2h(aad),
            "ciphertext_hex": b2h(ct),
            "ciphertext_len": len(ct),
        })
        header_hex = b2h(ct[:40]) if len(ct) >= 40 else ""
        print(f"[{name}] pt={len(plaintext):>10}B -> ct={len(ct):>10}B  header={header_hex[:20]}...")

    # Write manifest for .NET test
    import json
    manifest_path = os.path.join(output_dir, "test_vectors.json")
    with open(manifest_path, "w") as f:
        json.dump(results, f, indent=2)

    print(f"\n✅ {len(results)} test vectors generated in {output_dir}")
    print(f"📄 Manifest: {manifest_path}")


if __name__ == "__main__":
    main()
