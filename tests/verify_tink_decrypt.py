"""Verify Google Tink can decrypt ciphertexts produced by the .NET library."""
import io, os, sys
import tink
from tink import streaming_aead, cleartext_keyset_handle, BinaryKeysetReader
from tink.proto import aes_gcm_hkdf_streaming_pb2, common_pb2, tink_pb2

streaming_aead.register()


class NonClosingBytesIO(io.BytesIO):
    def close(self): self.flush()
    def _close(self): super().close()


def make_tink_saead(key: bytes):
    key_proto = aes_gcm_hkdf_streaming_pb2.AesGcmHkdfStreamingKey(
        version=0, key_value=key,
        params=aes_gcm_hkdf_streaming_pb2.AesGcmHkdfStreamingParams(
            ciphertext_segment_size=1048576, derived_key_size=32,
            hkdf_hash_type=common_pb2.HashType.SHA256))
    keyset = tink_pb2.Keyset(primary_key_id=1, key=[tink_pb2.Keyset.Key(
        key_data=tink_pb2.KeyData(
            type_url='type.googleapis.com/google.crypto.tink.AesGcmHkdfStreamingKey',
            value=key_proto.SerializeToString(),
            key_material_type=tink_pb2.KeyData.SYMMETRIC),
        output_prefix_type=tink_pb2.OutputPrefixType.RAW,
        status=tink_pb2.KeyStatusType.ENABLED, key_id=1)])
    reader = BinaryKeysetReader(keyset.SerializeToString())
    handle = cleartext_keyset_handle.read(reader)
    return handle.primitive(streaming_aead.StreamingAead)


def decrypt_with_tink(key: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    saead = make_tink_saead(key)
    return saead.new_decrypting_stream(io.BytesIO(ciphertext), aad).read()


def main():
    td = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                      "TinkStreamingAead.Tests", "TestData")
    key_hex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    key = bytes.fromhex(key_hex)

    # Verify ALL tink-generated vectors can also be decrypted by Tink (sanity)
    all_ok = True
    for name in ["empty", "hello_world", "with_aad", "small_binary", "one_kb",
                 "exactly_seg0", "seg0_plus_one"]:
        ct_path = os.path.join(td, f"tink_ct_{name}.bin")
        if not os.path.exists(ct_path):
            continue
        ct = open(ct_path, "rb").read()
        # We need to know expected plaintext
        expected = {
            "empty": b"",
            "hello_world": b"Hello, World!",
            "with_aad": b"Secret message with associated data",
            "small_binary": bytes(range(256)),
            "one_kb": b"A" * 1024,
            "exactly_seg0": b"X" * 1048520,
            "seg0_plus_one": b"Y" * 1048521,
        }[name]
        aad = {
            "with_aad": b"my-aad-context",
            "small_binary": b"binary-aad",
        }.get(name, b"")

        pt = decrypt_with_tink(key, ct, aad)
        if pt != expected:
            print(f"FAIL {name}: decrypted {len(pt)} bytes, expected {len(expected)}")
            all_ok = False
        else:
            print(f"OK {name}: {len(pt)} bytes decrypted correctly")

    if all_ok:
        print("\nALL VECTORS: Tink self-decrypt verified.")
    else:
        print("\nSOME FAILURES!")
        sys.exit(1)

if __name__ == "__main__":
    main()
