"""Verify the .NET library can also handle large Tink ciphertexts (1MB+)."""
import os, io
import tink
from tink import streaming_aead, cleartext_keyset_handle, BinaryKeysetReader
from tink.proto import aes_gcm_hkdf_streaming_pb2, common_pb2, tink_pb2

streaming_aead.register()


class NonClosingBytesIO(io.BytesIO):
    def close(self): self.flush()
    def _close(self): super().close()


h2b = lambda h: bytes.fromhex(h)
key = bytes(range(32))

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
saead = handle.primitive(streaming_aead.StreamingAead)

td = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                  "TinkStreamingAead.Tests", "TestData")

test_cases = [
    ("exactly_seg0", b"X" * 1048520, b""),
    ("seg0_plus_one", b"Y" * 1048521, b""),
]

for name, plaintext, aad in test_cases:
    ct_path = os.path.join(td, f"tink_ct_{name}.bin")
    ct = open(ct_path, "rb").read()

    # Decrypt with Tink (self-check)
    pt = saead.new_decrypting_stream(io.BytesIO(ct), aad).read()
    if pt != plaintext:
        print(f"FAIL {name}: Tink self-decrypt mismatch")
        exit(1)
    print(f"OK {name}: Tink self-decrypt matches ({len(ct)} bytes)")
    print(f"  Header: {ct[:40].hex()}")

print("\nAll large vectors verified with Tink self-check.")
print("Now run: dotnet test --filter TinkInteropTests_Large")
