"""
Debug script: test basic Google Tink encrypt/decrypt with AES256_GCM_HKDF_1MB.
"""
import io
from tink import streaming_aead, cleartext_keyset_handle
from tink.proto import aes_gcm_hkdf_streaming_pb2, common_pb2, tink_pb2

streaming_aead.register()


class NonClosingBytesIO(io.BytesIO):
    """BytesIO that doesn't close the inner buffer."""
    def close(self):
        self.flush()

    def _close(self):
        super().close()


# Fixed key (32 bytes)
key = bytes(range(32))  # 0x00..0x1f

# Build key proto
key_proto = aes_gcm_hkdf_streaming_pb2.AesGcmHkdfStreamingKey(
    version=0,
    key_value=key,
    params=aes_gcm_hkdf_streaming_pb2.AesGcmHkdfStreamingParams(
        ciphertext_segment_size=1048576,
        derived_key_size=32,
        hkdf_hash_type=common_pb2.HashType.SHA256,
    ),
)

keyset = tink_pb2.Keyset(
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

# Create handle
from tink import BinaryKeysetReader
reader = BinaryKeysetReader(keyset.SerializeToString())
handle = cleartext_keyset_handle.read(reader)
saead = handle.primitive(streaming_aead.StreamingAead)
print("StreamingAead primitive created OK")

# Encrypt
plaintext = b"Hello, Tink!"
aad = b"test-aad"
ct_buf = NonClosingBytesIO()
pt_stream = io.BytesIO(plaintext)
enc = saead.new_encrypting_stream(ct_buf, aad)

while True:
    data = pt_stream.read(65536)
    if not data:
        break
    enc.write(data)

enc.close()
ciphertext = ct_buf.getvalue()
ct_buf._close()

print(f"Plaintext: {plaintext!r}")
print(f"Ciphertext len: {len(ciphertext)}")
print(f"Ciphertext first 40 bytes (header): {ciphertext[:40].hex()}")

# Decrypt
dec = saead.new_decrypting_stream(io.BytesIO(ciphertext), aad)
decrypted = dec.read()
print(f"Decrypted: {decrypted!r}")
print(f"Match: {decrypted == plaintext}")
