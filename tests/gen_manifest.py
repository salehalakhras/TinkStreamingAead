"""Generate a lightweight manifest for .NET interop tests."""
import json, os

dir_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "TinkStreamingAead.Tests", "TestData")

vecs = [
    {"name": "empty", "key_hex": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
     "plaintext_hex": "", "aad_hex": "", "ct_len": 56},
    {"name": "hello_world", "key_hex": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
     "plaintext_hex": "48656c6c6f2c20576f726c6421", "aad_hex": "", "ct_len": 69},
    {"name": "with_aad", "key_hex": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
     "plaintext_hex": "536563726574206d6573736167652077697468206173736f6369617465642064617461",
     "aad_hex": "6d792d6161642d636f6e74657874", "ct_len": 91},
    {"name": "small_binary", "key_hex": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
     "plaintext_hex": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a68788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
     "aad_hex": "62696e6172792d616164", "ct_len": 312},
    {"name": "one_kb", "key_hex": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
     "plaintext_hex": "41" * 1024, "aad_hex": "", "ct_len": 1080},
]

# Write minimized manifest
manifest_path = os.path.join(dir_path, "test_vectors_meta.json")
with open(manifest_path, "w") as f:
    json.dump(vecs, f, indent=2)
print(f"Written {len(vecs)} entries to {manifest_path}")
