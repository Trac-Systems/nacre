"""The pure-Python BLAKE3 fallback the payload ID uses without the blake3 module."""

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from contributor_loop import blake3_py, daemon  # noqa: E402

try:
    import blake3
except ImportError:
    blake3 = None


class Blake3Test(unittest.TestCase):
    def test_fixed_vectors(self):
        self.assertEqual(blake3_py.blake3_hex(b""),
                         "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")
        self.assertEqual(blake3_py.derive_key_hex("nacre/v1/edit-payload", b"abc"),
                         "ffcd4ee4371ad3a64523c4f6f3a15ce753a97c4937208bd3c0ab937527c66b8f")

    def test_stream_digest_matches_the_same_bytes_across_chunk_boundaries(self):
        context = "nacre/v1/recipe-input"
        for size in (0, 1, 1023, 1024, 1025, 2048, 3072, 4097, 8195):
            data = (bytes(range(256)) * (size // 256 + 1))[:size]
            for chunk in (317, 1024, 2217, 8197):
                pieces = (data[start:start + chunk] for start in range(0, len(data), chunk))
                self.assertEqual(blake3_py.derive_key_stream_hex(context, pieces),
                                 blake3_py.derive_key_hex(context, data), (size, chunk))

    @unittest.skipIf(blake3 is None, "needs the blake3 module to compare")
    def test_matches_the_module_across_chunk_and_tree_sizes(self):
        for size in (0, 1, 64, 65, 1023, 1024, 1025, 2049, 4097, 8193, 31 * 1024 + 7):
            data = os.urandom(size)
            self.assertEqual(blake3_py.derive_key_hex("nacre/v1/edit-payload", data),
                             blake3.blake3(data, derive_key_context="nacre/v1/edit-payload").hexdigest(), size)
            key = os.urandom(32)
            self.assertEqual(blake3_py.blake3_hex(data, key), blake3.blake3(data, key=key).hexdigest(), size)
        self.assertEqual(daemon.payload_id(b"abc"), blake3_py.derive_key_hex("nacre/v1/edit-payload", b"abc"))


if __name__ == "__main__":
    unittest.main()
