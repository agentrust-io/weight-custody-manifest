import struct
import unittest
from types import SimpleNamespace

from projection import bf16_q16, project


class ProjectionTests(unittest.TestCase):
    def test_exact_projection_vectors(self):
        cases = [
            ("BF16", "993c963c15bd08bd", "f116b7ae5d100eb2fd645b8fd9f7a93e3565002c6cf79b6283e3e96fbabb1d37",
             376, "355bf40ceac4e6753e23776f2208a867b9d91a03496b1a4becb71a150a998073"),
            ("F8_E4M3", "0a099190", "e9ffe67a2f45a31af81f0e7c8dc41121bfb0a806ee6906178708c5bf457cd034",
             256, "410ab0b9d02ad9976811444d78fe9abe0a13f012dc1f0a8d9cd80ce73c778ac8"),
        ]
        for dtype, data, release, expected, commitment in cases:
            tensor = SimpleNamespace(dtype=dtype, data=bytes.fromhex(data), wcm_weights_hash="sha256:" + release)
            result = project(tensor)
            self.assertEqual(result.numerator, expected)
            self.assertEqual(result.commitment, "sha256:" + commitment)
            self.assertEqual(result.encoded, struct.pack(">4i", *result.values))

    def test_reject_inexact_q16_weight(self):
        with self.assertRaises(ValueError):
            bf16_q16(1)
        self.assertEqual(bf16_q16(0x8000), 0)


if __name__ == "__main__":
    unittest.main()
