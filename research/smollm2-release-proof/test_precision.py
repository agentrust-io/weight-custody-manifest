import math
import struct
import unittest

from precision import quantize, to_fp8


class PrecisionTests(unittest.TestCase):
    def test_every_bf16_encoding_against_independent_float_oracle(self):
        # BF16, FP8 and midpoints in the FP8 range have exact binary64 representations.
        positive = [
            math.ldexp(float(c & 7), -9) if c < 8
            else math.ldexp(1 + (c & 7) / 8, (c >> 3) - 7)
            for c in range(127)
        ]
        for word in range(32768):
            value = struct.unpack(">f", struct.pack(">I", word << 16))[0]
            if not math.isfinite(value):
                for sign in (0, 32768):
                    with self.assertRaises(ValueError):
                        to_fp8(word | sign)
                continue
            expected = 126 if value >= 448 else min(
                range(127), key=lambda code: (abs(positive[code] - value), code % 2)
            )
            self.assertEqual(to_fp8(word), expected, hex(word))
            self.assertEqual(to_fp8(word | 32768), 128 | expected, hex(word | 32768))

    def test_signed_zero_and_little_endian(self):
        self.assertEqual(quantize(bytes.fromhex("00000080803f80bf")), bytes.fromhex("008038b8"))
        with self.assertRaises(ValueError):
            quantize(b"\x00")


if __name__ == "__main__":
    unittest.main()
