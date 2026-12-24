"""Fixed exact four-weight projection for the public SmolLM2 research statement."""

import hashlib
import struct
from dataclasses import dataclass

from precision import fp8_units


COEFFICIENTS = (1, -2, 3, -4)
DOMAIN = b"WCM-SMOLLM2-Q16-V1\x00"


def bf16_q16(word: int) -> int:
    exponent = (word >> 7) & 255
    if exponent == 255:
        raise ValueError("non-finite BF16")
    fraction = word & 127
    significand = fraction if exponent == 0 else 128 + fraction
    shift = max(exponent, 1) - 118
    if shift < 0:
        value, remainder = divmod(significand, 1 << -shift)
        if remainder:
            raise ValueError("weight is not exactly representable in Q16")
    else:
        value = significand << shift
    return -value if word & 32768 else value


@dataclass(frozen=True)
class Projection:
    values: tuple[int, ...]
    encoded: bytes
    commitment: str
    numerator: int


def project(tensor) -> Projection:
    if tensor.dtype == "BF16":
        values = tuple(bf16_q16(word) for word in struct.unpack("<4H", tensor.data[:8]))
    elif tensor.dtype == "F8_E4M3":
        values = tuple(fp8_units(byte) << 7 for byte in tensor.data[:4])
    else:
        raise ValueError("unsupported projection precision")
    encoded = struct.pack(">4i", *values)
    digest = bytes.fromhex(tensor.wcm_weights_hash.removeprefix("sha256:"))
    commitment = "sha256:" + hashlib.sha256(DOMAIN + digest + encoded).hexdigest()
    numerator = sum(c * weight for c, weight in zip(COEFFICIENTS, values, strict=True))
    return Projection(values, encoded, commitment, numerator)
