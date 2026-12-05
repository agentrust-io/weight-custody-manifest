"""Unscaled finite BF16 to FP8 E4M3FN. Integer comparisons give exact RNE."""

from bisect import bisect_left
from struct import iter_unpack


def fp8_units(code: int) -> int:
    """Signed integer in units of 2**-9, for one finite E4M3FN byte."""
    if not 0 <= code <= 255 or (code & 127) == 127:
        raise ValueError("E4M3FN must be a finite byte")
    exponent = (code >> 3) & 15
    fraction = code & 7
    magnitude = fraction if exponent == 0 else (8 + fraction) << (exponent - 1)
    return -magnitude if code & 128 else magnitude


# The common integer unit is the least positive BF16 subnormal, 2**-133.
_LEVELS = tuple(fp8_units(code) << 124 for code in range(127))


def to_fp8(word: int) -> int:
    """Convert little-endian BF16 bits to E4M3FN, preserving sign of zero."""
    if not 0 <= word <= 65535:
        raise ValueError("BF16 must be an unsigned 16-bit word")
    sign = (word >> 8) & 128
    exponent = (word >> 7) & 255
    fraction = word & 127
    if exponent == 255:
        raise ValueError("non-finite BF16 is outside this conversion profile")
    magnitude = fraction if exponent == 0 else (128 + fraction) << (exponent - 1)
    high = bisect_left(_LEVELS, magnitude)
    if high == len(_LEVELS):
        return sign | 126  # Finite saturation at +/-448.
    if high == 0 or _LEVELS[high] == magnitude:
        return sign | high
    low = high - 1
    low_distance = magnitude - _LEVELS[low]
    high_distance = _LEVELS[high] - magnitude
    if low_distance < high_distance or (low_distance == high_distance and low % 2 == 0):
        return sign | low
    return sign | high


def quantize(bf16: bytes) -> bytes:
    if len(bf16) % 2:
        raise ValueError("BF16 tensor has an incomplete word")
    return bytes(to_fp8(word) for (word,) in iter_unpack("<H", bf16))
