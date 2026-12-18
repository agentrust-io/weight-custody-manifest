"""Rebuild the pinned, full SmolLM2 FP8 safetensors file from its public BF16 parent."""

import argparse
from array import array
from functools import lru_cache
import hashlib
import json
import math
import os
from pathlib import Path
import sys
import tempfile

from precision import to_fp8
from safetensor_reader import PARENT_SHA256, PARENT_SIZE


FP8_SHA256 = "1e20ab7c64d6c40ed3133763f6ac3ed644a1b34feb5b0a9760ab3d5e3ae2c0e8"
FP8_SIZE = 134546072


@lru_cache(maxsize=1)
def _finite_lookup():
    # 0xff is an E4M3FN NaN and cannot occur as a result of our finite conversion.
    return bytes(to_fp8(word) if (word & 0x7F80) != 0x7F80 else 0xFF
                 for word in range(1 << 16))


def _convert(block: bytes, lookup: bytes) -> bytes:
    words = array("H")
    words.frombytes(block)
    if sys.byteorder != "little":
        words.byteswap()
    output = bytes(map(lookup.__getitem__, words))
    if 0xFF in output:
        raise ValueError("checkpoint contains a nonfinite BF16 value")
    return output


def _child_header(parent_header: bytes, parent_payload_size: int) -> bytes:
    manifest = json.loads(parent_header)
    manifest.pop("__metadata__", None)
    if len(manifest) != 272:
        raise ValueError("unexpected source tensor count")
    child = {}
    position = 0
    for name in sorted(manifest):
        entry = manifest[name]
        shape = entry["shape"]
        if (entry["dtype"] != "BF16" or not isinstance(shape, list) or len(shape) > 16
                or any(type(n) is not int or not 0 <= n <= PARENT_SIZE for n in shape)):
            raise ValueError("unexpected source tensor format")
        stop = position + math.prod(shape)
        if entry["data_offsets"] != [2 * position, 2 * stop] or 2 * stop > parent_payload_size:
            raise ValueError("expected contiguous source tensors in alphabetical order")
        child[name] = {"dtype": "F8_E4M3", "shape": shape, "data_offsets": [position, stop]}
        position = stop
    if 2 * position != parent_payload_size:
        raise ValueError("source descriptors do not cover the complete checkpoint")
    header = json.dumps(child, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    return header + b" " * (-len(header) % 8)


def reexport(parent: Path, output: Path) -> str:
    """Stream both measurements and install only the verified byte-for-byte reproduction."""
    parent, output = Path(parent), Path(output)
    if output.exists() and parent.samefile(output):
        raise ValueError("parent and output must be separate files")
    with parent.open("rb") as source:
        if os.fstat(source.fileno()).st_size != PARENT_SIZE:
            raise ValueError("source size differs from the pinned BF16 release")
        prefix = source.read(8)
        header_length = int.from_bytes(prefix, "little")
        if not 2 <= header_length <= 2 * 1024 * 1024:
            raise ValueError("invalid source header length")
        header = source.read(header_length)
        remaining = PARENT_SIZE - 8 - header_length
        new_header = _child_header(header, remaining)
        framed_header = len(new_header).to_bytes(8, "little") + new_header
        parent_digest = hashlib.sha256(prefix + header)
        child_digest = hashlib.sha256(framed_header)
        lookup = _finite_lookup()
        fd, tmp_name = tempfile.mkstemp(dir=output.parent)
        temporary = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as dest:
                dest.write(framed_header)
                while remaining:
                    amount = min(2 * 1024 * 1024, remaining)
                    block = source.read(amount)
                    if len(block) != amount:
                        raise ValueError("truncated source checkpoint")
                    parent_digest.update(block)
                    converted = _convert(block, lookup)
                    child_digest.update(converted)
                    dest.write(converted)
                    remaining -= amount
                if source.read(1) or parent_digest.hexdigest() != PARENT_SHA256:
                    raise ValueError("source differs from the pinned BF16 release")
                if dest.tell() != FP8_SIZE or child_digest.hexdigest() != FP8_SHA256:
                    raise ValueError("conversion differs from the pinned FP8 release")
            # Install atomically without overwriting an unrelated existing file.
            try:
                if os.name == "nt":
                    os.rename(temporary, output)  # Windows refuses an existing destination.
                else:
                    os.link(temporary, output)
            except FileExistsError:
                with output.open("rb") as existing:
                    if hashlib.file_digest(existing, "sha256").hexdigest() != FP8_SHA256:
                        raise ValueError("output exists with different contents") from None
        finally:
            temporary.unlink(missing_ok=True)
    return child_digest.hexdigest()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("parent", type=Path, help="pinned original BF16 model.safetensors")
    parser.add_argument("output", type=Path, help="full FP8 safetensors destination")
    args = parser.parse_args()
    print(reexport(args.parent, args.output))
