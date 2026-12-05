"""Read a named tensor and measure the exact checkpoint bytes supplying it.

The upstream SmolLM2 checkpoint is from Hugging Face's Smol Models team. Its
model card declares Apache-2.0 at the revision below. Source and model card:
https://huggingface.co/HuggingFaceTB/SmolLM2-135M/tree/93efa2f097d58c2a74874c7e644dbc9b0cee75a2
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path


PARENT_REPO = "HuggingFaceTB/SmolLM2-135M"
PARENT_REVISION = "93efa2f097d58c2a74874c7e644dbc9b0cee75a2"
PARENT_FILENAME = "model.safetensors"
PARENT_SIZE = 269060552
PARENT_SHA256 = "80521b40281d6ce74e35c9282c22539e75aa0ac8578892b2a59955ef78d55da1"

# Limits and dtypes are scoped to this research profile. The full safetensors
# format also supports additional data types and larger checkpoints.
_HEADER_LIMIT = 2 * 1024 * 1024
_SELECTED_TENSOR_LIMIT = 64 * 1024 * 1024
_FILE_LIMIT = 1024 * 1024 * 1024
_WIDTH = {"BF16": 2, "F8_E4M3": 1, "F32": 4, "F16": 2}


@dataclass(frozen=True)
class TensorRead:
    name: str
    dtype: str
    shape: tuple[int, ...]
    data: bytes
    file_sha256: str
    file_size: int
    wcm_weights_hash: str


def _unique_object(pairs: list) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate safetensors header key: {key!r}")
        result[key] = value
    return result


def _nbytes(dtype: str, shape: list | tuple) -> int:
    if not isinstance(dtype, str) or dtype not in _WIDTH:
        raise ValueError("unsupported tensor dtype")
    if (not isinstance(shape, (list, tuple)) or len(shape) > 16
            or any(type(dim) is not int or not 0 <= dim <= _FILE_LIMIT for dim in shape)):
        raise ValueError("invalid tensor shape")
    return _WIDTH[dtype] * math.prod(shape)


def _tensor_range(
    header: bytes, payload_size: int, name: str, dtype: str, shape: tuple
) -> tuple[int, int]:
    if not header.startswith(b"{"):
        raise ValueError("safetensors header must begin with a JSON object")
    # Only ASCII spaces are allowed after the object in this profile.
    header_text = header.decode("utf-8")
    spec, end = json.JSONDecoder(object_pairs_hook=_unique_object).raw_decode(header_text)
    if header_text[end:].strip(" "):
        raise ValueError("invalid safetensors header padding")
    metadata = spec.pop("__metadata__", {})
    if not isinstance(metadata, dict) or any(not isinstance(value, str) for value in metadata.values()):
        raise ValueError("invalid safetensors metadata")
    if name not in spec:
        raise ValueError(f"checkpoint lacks tensor {name!r}")
    ranges = []
    for tensor_name, entry in spec.items():
        if not isinstance(entry, dict) or set(entry) != {"data_offsets", "shape", "dtype"}:
            raise ValueError(f"invalid descriptor for tensor {tensor_name!r}")
        offsets = entry["data_offsets"]
        if (not isinstance(offsets, list) or len(offsets) != 2
                or any(type(offset) is not int for offset in offsets)):
            raise ValueError("invalid tensor offsets")
        start, stop = offsets
        size = _nbytes(entry["dtype"], entry["shape"])
        if not 0 <= start <= stop <= payload_size or stop - start != size:
            raise ValueError("tensor offset range disagrees with file size or shape")
        ranges.append((start, stop))
    position = 0
    for start, stop in sorted(ranges):
        if start != position:
            raise ValueError("tensor payload overlaps or leaves unassigned bytes")
        position = stop
    if position != payload_size:
        raise ValueError("safetensors payload has trailing data")
    chosen = spec[name]
    if chosen["dtype"] != dtype or tuple(chosen["shape"]) != shape:
        raise ValueError("tensor dtype or shape differs from the requested profile")
    start, stop = chosen["data_offsets"]
    if stop - start > _SELECTED_TENSOR_LIMIT:
        raise ValueError("selected tensor exceeds research profile size limit")
    return start, stop


def read_tensor(
    path: Path, name: str, *, expected_dtype: str, expected_shape: tuple[int, ...],
    expected_file_sha256: str | None = None, expected_file_size: int | None = None,
    inventory_name: str | None = None,
) -> TensorRead:
    """Hash one regular file and retain only the selected bytes in the same pass.

    wcm_weights_hash uses the basename (or explicit logical inventory_name), as
    if the measured bytes were a single file under wcm-artifact-digest/v1.
    Hugging Face cache links can resolve to
    content-addressed blobs. Parent-file checks still pin all resolved bytes.
    """
    path = Path(path)
    logical_name = path.name if inventory_name is None else inventory_name
    if (not isinstance(logical_name, str) or logical_name in {"", ".", ".."}
            or any(char in logical_name for char in ("/", "\\", "\x00", ":"))):
        raise ValueError("inventory name must be a single portable filename")
    expected_shape = tuple(expected_shape)
    _nbytes(expected_dtype, expected_shape)
    with path.open("rb") as stream:
        info = os.fstat(stream.fileno())
        size = info.st_size
        if not stat.S_ISREG(info.st_mode) or not 8 <= size <= _FILE_LIMIT:
            raise ValueError("checkpoint must be a regular file within research profile limits")
        if expected_file_size is not None and size != expected_file_size:
            raise ValueError("checkpoint file size does not match pin")
        prefix = stream.read(8)
        header_length = int.from_bytes(prefix, "little")
        if not 2 <= header_length <= min(_HEADER_LIMIT, size - 8):
            raise ValueError("invalid safetensors header length")
        header = stream.read(header_length)
        if len(header) != header_length:
            raise ValueError("truncated safetensors header")
        payload_size = size - 8 - header_length
        start, stop = _tensor_range(header, payload_size, name, expected_dtype, expected_shape)
        filename = logical_name.encode("utf-8")
        framing = len(filename).to_bytes(8, "big") + filename + size.to_bytes(8, "big")
        file_hash = hashlib.sha256()
        wcm_hash = hashlib.sha256(framing)
        for part in (prefix, header):
            file_hash.update(part)
            wcm_hash.update(part)
        data = bytearray()
        position = 0
        while position < payload_size:
            block = stream.read(min(1024 * 1024, payload_size - position))
            if not block:
                raise ValueError("checkpoint ended within the tensor payload")
            file_hash.update(block)
            wcm_hash.update(block)
            next_position = position + len(block)
            left, right = max(start, position), min(stop, next_position)
            if left < right:
                data.extend(block[left - position:right - position])
            position = next_position
        if stream.read(1):
            raise ValueError("checkpoint grew during measurement")
    digest = file_hash.hexdigest()
    if expected_file_sha256 is not None and digest != expected_file_sha256:
        raise ValueError("checkpoint SHA-256 does not match pin")
    return TensorRead(name, expected_dtype, expected_shape, bytes(data), digest, size,
                      "sha256:" + wcm_hash.hexdigest())


def read_parent_tensor(path: Path, name: str, *, expected_shape: tuple[int, ...]) -> TensorRead:
    """Verify the official pinned model.safetensors and return its selected BF16 tensor."""
    if Path(path).name != PARENT_FILENAME:
        raise ValueError(f"expected checkpoint basename {PARENT_FILENAME!r}")
    return read_tensor(path, name, expected_dtype="BF16", expected_shape=expected_shape,
                       expected_file_sha256=PARENT_SHA256, expected_file_size=PARENT_SIZE)


def write_tensor(path: Path, name: str, *, dtype: str, shape: tuple[int, ...], data: bytes) -> None:
    """Write the profile's deterministic single-tensor file and atomically install it."""
    if not isinstance(name, str) or not name or name == "__metadata__":
        raise ValueError("invalid tensor name")
    if _nbytes(dtype, shape) != len(data) or len(data) > _SELECTED_TENSOR_LIMIT:
        raise ValueError("tensor bytes do not match the declared shape or exceed the limit")
    descriptor = {name: {"dtype": dtype, "shape": list(shape), "data_offsets": [0, len(data)]}}
    header = json.dumps(descriptor, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    header += b" " * (-len(header) % 8)
    if len(header) > _HEADER_LIMIT:
        raise ValueError("tensor header exceeds the profile limit")
    path = Path(path)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent)
    temporary = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(len(header).to_bytes(8, "little"))
            stream.write(header)
            stream.write(data)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)
