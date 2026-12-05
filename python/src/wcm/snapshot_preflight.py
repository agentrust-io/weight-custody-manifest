"""Optional offline completeness checks, not model loading or authorship proof."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from .artifact_digest import ArtifactDigestError, artifact_files


class SnapshotPreflightError(ArtifactDigestError):
    """The selected index cannot be reconciled with the local snapshot."""


@dataclass(frozen=True)
class SnapshotPreflightResult:
    index: str
    shards: tuple[str, ...]
    tensor_count: int


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise SnapshotPreflightError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _member(name: str) -> bool:
    return bool(name) and "\\" not in name and ":" not in name and all(
        part not in ("", ".", "..") for part in name.split("/")
    ) and not PurePosixPath(name).is_absolute()


def preflight_safetensors(
    path: Path, *, index: str | None = None, follow_symlinks: bool = False,
) -> SnapshotPreflightResult:
    """Check nonempty weight_map references against the artifact inventory.

    Only *.safetensors.index.json is supported. Duplicate tensor keys, unsafe
    paths and unresolved Git LFS pointer text fail. Multiple tensor names may
    name one shard. Even when symlinks are allowed, references must stay inside
    the snapshot. This does not parse tensors or prove a consistent live snapshot.
    """
    if not path.is_dir():
        raise SnapshotPreflightError(f"snapshot must be a directory: {path}")
    inventory = {p.relative_to(path).as_posix(): p for p in artifact_files(
        path, follow_symlinks=follow_symlinks,
    )}
    candidates = sorted(n for n in inventory if n.endswith(".safetensors.index.json"))
    if index is None:
        if len(candidates) != 1:
            raise SnapshotPreflightError(
                f"select exactly one safetensors index; found {len(candidates)}: {candidates}"
            )
        index = candidates[0]
    if not _member(index) or index not in candidates:
        raise SnapshotPreflightError(f"unsupported or absent index: {index}")
    root = path.resolve()
    if not inventory[index].resolve().is_relative_to(root):
        raise SnapshotPreflightError(f"index resolves outside snapshot: {index}")
    try:
        data = json.loads(inventory[index].read_text(encoding="utf-8"),
                          object_pairs_hook=_unique_object)
    except (ValueError, OSError) as exc:
        raise SnapshotPreflightError(f"invalid index {index}: {exc}") from exc
    weights = data.get("weight_map") if isinstance(data, dict) else None
    if not isinstance(weights, dict) or not weights:
        raise SnapshotPreflightError(f"{index}: weight_map must be a nonempty object")
    shards: set[str] = set()
    for tensor, name in weights.items():
        if not tensor or not isinstance(name, str) or not _member(name):
            raise SnapshotPreflightError(f"{index}: unsafe shard reference {name!r}")
        member = (PurePosixPath(index).parent / name).as_posix()
        candidate = inventory.get(member)
        if candidate is None:
            raise SnapshotPreflightError(f"indexed shard is absent from inventory: {member}")
        if not candidate.resolve().is_relative_to(root):
            raise SnapshotPreflightError(f"shard resolves outside snapshot: {member}")
        with candidate.open("rb") as handle:
            prefix = handle.read(256)
        if prefix.startswith(b"version https://git-lfs.github.com/spec/v1"):
            raise SnapshotPreflightError(f"unresolved Git LFS pointer: {member}")
        shards.add(member)
    return SnapshotPreflightResult(index, tuple(sorted(shards)), len(weights))
