"""Optional, resource-bounded CycloneDX 1.6 reconciliation, entirely offline."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any, BinaryIO

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ._canonicalize import canonicalize
from .artifact_digest import EXCLUDED_NAMES
from .provisioning_wire import loads_strict


class AibomLimitError(ValueError):
    """A caller-selected resource ceiling was exceeded; never an approval."""

    def __init__(self, limit_name: str, limit: int):
        self.code = "aibom-limit-exceeded"
        self.limit_name = limit_name
        self.limit = limit
        super().__init__(f"{self.code}: {limit_name} (limit={limit})")


@dataclass(frozen=True)
class AibomLimits:
    """Work budgets, not a hard wall-clock or hostile-filesystem guarantee.

    String limits count UTF-8 wire bytes between quotes, including escape bytes.
    Object-member and JSON-value limits apply across the entire document, even
    metadata not used by reconciliation. Artifact entries include directories;
    bookkeeping directories are counted once but never traversed.
    """

    document_bytes: int = 8 << 20
    nesting_depth: int = 32
    string_bytes: int = 64 << 10
    scalar_bytes: int = 256
    object_members: int = 100_000
    json_values: int = 200_000
    components: int = 10_000
    artifact_entries: int = 50_000
    artifact_files: int = 10_000
    artifact_bytes: int = 1 << 40

    def __post_init__(self) -> None:
        for field in fields(self):
            value = getattr(self, field.name)
            if type(value) is not int or value < 1:
                raise ValueError(f"{field.name} must be a positive integer")
        # The preflight descends only after checking the depth. Keep its own
        # bounded recursion below Python's normal interpreter recursion limit.
        if self.nesting_depth > 128:
            raise ValueError("nesting_depth must not exceed 128")


DEFAULT_AIBOM_LIMITS = AibomLimits()


def _limit(value: int, maximum: int, name: str) -> None:
    if value > maximum:
        raise AibomLimitError(name, maximum)


class _JsonBudgetScanner:
    """Validate structure and budgets before constructing a JSON object graph.

    This preflight does not replace loads_strict. Only bounded object keys are
    decoded here, to recognise escaped spellings of the top-level components
    key. Values are scanned without constructing strings, lists or dictionaries.
    """

    def __init__(self, data: bytes, limits: AibomLimits):
        self.data = data
        self.limits = limits
        self.index = 0
        self.members = 0
        self.values = 0

    def scan(self) -> None:
        self._space()
        self._value(0)
        self._space()
        if self.index != len(self.data):
            raise ValueError("malformed AIBOM JSON structure")

    def _space(self) -> None:
        while self.index < len(self.data) and self.data[self.index] in b" \t\r\n":
            self.index += 1

    def _consume(self, expected: int) -> None:
        self._space()
        if self.index >= len(self.data) or self.data[self.index] != expected:
            raise ValueError("malformed AIBOM JSON structure")
        self.index += 1

    def _string(self) -> tuple[int, int]:
        start = self.index
        self._consume(34)
        content_start = self.index
        escaped = False
        while self.index < len(self.data):
            byte = self.data[self.index]
            if byte == 34 and not escaped:
                self.index += 1
                return start, self.index
            _limit(self.index - content_start + 1, self.limits.string_bytes, "string_bytes")
            if byte < 32:
                raise ValueError("malformed AIBOM JSON string")
            if escaped:
                escaped = False
            elif byte == 92:
                escaped = True
            self.index += 1
        raise ValueError("unterminated AIBOM JSON string")

    def _value(self, depth: int, *, components: bool = False) -> None:
        self._space()
        self.values += 1
        _limit(self.values, self.limits.json_values, "json_values")
        if self.index >= len(self.data):
            raise ValueError("missing AIBOM JSON value")
        byte = self.data[self.index]
        if byte in (123, 91):
            _limit(depth + 1, self.limits.nesting_depth, "nesting_depth")
            self.index += 1
            if byte == 123:
                self._object(depth + 1)
            else:
                self._array(depth + 1, components=components)
        elif byte == 34:
            self._string()
        else:
            start = self.index
            while self.index < len(self.data) and self.data[self.index] not in b",]} \t\r\n":
                self.index += 1
                _limit(self.index - start, self.limits.scalar_bytes, "scalar_bytes")
            if self.index == start:
                raise ValueError("malformed AIBOM JSON value")

    def _object(self, depth: int) -> None:
        self._space()
        if self.index < len(self.data) and self.data[self.index] == 125:
            self.index += 1
            return
        while True:
            self._space()
            start, end = self._string()
            self.members += 1
            _limit(self.members, self.limits.object_members, "object_members")
            # Decode only a bounded key, never its value. This also makes
            # "compon\u0065nts" subject to the same component-count ceiling.
            is_components = depth == 1 and json.loads(self.data[start:end]) == "components"
            self._consume(58)
            self._value(depth, components=is_components)
            self._space()
            if self.index < len(self.data) and self.data[self.index] == 125:
                self.index += 1
                return
            self._consume(44)

    def _array(self, depth: int, *, components: bool) -> None:
        self._space()
        if self.index < len(self.data) and self.data[self.index] == 93:
            self.index += 1
            return
        count = 0
        while True:
            count += 1
            if components:
                _limit(count, self.limits.components, "components")
            self._value(depth)
            self._space()
            if self.index < len(self.data) and self.data[self.index] == 93:
                self.index += 1
                return
            self._consume(44)


def _is_link_or_reparse(info: os.stat_result) -> bool:
    # A Windows junction can have directory mode without being a symlink.
    # Refuse every reparse tag, including unknown tags and file reparse points,
    # before opening or traversing it. The fallback keeps the check portable.
    reparse_point = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return stat.S_ISLNK(info.st_mode) or bool(
        (getattr(info, "st_file_attributes", 0) or 0) & reparse_point
    )


def _open_regular(path: Path) -> BinaryIO:
    """Refuse known links/special files; O_NOFOLLOW closes leaf races on POSIX."""
    before = path.lstat()
    if _is_link_or_reparse(before) or not stat.S_ISREG(before.st_mode):
        raise ValueError("AIBOM inputs must be regular files, not links, reparse points or special files")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags)
    try:
        opened = os.fstat(descriptor)
        if _is_link_or_reparse(opened) or not stat.S_ISREG(opened.st_mode):
            raise ValueError("AIBOM input changed to a nonregular or reparse file")
        if (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
            raise ValueError("AIBOM input changed during open")
        return os.fdopen(descriptor, "rb")
    except BaseException:
        os.close(descriptor)
        raise


def _load_document(path: Path, limits: AibomLimits) -> dict[str, Any]:
    with _open_regular(path) as handle:
        before = os.fstat(handle.fileno())
        _limit(before.st_size, limits.document_bytes, "document_bytes")
        data = handle.read(limits.document_bytes + 1)
        after = os.fstat(handle.fileno())
    _limit(len(data), limits.document_bytes, "document_bytes")
    if _signature(before) != _signature(after) or len(data) != before.st_size:
        raise ValueError("AIBOM document changed during read")
    _JsonBudgetScanner(data, limits).scan()
    document = loads_strict(data)
    if not isinstance(document, dict):
        raise ValueError("BOM must be a JSON object")
    return document


class FilePin(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    path: str
    bom_ref: str = Field(min_length=1)
    sha256: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")

    @field_validator("path")
    @classmethod
    def safe_path(cls, value: str) -> str:
        if (not value or "\\" in value or ":" in value or
                any(part in ("", ".", "..") for part in value.split("/"))):
            raise ValueError("file path must be canonical relative POSIX member identity")
        return value


class InventoryPin(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    scope: str = Field(min_length=1)
    files: list[FilePin] = Field(min_length=1)


@dataclass(frozen=True)
class AibomResult:
    status: str
    scope: str
    inventory_pin_digest: str
    matched_files: tuple[str, ...]
    reasons: tuple[str, ...]


def _file_inventory(document: dict[str, Any], limits: AibomLimits) -> list[FilePin]:
    if document.get("bomFormat") != "CycloneDX" or document.get("specVersion") != "1.6":
        raise ValueError("only the documented CycloneDX 1.6 subset is supported")
    components = document.get("components", [])
    if not isinstance(components, list):
        raise ValueError("components must be an array")
    _limit(len(components), limits.components, "components")
    members: list[FilePin] = []
    refs: set[str] = set()
    paths: set[str] = set()
    for component in components:
        if not isinstance(component, dict):
            raise ValueError("component must be an object")
        if "components" in component:
            raise ValueError("nested components are outside the supported flat inventory subset")
        reference = component.get("bom-ref")
        if reference is not None:
            if not isinstance(reference, str) or not reference or reference in refs:
                raise ValueError("duplicate or malformed bom-ref")
            refs.add(reference)
        if component.get("type") != "file":
            continue
        _limit(len(members) + 1, limits.artifact_files, "artifact_files")
        hashes = component.get("hashes")
        if (not isinstance(hashes, list) or len(hashes) != 1 or not isinstance(hashes[0], dict)
                or set(hashes[0]) != {"alg", "content"} or hashes[0]["alg"] != "SHA-256"
                or not isinstance(hashes[0]["content"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", hashes[0]["content"])):
            raise ValueError("file evidence requires exactly one algorithm-qualified SHA-256 hash")
        member = FilePin.model_validate({"path": component.get("name"),
            "bom_ref": reference, "sha256": "sha256:" + hashes[0]["content"]})
        if member.path in paths:
            raise ValueError(f"duplicate ambiguous file path: {member.path}")
        paths.add(member.path)
        members.append(member)
    return sorted(members, key=lambda member: member.path)


def _bounded_inventory(root: Path, limits: AibomLimits) -> dict[str, tuple[Path, os.stat_result]]:
    root_info = root.lstat()
    if _is_link_or_reparse(root_info) or not stat.S_ISDIR(root_info.st_mode):
        raise ValueError("artifact must be a local directory, not a symlink or reparse point")
    result: dict[str, tuple[Path, os.stat_result]] = {}
    pending = [root]
    entries = total_bytes = 0
    while pending:
        directory = pending.pop()
        directory_info = directory.lstat()
        if _is_link_or_reparse(directory_info) or not stat.S_ISDIR(directory_info.st_mode):
            raise ValueError("artifact directory changed to a link, reparse point or nondirectory")
        with os.scandir(directory) as iterator:
            for entry in iterator:
                entries += 1
                _limit(entries, limits.artifact_entries, "artifact_entries")
                if entry.name in EXCLUDED_NAMES:
                    continue
                # Windows DirEntry.stat omits inode/device identity. A fresh
                # lstat provides the identity later compared with the descriptor.
                info = os.stat(entry.path, follow_symlinks=False)
                if _is_link_or_reparse(info):
                    raise ValueError("artifact contains a symlink or reparse point")
                if stat.S_ISDIR(info.st_mode):
                    pending.append(Path(entry.path))
                elif stat.S_ISREG(info.st_mode):
                    _limit(len(result) + 1, limits.artifact_files, "artifact_files")
                    total_bytes += info.st_size
                    _limit(total_bytes, limits.artifact_bytes, "artifact_bytes")
                    path = Path(entry.path)
                    result[path.relative_to(root).as_posix()] = (path, info)
                else:
                    raise ValueError("artifact contains a symlink or nonregular file")
    if not result:
        raise ValueError("model artifact contains no files")
    return result


def _signature(info: os.stat_result) -> tuple[int, int, int, int, int]:
    # Python/Windows path stat and descriptor stat can expose different ctime
    # meanings for the same unchanged file. Identity, size and mtime work on
    # both platforms; additionally compare metadata-change time on POSIX.
    ctime = info.st_ctime_ns if os.name != "nt" else 0
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, ctime)


def _hash_member(path: Path, inventoried: os.stat_result) -> tuple[str, bool]:
    digest = hashlib.sha256()
    with _open_regular(path) as handle:
        opened = os.fstat(handle.fileno())
        if _signature(opened) != _signature(inventoried):
            raise ValueError("artifact file changed after inventory")
        remaining = opened.st_size
        prefix = b""
        while remaining:
            chunk = handle.read(min(1 << 20, remaining))
            if not chunk:
                raise ValueError("artifact file shrank while being hashed")
            if not prefix:
                prefix = chunk[:256]
            digest.update(chunk)
            remaining -= len(chunk)
        if handle.read(1) or _signature(os.fstat(handle.fileno())) != _signature(opened):
            raise ValueError("artifact file changed while being hashed")
    return "sha256:" + digest.hexdigest(), prefix.startswith(b"version https://git-lfs.github.com/spec/v1")


def reconcile_aibom(
    bom_path: Path, artifact_path: Path, *, approved: InventoryPin,
    limits: AibomLimits = DEFAULT_AIBOM_LIMITS,
) -> AibomResult:
    """Compare BOM + bytes with an independently approved exact file inventory.

    Unrecognised metadata is never fetched or executed. Raises ValueError for
    malformed inventories and its subtype AibomLimitError for resource limits.
    Limits cover the whole BOM, all traversed entries, and statted artifact
    bytes before hashing. No partial result is returned on budget exhaustion.
    Concurrent-change checks are point-in-time; they are not an atomic snapshot
    or protection from a hostile filesystem/administrator.
    """
    _limit(len(approved.files), limits.artifact_files, "artifact_files")
    _limit(len(approved.scope.encode("utf-8")), limits.string_bytes, "string_bytes")
    for member in approved.files:
        for value in (member.path, member.bom_ref):
            _limit(len(value.encode("utf-8")), limits.string_bytes, "string_bytes")
    expected = sorted(approved.files, key=lambda member: member.path)
    if (len({m.path for m in expected}) != len(expected) or
            len({m.bom_ref for m in expected}) != len(expected) or not approved.scope.strip()):
        raise ValueError("approved inventory must have unique paths/refs and a nonempty scope")
    pin_digest = "sha256:" + hashlib.sha256(canonicalize({
        "scope": approved.scope, "files": [m.model_dump() for m in expected],
    })).hexdigest()
    declared = _file_inventory(_load_document(bom_path, limits), limits)
    if not declared:
        return AibomResult("insufficient", approved.scope, pin_digest, (),
                           ("metadata-only BOM has no file-level evidence",))
    if declared != expected:
        return AibomResult("mismatch", approved.scope, pin_digest, (),
                           ("BOM file inventory differs from independently approved release",))
    reasons: list[str] = []
    matched: list[str] = []
    try:
        inventory = _bounded_inventory(artifact_path, limits)
        expected_paths = {m.path for m in expected}
        if set(inventory) != expected_paths:
            reasons.append("local file inventory mismatch; missing=" +
                           repr(sorted(expected_paths - inventory.keys())) + "; extra=" +
                           repr(sorted(inventory.keys() - expected_paths)))
        for member in expected:
            found = inventory.get(member.path)
            if found is None:
                continue
            actual, pointer = _hash_member(*found)
            if pointer:
                reasons.append(f"unresolved Git LFS pointer: {member.path}")
            elif actual != member.sha256:
                reasons.append(f"file digest mismatch: {member.path}")
            else:
                matched.append(member.path)
    except AibomLimitError:
        raise
    except (OSError, ValueError) as exc:
        reasons.append(str(exc))
    return AibomResult("mismatch" if reasons else "matched", approved.scope, pin_digest,
                       tuple(matched), tuple(reasons))
