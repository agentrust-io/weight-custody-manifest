"""Optional CycloneDX 1.6 file-inventory reconciliation, entirely offline."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ._canonicalize import canonicalize
from .artifact_digest import artifact_files
from .provisioning_wire import loads_strict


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


def _file_inventory(document: dict[str, Any]) -> list[FilePin]:
    if document.get("bomFormat") != "CycloneDX" or document.get("specVersion") != "1.6":
        raise ValueError("only the documented CycloneDX 1.6 subset is supported")
    components = document.get("components", [])
    if not isinstance(components, list):
        raise ValueError("components must be an array")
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


def reconcile_aibom(bom_path: Path, artifact_path: Path, *, approved: InventoryPin) -> AibomResult:
    """Compare BOM + bytes with an independently approved exact file inventory.

    Names, repository URLs and document hashes cannot substitute for a file pin.
    Unrecognized metadata is ignored, never fetched or executed. Raises ValueError
    for malformed/ambiguous inventories; metadata-only input is insufficient.
    """
    expected = sorted(approved.files, key=lambda member: member.path)
    if (len({m.path for m in expected}) != len(expected) or
            len({m.bom_ref for m in expected}) != len(expected) or not approved.scope.strip()):
        raise ValueError("approved inventory must have unique paths/refs and a nonempty scope")
    pin_digest = "sha256:" + hashlib.sha256(canonicalize({
        "scope":approved.scope, "files":[m.model_dump() for m in expected],
    })).hexdigest()
    document = loads_strict(bom_path.read_bytes())
    if not isinstance(document, dict):
        raise ValueError("BOM must be a JSON object")
    declared = _file_inventory(document)
    if not declared:
        return AibomResult("insufficient", approved.scope, pin_digest, (),
                           ("metadata-only BOM has no file-level evidence",))
    if declared != expected:
        return AibomResult("mismatch", approved.scope, pin_digest, (),
                           ("BOM file inventory differs from independently approved release",))
    reasons: list[str] = []
    matched: list[str] = []
    try:
        if not artifact_path.is_dir():
            raise ValueError("artifact must be a local directory")
        inventory = {p.relative_to(artifact_path).as_posix():p for p in artifact_files(artifact_path)}
        expected_paths = {m.path for m in expected}
        if set(inventory) != expected_paths:
            reasons.append("local file inventory mismatch; missing=" +
                           repr(sorted(expected_paths - inventory.keys())) + "; extra=" +
                           repr(sorted(inventory.keys() - expected_paths)))
        for member in expected:
            path = inventory.get(member.path)
            if path is None:
                continue
            digest = hashlib.sha256()
            with path.open("rb") as handle:
                prefix = handle.read(256)
                if prefix.startswith(b"version https://git-lfs.github.com/spec/v1"):
                    reasons.append(f"unresolved Git LFS pointer: {member.path}")
                    continue
                digest.update(prefix)
                for chunk in iter(lambda: handle.read(1 << 20), b""):
                    digest.update(chunk)
            if "sha256:" + digest.hexdigest() != member.sha256:
                reasons.append(f"file digest mismatch: {member.path}")
            else:
                matched.append(member.path)
    except (OSError, ValueError) as exc:
        reasons.append(str(exc))
    return AibomResult("mismatch" if reasons else "matched", approved.scope, pin_digest,
                       tuple(matched), tuple(reasons))
