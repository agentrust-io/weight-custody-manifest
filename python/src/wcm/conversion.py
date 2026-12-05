"""External signed conversion claims; no converter is executed."""
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Mapping

from pydantic import BaseModel, ConfigDict, Field

from ._canonicalize import canonicalize
from ._types import HashValue
from ._verify import VerificationContext, verify_manifest
from .artifact_digest import artifact_digest
from .lineage import verify_lineage
from .models import WeightCustodyManifest
from .provenance import _require_model_signing
from .provisioning_wire import loads_strict


class ConversionRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    profile: Literal["wcm-conversion/v1"]
    input_weights_hash: HashValue
    output_weights_hash: HashValue
    converter: str = Field(min_length=1)
    converter_version: str = Field(min_length=1)
    options_digest: HashValue
    side_assets: dict[str, HashValue]


@dataclass(frozen=True)
class ConversionResult:
    verified: bool
    reasons: tuple[str, ...] = ()


def options_digest(options: Mapping[str, Any]) -> str:
    """Canonical digest of supplied conversion options, not their semantics."""
    return "sha256:" + hashlib.sha256(canonicalize(dict(options), exclude_none=False)).hexdigest()


def _side_asset_digest(path: Path) -> str:
    """Hash auxiliary payload bytes with bounded per-file read memory."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(64 * 1024), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def verify_conversion(
    parent: WeightCustodyManifest, child: WeightCustodyManifest,
    parent_path: Path, child_path: Path, record_path: Path, signature_path: Path,
    *, public_key: Path, parent_trust: VerificationContext,
    child_trust: VerificationContext, options: Mapping[str, Any],
    side_assets: Mapping[str, Path],
) -> ConversionResult:
    """Compose manifest approval, lineage, artifact hashes and signed OMS record.

    Trust contexts and record public key must be configured independently of
    supplied evidence. The caller explicitly provides the expected side assets
    and options. This authenticates a claim, not execution or equivalence.
    """
    reasons: list[str] = []
    try:
        record = ConversionRecord.model_validate(loads_strict(record_path.read_bytes()))
        ms = _require_model_signing()
        ms.verifying.Config().use_elliptic_key_verifier(
            public_key=os.fspath(public_key)
        ).verify(os.fspath(record_path), os.fspath(signature_path))
        for label, manifest, trust, path in (
            ("parent", parent, parent_trust, parent_path),
            ("child", child, child_trust, child_path),
        ):
            if not verify_manifest(manifest, trust).ok:
                reasons.append(f"{label} manifest signature failed")
            if artifact_digest(path) != manifest.weights_hash:
                reasons.append(f"{label} artifact weights_hash mismatch")
        if parent.weights_hash == child.weights_hash:
            reasons.append("parent and child must retain distinct identities")
        if (record.input_weights_hash != parent.weights_hash or
                record.output_weights_hash != child.weights_hash or
                child.derived_from != parent.weights_hash):
            reasons.append("conversion input/output does not match derived_from")
        lineage = verify_lineage({str(parent.weights_hash): parent,
                                  str(child.weights_hash): child}, str(child.weights_hash))
        reasons.extend(lineage.violations)
        if options_digest(options) != record.options_digest:
            reasons.append("conversion options digest mismatch")
        actual_assets = {name: _side_asset_digest(path)
                         for name, path in side_assets.items()}
        if actual_assets != record.side_assets:
            reasons.append("conversion side asset inventory/digest mismatch")
    except Exception as exc:
        reasons.append(f"conversion record verification failed: {exc}")
    return ConversionResult(not reasons, tuple(reasons))
