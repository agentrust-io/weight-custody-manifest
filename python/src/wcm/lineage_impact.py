"""Read-only reverse lineage lookup within a finite, signed local inventory."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Mapping

from pydantic import TypeAdapter

from ._canonicalize import canonicalize
from ._types import HashValue
from ._verify import verify_manifest
from .lineage import verify_lineage
from .lineage_bundle import SignerPin, manifest_inventory, pinned_context
from .models import WeightCustodyManifest


@dataclass(frozen=True)
class ImpactRecord:
    weights_hash: str
    parent: str
    evidence_id: str
    source: str
    distance: int


@dataclass(frozen=True)
class ImpactResult:
    scope: str
    affected: str
    complete: bool
    descendants: tuple[ImpactRecord, ...]
    unresolved: tuple[str, ...]
    untrusted: tuple[str, ...]


def lineage_impact(
    documents: Mapping[str, dict[str, Any]], *, affected: str,
    signers: list[SignerPin], scope: str,
) -> ImpactResult:
    """Enumerate confirmed descendants, without revoking or fetching anything.

    Only valid signatures and complete policy-valid forward chains produce
    confirmed impact. Invalid/missing records are separately accounted for.
    Cycles or conflicting identity records are refused. Completeness is only
    relative to the supplied inventory and never means all deployed models.
    """
    TypeAdapter(HashValue).validate_python(affected)
    if not scope.strip():
        raise ValueError("explicit inventory scope is required")
    context = pinned_context(signers)
    parsed: dict[str, WeightCustodyManifest] = {}
    sources: dict[str, str] = {}
    untrusted: list[str] = []
    unresolved: list[str] = []
    all_valid: list[dict[str, Any]] = []
    for source, document in sorted(documents.items()):
        try:
            manifest = WeightCustodyManifest.model_validate(document)
        except ValueError:
            untrusted.append(f"{source}: malformed manifest")
            continue
        all_valid.append(document)
        key = str(manifest.weights_hash)
        if not verify_manifest(manifest, context).ok:
            untrusted.append(f"{source}: unverifiable manifest {key}")
            continue
        parsed[key] = manifest
        sources.setdefault(key, source)
    # Reject conflicting claims even when one of the competing signatures fails.
    manifest_inventory(all_valid)
    descendants: list[ImpactRecord] = []
    if affected not in parsed:
        unresolved.append(f"affected model absent or untrusted: {affected}")
    for key, manifest in sorted(parsed.items()):
        result = verify_lineage(parsed, key)
        if any("cycle detected" in violation for violation in result.violations):
            raise ValueError(f"cyclic inventory: {key}")
        if not result.ok:
            unresolved.append(f"{sources[key]}: " + "; ".join(result.violations))
            continue
        if affected not in result.chain[1:]:
            continue
        evidence_id = "sha256:" + hashlib.sha256(canonicalize(
            manifest.model_dump(mode="json", exclude_none=True)
        )).hexdigest()
        descendants.append(ImpactRecord(key, str(manifest.derived_from), evidence_id,
                                        sources[key], result.chain.index(affected)))
    return ImpactResult(scope, affected, not unresolved and not untrusted,
                        tuple(descendants), tuple(sorted(unresolved)), tuple(sorted(untrusted)))
