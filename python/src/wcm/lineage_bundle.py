"""Offline composition of signatures, pinned checkpoints and forward lineage."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from ._merkle import InclusionProof
from ._signing import _b64url_decode
from ._verify import VerificationContext, verify_manifest
from .lineage import verify_lineage
from .models import SignatureRole, WeightCustodyManifest
from .transparency import EntryType, SignedTreeHead, verify_inclusion, verify_sth


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class SignerPin(StrictModel):
    role: Literal["builder", "custodian", "sovereign"]
    signer: str = Field(min_length=1)
    public_key: str


def pinned_context(pins: list[SignerPin]) -> VerificationContext:
    if not pins:
        raise ValueError("independent signer pins are required")
    context = VerificationContext()
    for pin in pins:
        key_id = context.add_key(_b64url_decode(pin.public_key))
        context.bind_key(key_id, role=SignatureRole(pin.role), signer=pin.signer)
    return context


class LineageTrust(StrictModel):
    signers: list[SignerPin]
    log_public_key: str
    checkpoint_root: str = Field(pattern=r"^sha256:[0-9a-f]{64}$")
    checkpoint_size: int = Field(ge=0)
    as_of: str
    max_age_seconds: int = Field(ge=0)
    authoritative_status_log: bool = False


class ProofDocument(StrictModel):
    leaf_index: int = Field(ge=0)
    tree_size: int = Field(ge=0)
    leaf_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    audit_path: list[str]

    def proof(self) -> InclusionProof:
        if any(len(value) != 64 for value in self.audit_path):
            raise ValueError("invalid audit path hash length")
        return InclusionProof(self.leaf_index, self.tree_size, bytes.fromhex(self.leaf_hash),
                              [bytes.fromhex(value) for value in self.audit_path])


class EntryDocument(StrictModel):
    entry_type: Literal["manifest", "revocation", "measurement-set-change"]
    statement: dict[str, Any]
    proof: ProofDocument


class CheckpointDocument(StrictModel):
    tree_size: int = Field(ge=0)
    root: str
    signed_at: str
    key_id: str
    signature_b64: str


class LineageBundle(StrictModel):
    manifests: list[dict[str, Any]]
    checkpoint: CheckpointDocument | None = None
    entries: list[EntryDocument] = Field(default_factory=list)


@dataclass(frozen=True)
class SignedLineageResult:
    ok: bool
    cryptographic: str
    ancestry: str
    revocation: str
    chain: tuple[str, ...]
    reasons: tuple[str, ...]


def _aware_time(value: str) -> datetime:
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.tzinfo is None:
        raise ValueError("timestamps must include a timezone")
    return result


def manifest_inventory(documents: list[dict[str, Any]]) -> dict[str, WeightCustodyManifest]:
    inventory: dict[str, WeightCustodyManifest] = {}
    for document in documents:
        manifest = WeightCustodyManifest.model_validate(document)
        key = str(manifest.weights_hash)
        if key in inventory and inventory[key] != manifest:
            raise ValueError(f"conflicting manifest identity: {key}")
        inventory[key] = manifest
    return inventory


def verify_signed_lineage(
    bundle: LineageBundle, trust: LineageTrust, leaf_hash: str,
) -> SignedLineageResult:
    """Verify finite evidence at the independently pinned historical checkpoint.

    A complete log export (every leaf index exactly once) is required for a
    nonrevocation result, and policy must independently authorize this log as
    the status authority. Neither evidence nor a self-declared complete flag
    can establish completeness. No network or state mutation occurs.
    """
    reasons: list[str] = []
    chain: tuple[str, ...] = ()
    ancestry_status = "unknown"
    try:
        inventory = manifest_inventory(bundle.manifests)
        ancestry = verify_lineage(inventory, leaf_hash)
        chain = tuple(ancestry.chain)
        ancestry_status = "verified" if ancestry.ok else "failed"
        reasons.extend(ancestry.violations)
        context = pinned_context(trust.signers)
        crypto = "verified"
        for key in ancestry.chain:
            if key in inventory and not verify_manifest(inventory[key], context).ok:
                crypto = "failed"
                reasons.append(f"manifest signature failed: {key}")
        revocation = "unknown"
        if bundle.checkpoint is None:
            reasons.append("checkpoint/status evidence absent")
            if crypto == "verified":
                crypto = "incomplete"
        else:
            sth = SignedTreeHead(**bundle.checkpoint.model_dump())
            if (sth.root != trust.checkpoint_root or sth.tree_size != trust.checkpoint_size or
                    not verify_sth(sth, _b64url_decode(trust.log_public_key))):
                raise ValueError("checkpoint signature or independent pin mismatch")
            age = (_aware_time(trust.as_of) - _aware_time(sth.signed_at)).total_seconds()
            fresh = 0 <= age <= trust.max_age_seconds
            if not fresh:
                reasons.append("checkpoint is stale or from the future at policy as_of")
            indices: set[int] = set()
            logged: set[str] = set()
            revoked: set[str] = set()
            status_understood = True
            for entry in bundle.entries:
                proof = entry.proof.proof()
                if proof.leaf_index in indices:
                    raise ValueError("duplicate checkpoint leaf index")
                indices.add(proof.leaf_index)
                if not verify_inclusion(entry.statement, EntryType(entry.entry_type), proof, sth):
                    raise ValueError(f"broken inclusion proof at leaf {proof.leaf_index}")
                status_key = entry.statement.get("weights_hash")
                if entry.entry_type == "manifest" and status_key in inventory:
                    if entry.statement == inventory[status_key].model_dump(mode="json", exclude_none=True):
                        logged.add(status_key)
                if entry.entry_type == "revocation":
                    if not isinstance(status_key, str) or status_key not in inventory:
                        # Unrelated revocations are understood only with a valid digest.
                        import re
                        if not isinstance(status_key, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", status_key):
                            status_understood = False
                    if isinstance(status_key, str):
                        revoked.add(status_key)
            missing = set(ancestry.chain) - logged
            if missing:
                reasons.append("manifest inclusion evidence missing: " + ", ".join(sorted(missing)))
                if crypto == "verified":
                    crypto = "incomplete"
            complete = len(indices) == sth.tree_size and indices == set(range(sth.tree_size))
            if not complete or not status_understood:
                reasons.append("checkpoint status inventory incomplete or uninterpretable")
            if trust.authoritative_status_log and fresh and set(ancestry.chain) & revoked:
                revocation = "revoked"
                reasons.append("verified log revocation affects lineage")
            elif trust.authoritative_status_log and complete and status_understood and fresh:
                revocation = "not-revoked-at-checkpoint"
            elif not trust.authoritative_status_log:
                reasons.append("log has no independently granted status authority")
        ancestry_status = "verified" if ancestry.ok else "failed"
        ok = crypto == "verified" and ancestry.ok and revocation == "not-revoked-at-checkpoint"
        return SignedLineageResult(ok, crypto, ancestry_status, revocation,
                                   tuple(ancestry.chain), tuple(reasons))
    except (ValueError, TypeError, KeyError, RuntimeError) as exc:
        return SignedLineageResult(False, "failed", ancestry_status, "unknown", chain,
                                   tuple([*reasons, str(exc)]))
