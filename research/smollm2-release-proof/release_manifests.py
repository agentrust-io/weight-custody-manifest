"""Issue and verify the two experimental WCM releases using role-bound hybrid keys."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path


WCM_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(WCM_ROOT / "python" / "src"))

from wcm import (
    HybridSigner,
    SignatureRole,
    VerificationContext,
    WeightCustodyManifest,
    generate_hybrid,
    verify_lineage,
    verify_manifest,
)


IDENTITIES = {"builder": "wcm-research-builder", "custodian": "wcm-research-custodian"}


def write_releases(folder: Path, trust_file: Path, parent_digest: str, child_digest: str) -> None:
    """Create fresh research signers. The independent verifier receives only public pins."""
    signers = {role: generate_hybrid() for role in IDENTITIES}
    public = {
        role: {"ed25519": pair.ed25519.public_bytes.hex(), "ml_dsa65": pair.ml_dsa65.public_bytes.hex()}
        for role, pair in signers.items()
    }
    with trust_file.open("x", encoding="utf-8") as out:
        json.dump(public, out, indent=2)
    builder = "hybrid:" + signers["builder"].key_id
    # Required WCM deployment policy fields use an explicit offline placeholder. No
    # runtime measurements, broker operation or deployment approvals are collected.
    marker = "sha256:" + hashlib.sha256(b"WCM offline research fixture; no deployment").hexdigest()
    data = {
        "manifest_version": "0.1", "base_confidentiality": "open",
        "deployment_model": "builder-to-customer",
        "builder": {"identity": IDENTITIES["builder"], "signing_key": builder},
        "release_policy": {
            "required_assurance_tier": "hardware-attested", "required_hw_platform": ["offline-fixture"],
            "revocation_authority": "builder-and-custodian-joint",
            "required_serving_image": {
                "signer": builder, "release_rule": "offline fixture; no serving deployment",
                "accepted_measurements": [{"measurement": marker, "status": "current"}],
            },
        },
        "custody": {
            "custodian": IDENTITIES["custodian"], "custodian_type": "custodian-hosted",
            "kbs_image": {"measurement": marker, "signer": "hybrid:" + signers["custodian"].key_id,
                          "note": "offline research marker; no KBS was run"},
            "enclave_id": "offline-fixture", "attestation_cadence": "24h", "kbs_attestation_cadence": "24h",
        },
        "signatures": [],
    }
    data["release_terms"] = {
        "license": "Apache-2.0 (upstream SmolLM2-135M)",
        "permitted_derivatives": "unrestricted",
        "derivatives": "unrestricted",
        "permitted_environments": ["offline-research"],
    }
    for label, digest in (("bf16", parent_digest), ("fp8", child_digest)):
        data["weights_hash"] = digest
        if label == "fp8":
            data["derived_from"] = parent_digest
        unsigned = WeightCustodyManifest.model_validate(data).unsigned_dict()
        signatures = [
            HybridSigner(pair).sign(unsigned, role=role, signer=IDENTITIES[role])
            for role, pair in signers.items()
        ]
        signed = WeightCustodyManifest.model_validate({**unsigned, "signatures": signatures})
        (folder / f"{label}.manifest.json").write_text(signed.model_dump_json(indent=2), encoding="utf-8")


def verify_releases(folder: Path, trust_file: Path, parent_digest: str, child_digest: str) -> None:
    """Check both signatures, measured release digests and declared parent/child relationship."""
    pins = json.loads(trust_file.read_text(encoding="utf-8"))
    trust = VerificationContext()
    for role, identity in IDENTITIES.items():
        pin = pins[role]
        key_id = trust.add_hybrid_key(bytes.fromhex(pin["ed25519"]), bytes.fromhex(pin["ml_dsa65"]))
        trust.bind_key(key_id, role=SignatureRole(role), signer=identity)
    chain = {}
    for label, expected in (("bf16", parent_digest), ("fp8", child_digest)):
        manifest = WeightCustodyManifest.model_validate_json((folder / f"{label}.manifest.json").read_bytes())
        if not verify_manifest(manifest, trust).ok or manifest.weights_hash != expected:
            raise ValueError(f"{label} approval or artifact digest mismatch")
        chain[expected] = manifest
    result = verify_lineage(chain, child_digest)
    if not result.ok or result.chain != [child_digest, parent_digest]:
        raise ValueError("expected an approved one-step BF16 to FP8 lineage")
