"""Replay selected AIMM practices; no maturity rating or deployment grant."""
from __future__ import annotations
import json
import hashlib
from datetime import datetime
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from wcm import VerificationContext, WeightCustodyManifest, verify_manifest, verify_provenance, verify_lineage
from wcm._canonicalize import canonicalize
from wcm._signing import _b64url_decode

SOURCE = "https://www.coalitionforsecureai.org/wp-content/uploads/2026/10/aimm-artifact-integrity-maturity-model.pdf"
FIXED_TIME = "2026-12-02T00:00:00Z"
DEFAULT = Path(__file__).resolve().parents[1] / "tests/fixtures/aimm"


def replay(directory=DEFAULT, *, trust_directory=DEFAULT, now=FIXED_TIME):
    directory, trust_directory = Path(directory), Path(trust_directory)
    trust = json.loads((trust_directory / "trust.json").read_text())
    ctx = VerificationContext()
    for role in ("builder", "custodian"):
        kid = ctx.add_key_b64url(trust[role])
        ctx.bind_key(kid, role=role, signer="aimm-example-" + role)
    manifests, results = {}, {}
    for name in ("parent", "child"):
        path = directory / (name + ".manifest.json")
        if not path.exists():
            results[name] = "incomplete"
            continue
        m = WeightCustodyManifest.model_validate_json(path.read_text())
        artifact = directory / (name + ".bin")
        valid = verify_manifest(m, ctx).ok
        valid = valid and artifact.is_file() and m.weights_hash == "sha256:" + hashlib.sha256(artifact.read_bytes()).hexdigest()
        valid = valid and verify_provenance(m, artifact, directory / (name + ".sig"), public_key=trust_directory / "publisher.pem").verified
        results[name] = "verified" if valid else "failed"
        if valid:
            manifests[m.weights_hash] = m
    child = WeightCustodyManifest.model_validate_json((directory / "child.manifest.json").read_text())
    # Only authenticated manifests and checked artifacts enter the lineage resolver.
    lineage = "incomplete" if "incomplete" in results.values() else "failed"
    if all(v == "verified" for v in results.values()):
        lineage = "verified" if verify_lineage(manifests, child.weights_hash).ok else "failed"
    policy = "unsatisfied"
    appraisal_path = directory / "appraisal.json"
    if appraisal_path.is_file():
        appraisal = json.loads(appraisal_path.read_text())
        signature = appraisal.pop("signature", "")
        try:
            Ed25519PublicKey.from_public_bytes(_b64url_decode(trust["appraiser"])).verify(_b64url_decode(signature), canonicalize(appraisal))
            valid_appraisal = (appraisal["kind"] == "wcm-synthetic-deployment-appraisal-v1" and appraisal["criterion"] == "toy-offline-review-v1" and appraisal["subject"] == child.weights_hash and appraisal["outcome"] == "pass" and datetime.fromisoformat(appraisal["issued_at"]) <= datetime.fromisoformat(now) <= datetime.fromisoformat(appraisal["expires_at"]))
            if valid_appraisal and lineage == "verified":
                policy = "satisfied-simulation"
        except (ValueError, KeyError, InvalidSignature):
            pass
    rows = [
        {"practice":"5.1 Basic Artifact Integrity", "result":results["child"], "artifact":"child.bin", "verifier":"verify_manifest + verify_provenance + raw SHA-256", "scope":"exact released child bytes and pinned signers"},
        {"practice":"5.2 Provenance and Lineage", "result":lineage, "artifact":"child.manifest.json", "verifier":"verify_lineage after signature and artifact checks", "scope":"signed parent-child relation; transformation not reproduced"},
        {"practice":"5.3 Structured Attestations for Policy Automation", "result":policy, "artifact":"appraisal.json", "verifier":"local synthetic appraisal policy", "scope":"toy criterion, subject, pinned appraisal signer and fixed replay time"},
    ]
    for row in rows:
        row.update(source=SOURCE, source_version="1.0, 2026-09-07", evidence_class="offline replay", retained=row["artifact"] != "appraisal.json" or appraisal_path.exists())
    return {"fixture_time":now, "rows":rows, "deployment_grant":False, "behavioral_safety":"unevaluated", "organization_maturity":"unassessed"}


if __name__ == "__main__":
    print(json.dumps(replay(), indent=2))
