"""Offline artifact-integrity report; external trust is supplied by the caller."""
from wcm import verify_provenance


def integrity_report(manifest, model, signature, publisher_key):
    result = verify_provenance(manifest, model, signature, public_key=publisher_key)
    return {"artifact_integrity": "verified" if result.verified else "failed",
            "behavioral_safety": "unevaluated", "training_data": "unevaluated"}
