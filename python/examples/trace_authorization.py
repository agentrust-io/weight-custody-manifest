"""WCM-side reference checker. Input is a TRACE reference context, not a TRACE verifier."""
from __future__ import annotations
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
import json
import re
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from wcm._canonicalize import canonical_hash, canonicalize
from wcm._signing import _b64url_decode
from wcm.renewal import RenewalDecision, REQUIRED_RENEWAL_CHECKS
from wcm.runtime_records import RuntimeRecord

DEFAULT = next((parent / "conformance/interop/trace-authorization"
                for parent in Path(__file__).resolve().parents
                if (parent / "conformance/interop/trace-authorization").is_dir()), None)
if DEFAULT is None:
    raise FileNotFoundError("authorization corpus is required in the checkout or sdist")


def instant(value):
    # This portable fixture profile intentionally has exact UTC seconds only.
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z",value):
        raise ValueError("outside UTC-seconds profile")
    return datetime.fromisoformat(value)


def replay(case, directory=DEFAULT):
    directory=Path(directory)
    read=lambda name:json.loads((directory/name).read_text())
    trust=read("trust.json");context=read("reference-context.json")
    record=RuntimeRecord(**read("runtime-record.json"))
    result={"runtime_record":"verified" if record.verify(trust["runtime"]) else "failed", "link":"unresolved", "authorization_at_event_time":"unestablished", "new_release_grant":False}
    if result["runtime_record"] != "verified":
        result["link"]="runtime-invalid";return result
    path=directory/case.get("decision","decision.json")
    if not path.is_file():return result
    raw=json.loads(path.read_text());decision=RenewalDecision(**raw)
    reference=context["references"][0]
    if case.get("reference_from_decision"):
        reference.update(id=decision.renewal_id,digest=canonical_hash(raw))
    reference["digest"]=case.get("reference_digest",reference["digest"])
    reference["id"]=case.get("reference_id",reference["id"])
    def stop(reason):result["link"]=reason;return result
    if reference["rel"] != "authorized-intent":return stop("wrong-relation")
    if canonical_hash(raw) != reference["digest"]:return stop("reference-digest-mismatch")
    if decision.renewal_id != reference["id"]:return stop("reference-id-mismatch")
    pin=case.get("authorizer",trust["authorizer"])
    if decision.public_key_b64url != pin:return stop("untrusted-issuer")
    if not decision.verify(pin):return stop("signature-invalid")
    if decision.renewed is not True:return stop("not-a-release")
    if {c.get("name") for c in decision.checks} != REQUIRED_RENEWAL_CHECKS or any(c.get("passed") is not True for c in decision.checks):return stop("incomplete-issuer-checks")
    model=case.get("weights_hash",context["model"]["weights_digest"])
    if not decision.weights_hash == model == record.weights_hash == trust["weights_hash"]:return stop("model-digest-mismatch")
    if not decision.manifest_hash == record.manifest_hash == trust["manifest_hash"]:return stop("manifest-mismatch")
    if canonical_hash(read("software-evidence.json")) != decision.evidence_hash:return stop("evidence-digest-mismatch")
    result["link"]="verified"
    if not case.get("time_evidence"):return result
    witness=read(case["time_evidence"]);signature=witness.pop("signature_b64url","")
    try:
        Ed25519PublicKey.from_public_bytes(_b64url_decode(trust["time_observer"])).verify(_b64url_decode(signature),canonicalize(witness))
        if witness["kind"] != "wcm-synthetic-event-time-v1" or witness["runtime_record_hash"] != record.record_hash:raise ValueError("wrong time subject")
        at=instant(witness["event_time"])
        inside=instant(decision.issued_at) <= at < instant(decision.expires_at)
        if decision.evidence_expires_at is not None:inside=inside and at < instant(decision.evidence_expires_at)
        result["authorization_at_event_time"]="within-window" if inside else "outside-window"
    except (InvalidSignature,ValueError,KeyError):
        result["authorization_at_event_time"]="untrusted-time-evidence"
    return result


if __name__ == "__main__":
    matrix=json.loads((DEFAULT/"matrix.json").read_text())
    print(json.dumps([{ "id":c["id"],**replay(c)} for c in matrix["cases"]],indent=2))
