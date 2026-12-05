import copy
import json
from dataclasses import asdict
from datetime import datetime, timezone
import pytest
from wcm import WeightCustodyManifest, Ed25519Signer, generate_ed25519, TransparencyLog, EntryType
from wcm._signing import _b64url_encode
from wcm.cli import main
from wcm.lineage_bundle import LineageBundle, LineageTrust, verify_signed_lineage

ROOT = "sha256:" + "a" * 64
CHILD = "sha256:" + "b" * 64


def fixture(example_dict, revoked=False):
    builder, custodian, logkey = generate_ed25519(), generate_ed25519(), generate_ed25519()
    docs = []
    for key, parent in [(ROOT, None), (CHILD, ROOT)]:
        d = copy.deepcopy(example_dict)
        d["weights_hash"] = key
        d["release_terms"]["derivatives"] = "unrestricted"
        if parent: d["derived_from"] = parent
        m = WeightCustodyManifest.model_validate(d)
        m = m.with_signatures([
            Ed25519Signer(builder).sign(m.unsigned_dict(), role="builder", signer=m.builder.identity),
            Ed25519Signer(custodian).sign(m.unsigned_dict(), role="custodian", signer=m.custody.custodian)])
        docs.append(m.model_dump(mode="json", exclude_none=True))
    log = TransparencyLog(logkey, now=lambda: datetime(2026, 1, 1, tzinfo=timezone.utc))
    statements = [(EntryType.manifest, d) for d in docs]
    if revoked: statements.append((EntryType.revocation, {"weights_hash":ROOT, "reason":"compromise"}))
    for kind, d in statements: log.append(d, entry_type=kind)
    sth = log.signed_tree_head()
    entries = []
    for i, (kind, d) in enumerate(statements):
        p = log.inclusion_proof(i)
        entries.append({"entry_type":kind.value, "statement":d, "proof":{
            "leaf_index":p.leaf_index,"tree_size":p.tree_size,"leaf_hash":bytes(p.leaf_hash).hex(),
            "audit_path":[bytes(x).hex() for x in p.audit_path]}})
    bundle = {"manifests":docs,"checkpoint":asdict(sth),"entries":entries}
    trust = {"signers":[
        {"role":"builder","signer":docs[0]["builder"]["identity"],"public_key":_b64url_encode(builder.public_bytes)},
        {"role":"custodian","signer":docs[0]["custody"]["custodian"],"public_key":_b64url_encode(custodian.public_bytes)}],
        "log_public_key":_b64url_encode(logkey.public_bytes),"checkpoint_root":sth.root,
        "checkpoint_size":sth.tree_size,"as_of":"2026-01-01T00:00:30Z","max_age_seconds":60,
        "authoritative_status_log":True}
    return bundle, trust


def verify(bundle, trust):
    return verify_signed_lineage(LineageBundle.model_validate(bundle), LineageTrust.model_validate(trust), CHILD)


def test_two_generation_offline_cli(example_dict, tmp_path, capsys, monkeypatch):
    import socket
    monkeypatch.setattr(socket, "socket", lambda *a, **k: pytest.fail("network attempted"))
    bundle, trust = fixture(example_dict)
    assert verify(bundle, trust).ok
    bp, tp = tmp_path / "bundle.json", tmp_path / "trust.json"
    bp.write_text(json.dumps(bundle)); tp.write_text(json.dumps(trust))
    assert main(["verify-lineage", str(bp), "--trust", str(tp), "--leaf", CHILD]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["cryptographic"] == "verified"
    assert result["revocation"] == "not-revoked-at-checkpoint"


@pytest.mark.parametrize("attack", ["signer", "proof", "pin"])
def test_crypto_failures(example_dict, attack):
    bundle, trust = fixture(example_dict)
    if attack == "signer": trust["signers"][0]["public_key"] = _b64url_encode(generate_ed25519().public_bytes)
    if attack == "proof": bundle["entries"][0]["proof"]["leaf_hash"] = "0" * 64
    if attack == "pin": trust["checkpoint_root"] = "sha256:" + "0" * 64
    result = verify(bundle, trust)
    assert not result.ok and result.cryptographic == "failed"


def test_revocation_cascades(example_dict):
    result = verify(*fixture(example_dict, revoked=True))
    assert not result.ok and result.revocation == "revoked"


@pytest.mark.parametrize("missing", ["checkpoint", "entry", "stale", "authority"])
def test_unknown_status(example_dict, missing):
    bundle, trust = fixture(example_dict)
    if missing == "checkpoint": bundle["checkpoint"] = None
    if missing == "entry": bundle["entries"].pop()
    if missing == "stale": trust["as_of"] = "2026-01-02T00:00:00Z"
    if missing == "authority": trust["authoritative_status_log"] = False
    result = verify(bundle, trust)
    assert not result.ok and result.revocation == "unknown"


def test_duplicate_or_malformed_proof(example_dict):
    bundle, trust = fixture(example_dict)
    bundle["entries"].append(bundle["entries"][0])
    assert not verify(bundle, trust).ok
    bundle["entries"][0]["proof"]["leaf_index"] = True
    with pytest.raises(ValueError): LineageBundle.model_validate(bundle)


@pytest.mark.parametrize("as_of", ["2025-12-31T23:59:30Z", "2026-01-02T00:00:00Z"])
def test_revocation_outside_policy_time_is_unknown(example_dict, as_of):
    # All manifests, checkpoint signatures and inclusion links are real and
    # valid; only the independent policy's observation time is changed.
    bundle, trust = fixture(example_dict, revoked=True)
    trust["as_of"] = as_of
    result = verify(bundle, trust)
    assert not result.ok
    assert result.cryptographic == "verified"
    assert result.ancestry == "verified"
    assert result.revocation == "unknown"
    assert any("stale or from the future" in reason for reason in result.reasons)
    assert "verified log revocation affects lineage" not in result.reasons
