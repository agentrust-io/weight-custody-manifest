import json
import pytest
from wcm.artifact_digest import RECIPE_ID, artifact_digest
from wcm.provenance import IntakeEvidence, IntakeTrust, model_signing_digest, verify_intake
from .test_provenance import _sign_model, _write_ec_keys, _manifest_with_provenance, requires_ms


def setup_intake(tmp_path, example_dict):
    import model_signing
    model, publisher_sig, publisher_key = _sign_model(tmp_path)
    manifest = _manifest_with_provenance(example_dict, model_signing_digest(model))
    manifest = manifest.model_copy(update={"weights_hash": artifact_digest(model)})
    keys = tmp_path / "importer"
    keys.mkdir()
    private, public = _write_ec_keys(keys)
    receipt = keys / "receipt.json"
    receipt.write_text(json.dumps({"profile":"wcm-local-intake/v1", "issuer_role":"importer",
        "issuer":"local-intake", "recipe":RECIPE_ID, "weights_hash":str(manifest.weights_hash)}))
    signature = keys / "receipt.sig"
    model_signing.signing.Config().use_elliptic_key_signer(private_key=str(private)).sign(str(receipt), str(signature))
    return manifest, model, IntakeEvidence(receipt, signature), IntakeTrust("local-intake", public), publisher_sig, IntakeTrust("publisher", publisher_key)


@requires_ms
def test_importer_is_not_publisher(tmp_path, example_dict):
    m, model, evidence, trust, _, _ = setup_intake(tmp_path, example_dict)
    permitted = verify_intake(m, model, importer=evidence, importer_trust=trust, allow_local_intake=True)
    assert permitted.accepted and permitted.importer_acceptance == "verified"
    assert permitted.publisher_proof == "absent" and permitted.publisher_identity is None
    assert not verify_intake(m, model, importer=evidence, importer_trust=trust).accepted


@requires_ms
def test_two_independent_signers_and_tampered_bytes(tmp_path, example_dict):
    m, model, evidence, trust, pub_sig, pub_trust = setup_intake(tmp_path, example_dict)
    args = dict(importer=evidence, importer_trust=trust, publisher_signature=pub_sig, publisher_trust=pub_trust)
    result = verify_intake(m, model, **args)
    assert result.accepted
    assert (result.importer_identity, result.publisher_identity) == ("local-intake", "publisher")
    model.write_bytes(b"different artifact")
    assert not verify_intake(m, model, allow_local_intake=True, **args).accepted


@requires_ms
def test_receipt_tampering_and_wrong_importer_key(tmp_path, example_dict):
    m, model, evidence, trust, _, pub_trust = setup_intake(tmp_path, example_dict)
    assert not verify_intake(m, model, importer=evidence, importer_trust=pub_trust, allow_local_intake=True).accepted
    evidence.receipt.write_text(evidence.receipt.read_text().replace("local-intake", "forged-importer"))
    assert not verify_intake(m, model, importer=evidence, importer_trust=trust, allow_local_intake=True).accepted


@requires_ms
def test_receipt_cannot_supply_trust(tmp_path, example_dict):
    m, model, evidence, _, _, _ = setup_intake(tmp_path, example_dict)
    result = verify_intake(m, model, importer=evidence, allow_local_intake=True)
    assert not result.accepted and result.importer_acceptance == "failed"
