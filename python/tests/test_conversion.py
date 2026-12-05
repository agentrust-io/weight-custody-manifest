import copy
import json
import pytest
from wcm import WeightCustodyManifest, Ed25519Signer, VerificationContext, generate_ed25519
from wcm.artifact_digest import artifact_digest
from wcm.conversion import options_digest, verify_conversion
from .test_provenance import _write_ec_keys, requires_ms


def signed(doc):
    manifest = WeightCustodyManifest.model_validate(doc)
    builder, custodian = generate_ed25519(), generate_ed25519()
    ctx = VerificationContext()
    ctx.add_key(builder.public_bytes)
    ctx.add_key(custodian.public_bytes)
    return manifest.with_signatures([
        Ed25519Signer(builder).sign(manifest.unsigned_dict(), role="builder", signer="builder"),
        Ed25519Signer(custodian).sign(manifest.unsigned_dict(), role="custodian", signer="custodian"),
    ]), ctx


def fixture(tmp_path, example_dict):
    import model_signing
    parent_path, child_path = tmp_path / "parent.bin", tmp_path / "child.bin"
    parent_path.write_bytes(b"tiny parent example")
    child_path.write_bytes(b"tiny quantized example")
    doc = copy.deepcopy(example_dict)
    doc["weights_hash"] = str(artifact_digest(parent_path))
    doc["release_terms"]["derivatives"] = "unrestricted"
    parent, pt = signed(doc)
    doc["derived_from"] = doc["weights_hash"]
    doc["weights_hash"] = str(artifact_digest(child_path))
    child, ct = signed(doc)
    record = tmp_path / "conversion.json"
    record.write_text(json.dumps({"profile":"wcm-conversion/v1",
        "input_weights_hash":str(parent.weights_hash), "output_weights_hash":str(child.weights_hash),
        "converter":"synthetic-converter", "converter_version":"0", "options_digest":options_digest({"bits":4}), "side_assets":{}}))
    private, public = _write_ec_keys(tmp_path)
    signature = tmp_path / "conversion.sig"
    model_signing.signing.Config().use_elliptic_key_signer(private_key=str(private)).sign(str(record), str(signature))
    args = (parent, child, parent_path, child_path, record, signature)
    kwargs = dict(public_key=public, parent_trust=pt, child_trust=ct, options={"bits":4}, side_assets={})
    return args, kwargs


@requires_ms
def test_offline_parent_child(tmp_path, example_dict):
    args, kwargs = fixture(tmp_path, example_dict)
    assert verify_conversion(*args, **kwargs).verified
    assert args[0].weights_hash != args[1].weights_hash


@requires_ms
@pytest.mark.parametrize("attack", ["child", "options", "signer", "record", "asset", "manifest"])
def test_substitution(tmp_path, example_dict, attack):
    args, kwargs = fixture(tmp_path, example_dict)
    if attack == "child": args[3].write_bytes(b"swapped child")
    if attack == "options": kwargs["options"] = {"bits":8}
    if attack == "signer":
        other = tmp_path / "other"
        other.mkdir()
        kwargs["public_key"] = _write_ec_keys(other)[1]
    if attack == "record": args[4].write_text(args[4].read_text().replace("synthetic-converter", "forged"))
    if attack == "asset": kwargs["side_assets"] = {"unexpected":args[2]}
    if attack == "manifest": kwargs["parent_trust"] = VerificationContext()
    result = verify_conversion(*args, **kwargs)
    assert not result.verified and result.reasons


def test_options_preserve_explicit_null():
    assert options_digest({"optional":None}) != options_digest({})
    assert options_digest({"nested":{"optional":None}}) != options_digest({"nested":{}})


@requires_ms
@pytest.mark.parametrize("size", [0, 131073])
def test_side_assets_stream_without_read_bytes(tmp_path, example_dict, monkeypatch, size):
    import hashlib
    from pathlib import Path
    import model_signing

    args, kwargs = fixture(tmp_path, example_dict)
    payload = b"x" * size
    asset = tmp_path / "calibration.bin"
    asset.write_bytes(payload)
    record = json.loads(args[4].read_text())
    record["side_assets"] = {"calibration": "sha256:" + hashlib.sha256(payload).hexdigest()}
    args[4].write_text(json.dumps(record))
    model_signing.signing.Config().use_elliptic_key_signer(
        private_key=str(tmp_path / "key.pem")
    ).sign(str(args[4]), str(args[5]))
    kwargs["side_assets"] = {"calibration": asset}
    original_read_bytes = Path.read_bytes

    def refuse_asset_read_bytes(path):
        if path == asset:
            pytest.fail("side assets must not be read into memory in one operation")
        return original_read_bytes(path)

    monkeypatch.setattr(Path, "read_bytes", refuse_asset_read_bytes)
    assert verify_conversion(*args, **kwargs).verified
    asset.write_bytes(b"changed side asset")
    result = verify_conversion(*args, **kwargs)
    assert not result.verified
    assert "conversion side asset inventory/digest mismatch" in result.reasons
