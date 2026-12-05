"""Original toy scenarios; mock platform evidence, real local cryptography."""
import copy
import hashlib
import json
from pathlib import Path
import runpy
from datetime import datetime, timezone
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from wcm import Ed25519Signer, VerificationContext, WeightCustodyManifest, generate_ed25519, verify_manifest, KeyBrokerService, SoftwareProvider, EnclaveSession, generate_transport_keypair
from wcm.model_memory import BufferMemoryReader, ModelMemoryBaseline, ModelMemoryGuard, ModelMemoryError, measure_model_buffers
from wcm.renewal import manifest_identity

PYTHON_ROOT=Path(__file__).resolve().parents[1]
FIXTURE=Path(__file__).resolve().parent/"fixtures/nist-weight-evidence"
CHECK=runpy.run_path(str(PYTHON_ROOT/"examples/nist_weight_evidence.py"))["validate_index"]
INDEX_PATH=next((parent/"docs/assets/nist-ssdf-model-weights.json"
                 for parent in Path(__file__).resolve().parents
                 if (parent/"docs/assets/nist-ssdf-model-weights.json").is_file()), None)
INDEX=json.loads(INDEX_PATH.read_text()) if INDEX_PATH else None


def digest(data):return "sha256:"+hashlib.sha256(data).hexdigest()


def signed_manifest(example_dict, data):
    doc=copy.deepcopy(example_dict);doc["weights_hash"]=digest(data);doc["base_confidentiality"]="open"
    m=WeightCustodyManifest.model_validate(doc)
    keys={role:generate_ed25519() for role in ("builder","custodian")}
    m=m.with_signatures([Ed25519Signer(keys[r]).sign(m.unsigned_dict(),role=r,signer="example-"+r) for r in keys])
    ctx=VerificationContext()
    for role,key in keys.items():
        kid=ctx.add_key(key.public_bytes);ctx.bind_key(kid,role=role,signer="example-"+role)
    return m,ctx


def test_public_release_integrity(example_dict):
    data=(FIXTURE/"public-weights.txt").read_bytes()
    manifest,ctx=signed_manifest(example_dict,data)
    assert manifest.base_confidentiality.value == "open"
    def check(content):return verify_manifest(manifest,ctx).ok and manifest.weights_hash==digest(content)
    assert check(data)
    assert not check(data+b"changed")
    assert not verify_manifest(manifest.model_copy(update={"weights_hash":digest(b"substituted")}),ctx).ok


def test_proprietary_release_and_wrong_image_denial(structural_manifest):
    data=(FIXTURE/"proprietary-weights.txt").read_bytes()
    m=structural_manifest.model_copy(update={"weights_hash":digest(data)})
    key=AESGCM.generate_key(bit_length=256);iv=b"\x01"*12
    cipher=AESGCM(key).encrypt(iv,data,b"nist-toy-v1")
    now=datetime(2026,7,19,12,tzinfo=timezone.utc)
    broker=KeyBrokerService({m.weights_hash:key},now=lambda:now,trusted_manifest_identities={manifest_identity(m)})
    private,public=generate_transport_keypair()
    image=next(x.measurement for x in m.release_policy.required_serving_image.accepted_measurements if x.status.value=="current")
    def evidence(measurement):
        return SoftwareProvider().produce(broker.issue_challenge(),serving_image_measurement=measurement,gpu_measurement=m.release_policy.required_gpu_measurement.rim_pin,transport_public_key=public)
    allowed=broker.verify_and_release(m,evidence(image))
    assert allowed.released and allowed.key is None and allowed.sealed_key is not None
    session=EnclaveSession.from_release(m,allowed,transport_private_key=private,now=lambda:now)
    assert AESGCM(session.use_key()).decrypt(iv,cipher,b"nist-toy-v1")==data
    denied=broker.verify_and_release(m,evidence(digest(b"unapproved image")))
    assert not denied.released and denied.key is None and denied.sealed_key is None
    from cryptography.exceptions import InvalidTag
    with pytest.raises(InvalidTag):AESGCM(session.use_key()).decrypt(iv,cipher[:-1]+bytes([cipher[-1]^1]),b"nist-toy-v1")
    session.zeroize()
    assert session.is_wiped


def test_declared_buffer_sample_does_not_cover_configuration():
    data=bytearray((FIXTURE/"public-weights.txt").read_bytes())
    readers={"toy.weight":BufferMemoryReader(data)}
    baseline=ModelMemoryBaseline(manifest_hash=digest(b"manifest"),weights_hash=digest(bytes(data)),serving_image_measurement=digest(b"image"),layout_id="toy-byte-v1",buffers=measure_model_buffers(readers))
    stopped=[];guard=ModelMemoryGuard(baseline,on_failure=lambda:stopped.append(True))
    guard.check_before_operation(readers)
    assert [x.name for x in baseline.buffers]==["toy.weight"]
    # Configuration and undeclared buffers have not been measured.
    assert "configuration" not in {entry.name for entry in baseline.buffers}
    if INDEX is not None:
        assert all(row["complete_weights_and_configuration_verified"] is False for row in INDEX["rows"])
    data[0]^=1
    with pytest.raises(ModelMemoryError):guard.check_before_operation(readers)
    assert stopped==[True]


def test_index_and_distinct_scenario_limits():
    if INDEX is None:
        pytest.skip("NIST documentation index is a repository-only asset")
    assert CHECK(INDEX)
    public=[r for r in INDEX["rows"] if r["scenario"]=="public"]
    proprietary=[r for r in INDEX["rows"] if r["scenario"]=="proprietary"]
    assert all(r["confidentiality"]=="out-of-scope-original-public-weights" for r in public)
    assert all(r["confidentiality"]=="operator-evidence-required" for r in proprietary)
    assert all(r["claim"]=="operator-evidence-required" for r in INDEX["rows"] if r["recommendation"] in {"PS.1.3.R1","PS.1.3.R3"})


@pytest.mark.parametrize("damage",["missing-path","missing-scope","duplicate","missing-test","overclaim"])
def test_index_refuses_broken_evidence(damage):
    if INDEX is None:
        pytest.skip("NIST documentation index is a repository-only asset")
    index=copy.deepcopy(INDEX)
    if damage=="missing-path":index["rows"][1]["evidence"][0]["node"]="python/tests/missing.py::test_absent"
    elif damage=="missing-test":index["rows"][1]["evidence"][0]["node"]="python/tests/test_nist_weight_evidence.py::test_absent"
    elif damage=="missing-scope":index["rows"][0]["scope"]=""
    elif damage=="overclaim":index["rows"][1]["complete_weights_and_configuration_verified"]=True
    else:index["rows"].append(copy.deepcopy(index["rows"][0]))
    with pytest.raises(ValueError):CHECK(index)
