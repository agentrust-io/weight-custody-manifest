"""Inventory cannot upgrade declarations or disclose source identities."""
import json
import pytest
from wcm.cli import main
from wcm.crypto_inventory import crypto_inventory
from wcm import HYBRID_TRANSPORT_PROFILE
from .test_cli_pq import sign_pair

@pytest.mark.parametrize("profile,status", [(None,"unknown"),("x25519","configured"),
    (HYBRID_TRANSPORT_PROFILE,"configured"),("unsupported-secret-value","unsupported")])
def test_declared_and_configured_are_separate(example_manifest, profile, status):
    report=crypto_inventory(example_manifest,transport_profile=profile)
    assert report["manifest_authorization"]=="unestablished"
    assert all(s["status"]=="declared" for s in report["signatures"])
    assert report["key_transport"]["status"]==status
    assert not report["key_transport"]["deployed_configuration_verified"]
    assert all(r["status"]=="unknown" for r in report["hardware_evidence"])
    assert report["whole_system_pq"]==report["fips_validation"]=="unestablished"
    text=json.dumps(report)
    for hidden in [str(example_manifest.weights_hash),example_manifest.builder.identity,
                   example_manifest.custody.custodian,"unsupported-secret-value"]:
        assert hidden not in text

@pytest.mark.parametrize("algorithms",[("Ed25519","Ed25519"),("Ed25519","ML-DSA-65"),
    ("hybrid-Ed25519-ML-DSA-65","ML-DSA-65")])
def test_verified_order_and_cli_redaction(tmp_path,example_dict,capsys,algorithms):
    path,trust=sign_pair(tmp_path,example_dict,algorithms)
    capsys.readouterr()
    args=["inspect",str(path),"--crypto-inventory","--transport-profile",HYBRID_TRANSPORT_PROFILE,*trust]
    assert main(args)==0
    first=capsys.readouterr().out; report=json.loads(first)
    assert report["manifest_authorization"]=="verified"
    assert [s["algorithm"] for s in report["signatures"]]==list(algorithms)
    assert all(s["status"]=="verified" for s in report["signatures"])
    assert main(args)==0 and capsys.readouterr().out==first
    signed=json.loads(path.read_text())
    for sig in signed["signatures"]:
        for key in ["key_id","signer","signature_value","classical_signature","pq_signature"]:
            if sig.get(key): assert sig[key] not in first
    changed=dict(signed);changed["weights_hash"]="sha256:"+"ab"*32
    path.write_text(json.dumps(changed))
    assert main(args)==1
    invalid=json.loads(capsys.readouterr().out)
    assert invalid["manifest_authorization"]=="invalid"
    assert all(s["status"]=="invalid" for s in invalid["signatures"])

def test_unknown_config_and_misused_options(tmp_path,example_dict,capsys):
    path=tmp_path/"manifest.json";path.write_text(json.dumps(example_dict))
    assert main(["inspect",str(path),"--crypto-inventory","--transport-profile","no-such-profile"])==1
    assert json.loads(capsys.readouterr().out)["key_transport"]["status"]=="unsupported"
    assert main(["inspect",str(path),"--transport-profile","x25519"])==1
    assert "require --crypto-inventory" in capsys.readouterr().err
    assert main(["inspect",str(path)])==0
    assert "weights_hash" in capsys.readouterr().out

def test_non_string_transport_refused(example_manifest):
    with pytest.raises(ValueError,match="string"):
        crypto_inventory(example_manifest,transport_profile={})


def test_hybrid_inventory_names_the_actual_kdf(example_manifest):
    report = crypto_inventory(example_manifest, transport_profile=HYBRID_TRANSPORT_PROFILE)
    assert report["key_transport"]["algorithms"] == [
        "ML-KEM-768", "X25519", "one-step SHA3-256 KDF", "AES-256-GCM"]
    report["key_transport"]["algorithms"].clear()
    assert len(crypto_inventory(example_manifest, transport_profile=HYBRID_TRANSPORT_PROFILE)
               ["key_transport"]["algorithms"]) == 4
