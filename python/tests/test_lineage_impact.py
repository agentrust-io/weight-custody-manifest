import copy
import json
from dataclasses import asdict
import pytest
from wcm import WeightCustodyManifest, Ed25519Signer, generate_ed25519
from wcm._signing import _b64url_encode
from wcm.cli import main
from wcm.lineage_bundle import SignerPin
from wcm.lineage_impact import lineage_impact

HASHES = ["sha256:" + str(i) * 64 for i in range(6)]


def fixture(example_dict, parents=(None, 0, 0, 1, None)):
    b, c = generate_ed25519(), generate_ed25519()
    documents = {}
    for i, parent in enumerate(parents):
        d = copy.deepcopy(example_dict)
        d["weights_hash"] = HASHES[i]
        d["release_terms"]["derivatives"] = "unrestricted"
        if parent is not None: d["derived_from"] = HASHES[parent]
        m = WeightCustodyManifest.model_validate(d)
        m = m.with_signatures([
            Ed25519Signer(b).sign(m.unsigned_dict(), role="builder", signer=m.builder.identity),
            Ed25519Signer(c).sign(m.unsigned_dict(), role="custodian", signer=m.custody.custodian)])
        documents[f"{i}.json"] = m.model_dump(mode="json", exclude_none=True)
    pins = [SignerPin(role="builder", signer=m.builder.identity, public_key=_b64url_encode(b.public_bytes)),
            SignerPin(role="custodian", signer=m.custody.custodian, public_key=_b64url_encode(c.public_bytes))]
    return documents, pins


def impact(documents, pins):
    return lineage_impact(documents, affected=HASHES[0], signers=pins, scope="test inventory")


def test_branching_and_order(example_dict):
    docs, pins = fixture(example_dict)
    result = impact(docs, pins)
    assert result.complete
    assert [r.weights_hash for r in result.descendants] == HASHES[1:4]
    assert [r.distance for r in result.descendants] == [1, 1, 2]
    assert result == impact(dict(reversed(list(docs.items()))), pins)


def test_missing_intermediate(example_dict):
    docs, pins = fixture(example_dict)
    del docs["1.json"]
    result = impact(docs, pins)
    assert not result.complete and result.unresolved
    assert [r.weights_hash for r in result.descendants] == [HASHES[2]]


def test_untrusted_child_separate(example_dict):
    docs, pins = fixture(example_dict)
    docs["2.json"]["signatures"][0]["signature_value"] = "AA"
    result = impact(docs, pins)
    assert not result.complete and "unverifiable" in result.untrusted[0]
    assert HASHES[2] not in [r.weights_hash for r in result.descendants]


def test_conflicting_identity(example_dict):
    docs, pins = fixture(example_dict)
    docs["duplicate.json"] = copy.deepcopy(docs["1.json"])
    docs["duplicate.json"]["derived_from"] = HASHES[4]
    with pytest.raises(ValueError, match="conflicting"):
        impact(docs, pins)


def test_cycle_refused(example_dict):
    docs, pins = fixture(example_dict, parents=(1, 0))
    with pytest.raises(ValueError, match="cyclic"):
        impact(docs, pins)


def test_read_only_offline_cli(example_dict, tmp_path, monkeypatch, capsys):
    import socket
    monkeypatch.setattr(socket, "socket", lambda *a, **k: pytest.fail("network attempted"))
    docs, pins = fixture(example_dict)
    directory = tmp_path / "inventory"
    directory.mkdir()
    for name, document in docs.items():
        path = directory / name
        path.write_text(json.dumps(document))
        path.chmod(0o444)
    trust = tmp_path / "trust.json"
    trust.write_text(json.dumps([p.model_dump() for p in pins]))
    before = {p.name:p.read_bytes() for p in directory.iterdir()}
    try:
        assert main(["lineage-impact", str(directory), "--trust", str(trust),
                     "--affected", HASHES[0], "--scope", "test inventory"]) == 0
        report = json.loads(capsys.readouterr().out)
        assert len(report["descendants"]) == 3
        assert before == {p.name:p.read_bytes() for p in directory.iterdir()}
    finally:
        for path in directory.iterdir(): path.chmod(0o666)


@pytest.mark.parametrize("affected", ["model-name", "sha256:" + "a" * 63, "sha256:" + "a" * 64 + "\n", True])
def test_malformed_affected_identity(example_dict, affected):
    docs, pins = fixture(example_dict)
    with pytest.raises(ValueError):
        lineage_impact(docs, affected=affected, signers=pins, scope="test inventory")
