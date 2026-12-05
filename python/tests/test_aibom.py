import hashlib
import json
from pathlib import Path
import pytest
from wcm.aibom import FilePin, InventoryPin, reconcile_aibom


def fixture(tmp_path):
    artifact = tmp_path / "artifact"
    artifact.mkdir()
    files = {"config.json":b'{"synthetic":true}', "model.py":b'raise RuntimeError("must never execute")'}
    pins = []
    components = []
    for name, data in files.items():
        (artifact / name).write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        pins.append(FilePin(path=name, bom_ref="file:"+name, sha256="sha256:"+digest))
        components.append({"type":"file", "name":name, "bom-ref":"file:"+name,
                           "hashes":[{"alg":"SHA-256","content":digest}]})
    doc = {"bomFormat":"CycloneDX", "specVersion":"1.6", "components":components,
           "externalReferences":[{"type":"website","url":"https://example.invalid/not-fetched"}]}
    bom = tmp_path / "bom.json"
    bom.write_text(json.dumps(doc))
    return artifact, bom, InventoryPin(scope="approved release 1", files=pins), doc


def test_exact_inventory_and_order_offline(tmp_path, monkeypatch):
    import socket, subprocess
    monkeypatch.setattr(socket, "socket", lambda *a, **k: pytest.fail("network attempted"))
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: pytest.fail("producer execution attempted"))
    artifact, bom, pin, doc = fixture(tmp_path)
    result = reconcile_aibom(bom, artifact, approved=pin)
    assert result.status == "matched" and result.matched_files == ("config.json", "model.py")
    doc["components"].reverse()
    bom.write_text(json.dumps(doc))
    assert reconcile_aibom(bom, artifact, approved=pin) == result


@pytest.mark.parametrize("change", ["pointer", "missing", "substitute", "different-pin", "extra"])
def test_mismatch(tmp_path, change):
    artifact, bom, pin, doc = fixture(tmp_path)
    path = artifact / "model.py"
    if change == "pointer": path.write_bytes(b"version https://git-lfs.github.com/spec/v1\n")
    if change == "missing": path.unlink()
    if change == "substitute": path.write_bytes(b"other release")
    if change == "different-pin":
        pin.files[0] = pin.files[0].model_copy(update={"sha256":"sha256:"+"0"*64})
    if change == "extra": (artifact / "extra").write_bytes(b"unapproved")
    result = reconcile_aibom(bom, artifact, approved=pin)
    assert result.status == "mismatch" and result.reasons


def test_pinned_owasp_metadata_only(tmp_path):
    artifact, _, pin, _ = fixture(tmp_path)
    sample = Path(__file__).parent / "fixtures/aibom/owasp-metadata-only.json"
    assert reconcile_aibom(sample, artifact, approved=pin).status == "insufficient"


@pytest.mark.parametrize("change", ["duplicate-path", "duplicate-ref", "unsafe", "algorithm", "ambiguous-hash", "nested"])
def test_malformed_rejected(tmp_path, change):
    artifact, bom, pin, doc = fixture(tmp_path)
    if change == "duplicate-path": doc["components"][1]["name"] = doc["components"][0]["name"]
    if change == "duplicate-ref": doc["components"][1]["bom-ref"] = doc["components"][0]["bom-ref"]
    if change == "unsafe": doc["components"][0]["name"] = "../escape"
    if change == "algorithm": doc["components"][0]["hashes"][0]["alg"] = "MD5"
    if change == "ambiguous-hash": doc["components"][0]["hashes"] *= 2
    if change == "nested": doc["components"][0]["components"] = []
    bom.write_text(json.dumps(doc))
    with pytest.raises(ValueError): reconcile_aibom(bom, artifact, approved=pin)


def test_metadata_projection_is_pinned():
    sample = Path(__file__).parent / "fixtures/aibom/owasp-metadata-only.json"
    raw = sample.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == "79f2b83734d454cb8e5962a68e90e14a7cd51733fd64192cbb1a451ba539102f"
    document = json.loads(raw)
    assert "serialNumber" not in document
    assert document["bomFormat"] == "CycloneDX" and document["specVersion"] == "1.6"
    assert document["components"][0]["type"] == "machine-learning-model"
    assert "modelCard" in document["components"][0]
    assert all(component["type"] != "file" for component in document["components"])
