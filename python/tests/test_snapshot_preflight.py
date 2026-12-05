import json

import pytest

from wcm.artifact_digest import artifact_digest
from wcm.cli import main
from wcm.snapshot_preflight import SnapshotPreflightError, preflight_safetensors


def snapshot(path, names=None):
    (path / "model.safetensors.index.json").write_text(json.dumps({
        "weight_map": names or {"a": "one.safetensors", "b": "one.safetensors"}
    }))
    (path / "one.safetensors").write_bytes(b"synthetic shard, not a model")


def test_complete_repeated_shard_and_cli(tmp_path, capsys):
    snapshot(tmp_path)
    result = preflight_safetensors(tmp_path)
    assert result.shards == ("one.safetensors",)
    assert result.tensor_count == 2
    assert artifact_digest(tmp_path) == artifact_digest(tmp_path, preflight_safetensors=True)
    assert main(["digest-artifact", str(tmp_path), "--preflight-safetensors", "--json"]) == 0
    assert "weights_hash" in capsys.readouterr().out


@pytest.mark.parametrize("name", ["absent.safetensors", "../outside", "/absolute", "C:/escape", "a\\b"])
def test_bad_reference(tmp_path, name):
    snapshot(tmp_path, {"a": name})
    with pytest.raises(SnapshotPreflightError):
        preflight_safetensors(tmp_path)


def test_pointer_and_default_compatibility(tmp_path):
    snapshot(tmp_path)
    (tmp_path / "one.safetensors").write_bytes(b"version https://git-lfs.github.com/spec/v1\n")
    assert artifact_digest(tmp_path)
    with pytest.raises(SnapshotPreflightError, match="one.safetensors"):
        artifact_digest(tmp_path, preflight_safetensors=True)


def test_ambiguous_and_malformed_index(tmp_path):
    snapshot(tmp_path)
    other = tmp_path / "other.safetensors.index.json"
    other.write_text('{"weight_map":{"a":"one.safetensors","a":"one.safetensors"}}')
    with pytest.raises(SnapshotPreflightError, match="select exactly one"):
        preflight_safetensors(tmp_path)
    assert preflight_safetensors(tmp_path, index="model.safetensors.index.json")
    with pytest.raises(SnapshotPreflightError, match="duplicate"):
        preflight_safetensors(tmp_path, index=other.name)


@pytest.mark.parametrize("text", ["[]", "{}", '{"weight_map":{}}', '{"weight_map":{"a":2}}', "{"])
def test_malformed(tmp_path, text):
    (tmp_path / "model.safetensors.index.json").write_text(text)
    with pytest.raises(SnapshotPreflightError):
        preflight_safetensors(tmp_path)
