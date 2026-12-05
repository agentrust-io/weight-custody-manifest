"""The offline artifact CLI reports the same named recipe as the SDK."""
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from wcm.artifact_digest import RECIPE_ID, artifact_digest
from wcm.cli import main
from wcm.conformance import vectors_dir


def test_single_file_text(tmp_path, capsys):
    model = tmp_path / "model.bin"
    model.write_bytes(b"example weights")
    assert main(["digest-artifact", str(model)]) == 0
    assert capsys.readouterr().out.strip() == f"{RECIPE_ID} {artifact_digest(model)}"


def test_directory_json_and_changed_asset(tmp_path, capsys):
    (tmp_path / "shard-a").write_bytes(b"a")
    (tmp_path / "shard-b").write_bytes(b"b")
    config = tmp_path / "config.json"
    config.write_bytes(b"{}")
    original = artifact_digest(tmp_path)
    assert main(["digest-artifact", str(tmp_path), "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == {"recipe": RECIPE_ID, "weights_hash": original}
    config.write_bytes(b'{"context":8}')
    assert main(["digest-artifact", str(tmp_path), "--json"]) == 0
    changed = json.loads(capsys.readouterr().out)["weights_hash"]
    assert changed == artifact_digest(tmp_path)
    assert changed != original


@pytest.mark.parametrize("exists", [True, False])
def test_empty_or_missing_input_has_no_digest(tmp_path, capsys, exists):
    path = tmp_path if exists else tmp_path / "missing"
    assert main(["digest-artifact", str(path), "--json"]) != 0
    output = capsys.readouterr()
    assert output.out == ""
    assert str(path) in output.err


VECTORS = json.loads(
    (vectors_dir().parent / "profiles/artifact-digest-v1/vectors.json").read_text(encoding="utf-8")
)


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda case: case["id"])
def test_cli_portable_vectors(tmp_path, capsys, case):
    for entry in case["files"]:
        path = tmp_path / entry["path"]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(bytes.fromhex(entry["content_hex"]))
    exit_code = main(["digest-artifact", str(tmp_path), "--json"])
    output = capsys.readouterr()
    if "error" in case["expect"]:
        assert exit_code == 1
        assert output.out == ""
        assert "contains no files" in output.err
    else:
        assert exit_code == 0
        assert output.err == ""
        assert json.loads(output.out) == {
            "recipe": VECTORS["recipe"], "weights_hash": case["expect"]["digest"]
        }


@pytest.mark.parametrize("kind", ["root-file", "root-directory", "nested-file", "nested-directory", "dangling-root"])
@pytest.mark.parametrize("json_output", [False, True])
def test_symlink_has_no_success_output(tmp_path, capsys, kind, json_output):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "weights.bin").write_bytes(b"outside weights")
    model = tmp_path / "model"
    model.mkdir()
    (model / "weights.bin").write_bytes(b"approved bytes")
    directory = kind.endswith("directory")
    target = outside if directory else outside / "weights.bin"
    if kind == "dangling-root":
        target = outside / "absent.bin"
    link = (model / "linked") if kind.startswith("nested") else (tmp_path / "root-link")
    try:
        link.symlink_to(target, target_is_directory=directory)
    except OSError as exc:
        if sys.platform == "win32" and getattr(exc, "winerror", None) == 1314:
            pytest.skip("Windows symlink creation needs privilege or Developer Mode")
        raise
    artifact = model if kind.startswith("nested") else link
    arguments = ["digest-artifact", str(artifact)] + (["--json"] if json_output else [])
    assert main(arguments) == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert "symbolic link" in output.err


@pytest.mark.parametrize("json_output", [False, True])
def test_read_failure_has_no_success_output(tmp_path, capsys, monkeypatch, json_output):
    def unreadable(_path):
        raise PermissionError("read denied")
    monkeypatch.setattr("wcm.cli.artifact_digest", unreadable)
    arguments = ["digest-artifact", str(tmp_path)] + (["--json"] if json_output else [])
    assert main(arguments) == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert "read denied" in output.err


def test_cli_needs_neither_optional_model_signing_nor_network(tmp_path):
    model = tmp_path / "weights.bin"
    model.write_bytes(b"local model bytes")
    # Start before importing WCM: accidentally introducing an optional import
    # or a network operation must fail even when the test environment has OMS.
    program = r"""
import importlib.abc
import socket
import sys
class RefuseOptional(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == "model_signing" or fullname.startswith("model_signing."):
            raise AssertionError("optional model_signing imported by digest CLI")
def no_network(*args, **kwargs):
    raise AssertionError("network operation attempted by digest CLI")
sys.meta_path.insert(0, RefuseOptional())
socket.create_connection = no_network
socket.getaddrinfo = no_network
socket.socket.connect = no_network
socket.socket.connect_ex = no_network
from wcm.cli import main
raise SystemExit(main(["digest-artifact", sys.argv[1], "--json"]))
"""
    env = os.environ.copy()
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    result = subprocess.run(
        [sys.executable, "-B", "-c", program, str(model)],
        capture_output=True, text=True, timeout=30, env=env, cwd=tmp_path,
    )
    assert result.returncode == 0, result.stderr
    assert result.stderr == ""
    assert json.loads(result.stdout) == {
        "recipe": RECIPE_ID, "weights_hash": artifact_digest(model)
    }
