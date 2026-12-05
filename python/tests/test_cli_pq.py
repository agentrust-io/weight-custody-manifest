"""Operator flows using existing native signature profiles and explicit trust."""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat

import pytest

from wcm import _cli_keys
from wcm.cli import main

ALGORITHMS = _cli_keys.ALGORITHMS


def key(tmp_path, name, algorithm):
    path = tmp_path / name
    assert main(["keygen", "--algorithm", algorithm, "--out", str(path)]) == 0
    return path


def sign_pair(tmp_path, example_dict, algorithms=("ML-DSA-65", "ML-DSA-65")):
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(example_dict), encoding="utf-8")
    keys = []
    for role, identity, algorithm in zip(
        ("builder", "custodian"),
        (example_dict["builder"]["identity"], example_dict["custody"]["custodian"]), algorithms,
    ):
        secret = key(tmp_path, role, algorithm)
        assert main(["sign", str(path), "--role", role, "--signer", identity,
                     "--key-file", str(secret), "--algorithm", algorithm, "--out", str(path)]) == 0
        keys.extend(["--trust-key", role, identity, str(secret) + ".pub"])
    return path, keys


@pytest.mark.parametrize("algorithms", [(a, a) for a in ALGORITHMS] + [
    ("Ed25519", "ML-DSA-65"), ("hybrid-Ed25519-ML-DSA-65", "ML-DSA-65"),
])
def test_cli_profiles_with_explicit_role_trust(tmp_path, example_dict, capsys, algorithms):
    path, trust = sign_pair(tmp_path, example_dict, algorithms)
    capsys.readouterr()
    assert main(["verify", str(path), *trust]) == 0
    assert json.loads(capsys.readouterr().out)["ok"]
    signed = json.loads(path.read_text())
    assert [s["algorithm"] for s in signed["signatures"]] == list(algorithms)


@pytest.mark.parametrize("change", ["classical", "pq", "missing-classical", "missing-pq", "manifest", "signer", "role"])
def test_dual_refuses_each_component_or_binding_change(tmp_path, example_dict, capsys, change):
    path, trust = sign_pair(tmp_path, example_dict, (ALGORITHMS[2], ALGORITHMS[2]))
    doc = json.loads(path.read_text()); sig = doc["signatures"][0]
    if change in ("classical", "pq"):
        field = change + "_signature"
        sig[field] = ("B" if sig[field][0] != "B" else "C") + sig[field][1:]
    elif change.startswith("missing-"):
        sig.pop(change.removeprefix("missing-") + "_signature")
    elif change == "manifest":
        doc["weights_hash"] = "sha256:" + "ab" * 32
    else:
        sig[change] = "additional" if change == "role" else "different-builder"
    path.write_text(json.dumps(doc), encoding="utf-8")
    capsys.readouterr()
    assert main(["verify", str(path), *trust]) == 1
    assert not json.loads(capsys.readouterr().out)["ok"]


@pytest.mark.parametrize("fault", ["foreign-key", "wrong-identity", "wrong-role", "missing-holder", "same-key"])
def test_trust_is_supplied_per_role_and_identity(tmp_path, example_dict, capsys, fault):
    path, trust = sign_pair(tmp_path, example_dict)
    if fault == "foreign-key":
        other = key(tmp_path, "stranger", ALGORITHMS[1]); trust[3] = str(other) + ".pub"
    elif fault == "wrong-identity": trust[2] = "different-builder"
    elif fault == "wrong-role": trust[1] = "custodian"
    elif fault == "missing-holder": trust = trust[:4]
    else: trust[7] = trust[3]
    capsys.readouterr()
    assert main(["verify", str(path), *trust]) == 1
    assert not json.loads(capsys.readouterr().out)["ok"]


@pytest.mark.parametrize("fault", ["private-in-public", "missing-component", "wrong-key-id", "wrong-kind", "extra-member", "wrong-type", "duplicate-member", "unsupported-format"])
def test_public_key_files_fail_closed(tmp_path, example_dict, capsys, fault):
    path, trust = sign_pair(tmp_path, example_dict, (ALGORITHMS[2], ALGORITHMS[2]))
    pub = Path(trust[3]); obj = json.loads(pub.read_text())
    if fault == "private-in-public": obj = json.loads((tmp_path / "builder").read_text())
    elif fault == "missing-component": obj.pop("ml_dsa65_public_key_b64url")
    elif fault == "wrong-key-id": obj["key_id"] = "00" * 32
    elif fault == "wrong-kind": obj["kind"] = "private"
    elif fault == "extra-member": obj["other"] = "ignored?"
    elif fault == "wrong-type": obj["algorithm"] = []
    elif fault == "unsupported-format": obj["format"] = "future/v2"
    text = json.dumps(obj)
    if fault == "duplicate-member": text = text[:-1] + ',"algorithm":"Ed25519"}'
    pub.write_text(text, encoding="utf-8")
    capsys.readouterr()
    assert main(["verify", str(path), *trust]) == 1
    output = capsys.readouterr()
    assert output.out == "" and "invalid trusted public key" in output.err
    assert "Traceback" not in output.err


def test_typed_public_keys_require_explicit_trust_and_cannot_mix_flat(tmp_path, example_dict, capsys):
    path, trust = sign_pair(tmp_path, example_dict)
    capsys.readouterr()
    assert main(["verify", str(path), "--key-file", trust[3], "--key-file", trust[7]]) == 1
    assert capsys.readouterr().out == ""
    with pytest.raises(SystemExit) as exc:
        main(["verify", str(path), "--key-file", trust[3], *trust])
    assert exc.value.code == 2


@pytest.mark.parametrize("fault", ["algorithm-mismatch", "missing-component", "key-id", "public-file", "extra", "garbage", "duplicate", "oversize", "raw-pq"])
def test_private_key_errors_do_not_echo_secrets(tmp_path, example_dict, capsys, fault):
    secret = key(tmp_path, "key", ALGORITHMS[2])
    content = secret.read_text(); obj = json.loads(content)
    sentinel = obj["ml_dsa65_seed_b64url"]
    algorithm = ALGORITHMS[2]
    if fault == "algorithm-mismatch": algorithm = ALGORITHMS[1]
    elif fault == "missing-component": obj.pop("ml_dsa65_seed_b64url")
    elif fault == "key-id": obj["key_id"] = "ff" * 32
    elif fault == "public-file": obj = json.loads(Path(str(secret) + ".pub").read_text())
    elif fault == "extra": obj["extra"] = sentinel
    if fault == "garbage": content = "garbage"
    elif fault == "duplicate": content = content[:-1] + ',"kind":"private"}'
    elif fault == "oversize": content = "A" * 32769
    elif fault == "raw-pq": content = sentinel
    else: content = json.dumps(obj)
    secret.write_text(content, encoding="utf-8")
    path = tmp_path / "manifest.json"; path.write_text(json.dumps(example_dict), encoding="utf-8")
    before = path.read_bytes(); output_file = tmp_path / "signed.json"
    capsys.readouterr()
    assert main(["sign", str(path), "--role", "builder", "--signer", "example-builder",
                 "--algorithm", algorithm, "--key-file", str(secret), "--out", str(output_file)]) == 1
    output = capsys.readouterr()
    assert output.out == "" and sentinel not in output.err and "Traceback" not in output.err
    assert path.read_bytes() == before and not output_file.exists()


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_keygen_does_not_overwrite_either_existing_file(tmp_path, algorithm):
    for suffix in ("", ".pub"):
        prefix = tmp_path / ("key" + str(len(suffix)))
        existing = Path(str(prefix) + suffix); existing.write_text("keep", encoding="utf-8")
        assert main(["keygen", "--algorithm", algorithm, "--out", str(prefix)]) == 1
        assert existing.read_text() == "keep"
        other = prefix if suffix else Path(str(prefix) + ".pub")
        assert not other.exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode test; Windows uses directory ACLs")
@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_secret_file_is_owner_only_even_with_permissive_umask(tmp_path, algorithm):
    old = os.umask(0)
    try: secret = key(tmp_path, "key", algorithm)
    finally: os.umask(old)
    assert stat.S_IMODE(secret.stat().st_mode) == 0o600


@pytest.mark.parametrize("algorithm", ALGORITHMS[1:])
def test_provider_unavailable_is_actionable_without_fallback(tmp_path, capsys, monkeypatch, algorithm):
    def unavailable(): raise RuntimeError("native backend absent")
    monkeypatch.setattr(_cli_keys, "generate_ml_dsa65" if algorithm == ALGORITHMS[1] else "generate_hybrid", unavailable)
    assert main(["keygen", "--algorithm", algorithm, "--out", str(tmp_path / "key")]) == 1
    output = capsys.readouterr()
    assert "unavailable" in output.err and "ML-DSA" in output.err
    assert output.out == "" and not (tmp_path / "key").exists()


def test_native_backend_unavailable_on_verification(tmp_path, example_dict, capsys, monkeypatch):
    path, trust = sign_pair(tmp_path, example_dict)
    from wcm import _signing
    def unavailable(): raise RuntimeError("native backend absent")
    monkeypatch.setattr(_signing, "_mldsa_module", unavailable)
    capsys.readouterr()
    assert main(["verify", str(path), *trust]) == 1
    output = capsys.readouterr()
    assert output.out == "" and "unavailable" in output.err


def test_pq_keygen_stdout_is_typed_and_default_is_unchanged(capsys):
    for algorithm in ALGORITHMS[1:]:
        assert main(["keygen", "--algorithm", algorithm]) == 0
        obj = json.loads(capsys.readouterr().out)
        assert obj["private"]["kind"] == "private"
        assert obj["public"]["kind"] == "public"
        assert obj["private"]["algorithm"] == algorithm
        assert obj["private"]["key_id"] == obj["public"]["key_id"] == obj["key_id"]


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX symlink support")
@pytest.mark.parametrize("suffix", ["", ".pub"])
def test_keygen_refuses_link_destinations(tmp_path, suffix):
    victim = tmp_path / "existing"; victim.write_text("keep", encoding="utf-8")
    prefix = tmp_path / "key"
    Path(str(prefix) + suffix).symlink_to(victim)
    assert main(["keygen", "--algorithm", ALGORITHMS[2], "--out", str(prefix)]) == 1
    assert victim.read_text() == "keep"


def test_keygen_output_error_never_emits_secret(tmp_path, capsys, monkeypatch):
    real_open = _cli_keys.os.open
    def cannot_create_public(path, flags, mode=0o777):
        if str(path).endswith(".pub"):
            raise PermissionError("public destination unavailable")
        return real_open(path, flags, mode)
    monkeypatch.setattr(_cli_keys.os, "open", cannot_create_public)
    assert main(["keygen", "--algorithm", ALGORITHMS[2], "--out", str(tmp_path / "key")]) == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert (tmp_path / "key").read_bytes() == b""


def test_sign_algorithm_is_inferred_only_from_typed_key(tmp_path, example_dict, capsys):
    secret = key(tmp_path, "key", ALGORITHMS[1])
    path = tmp_path / "manifest.json"; path.write_text(json.dumps(example_dict), encoding="utf-8")
    capsys.readouterr()
    assert main(["sign", str(path), "--role", "builder", "--signer", "example-builder",
                 "--key-file", str(secret)]) == 0
    assert json.loads(capsys.readouterr().out)["signatures"][0]["algorithm"] == ALGORITHMS[1]
