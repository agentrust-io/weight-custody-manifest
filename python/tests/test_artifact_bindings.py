"""Real EC model-signing signatures over tiny local model directories."""
from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path

import pytest

from wcm import Ed25519Signer, VerificationContext, WeightCustodyManifest, generate_ed25519
from wcm.aibom import FilePin, InventoryPin
from wcm.artifact_digest import RECIPE_ID, artifact_digest
from wcm.artifact_bindings import ArtifactSource, BindingLimits, verify_artifact_bindings
from wcm import artifact_bindings as binding
from wcm.provenance import model_signing_digest, verify_provenance


@pytest.fixture
def case(tmp_path, example_dict):
    ms = pytest.importorskip("model_signing")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    model = tmp_path / "downloaded-model"
    model.mkdir()
    (model / "weights.bin").write_bytes(b"known model weights")
    (model / "tokenizer.json").write_bytes(b'{"eos": 4}')
    key = ec.generate_private_key(ec.SECP256R1())
    private, public = tmp_path / "publisher.pem", tmp_path / "publisher.pub"
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    signature = tmp_path / "model.sig"
    ms.signing.Config().use_elliptic_key_signer(private_key=private).sign(model, signature)
    pin = InventoryPin(scope="weights-and-tokenizer", files=[
        FilePin(path=p.name, bom_ref="file:" + p.name, sha256="sha256:" + hashlib.sha256(p.read_bytes()).hexdigest())
        for p in sorted(model.iterdir())
    ])
    bom = tmp_path / "model.bom.json"
    bom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "file", "name": m.path, "bom-ref": m.bom_ref, "hashes": [{"alg": "SHA-256", "content": m.sha256[7:]}]}
        for m in pin.files
    ]}), encoding="utf-8")
    builder, custodian = generate_ed25519(), generate_ed25519()
    context = VerificationContext()
    context.add_key(builder.public_bytes)
    context.add_key(custodian.public_bytes)

    def manifest(weights=None, provenance=None):
        doc = copy.deepcopy(example_dict)
        doc["weights_hash"] = weights or str(artifact_digest(model))
        doc["provenance"] = {"model_signing": {"signed_digest": provenance or model_signing_digest(model)}}
        m = WeightCustodyManifest.model_validate(doc)
        return m.with_signatures([
            Ed25519Signer(builder).sign(m.unsigned_dict(), role="builder", signer="builder"),
            Ed25519Signer(custodian).sign(m.unsigned_dict(), role="custodian", signer="custodian"),
        ])

    current = manifest()

    def check(**changes):
        arguments = dict(manifest=current, artifact_path=model, bom_path=bom, context=context,
                         approved=pin, signature_path=signature, public_key=public,
                         source=ArtifactSource("revision-A"), expected_revision="revision-A")
        arguments.update(changes)
        return verify_artifact_bindings(**arguments)

    return dict(check=check, model=model, pin=pin, bom=bom, public=public, private=private,
                signature=signature, ms=ms, manifest=manifest, current=current, context=context)


def test_real_signatures_link_distinct_digests_and_exact_file_scope(case):
    result = case["check"]()
    assert result.verified, result
    assert result.files == ("tokenizer.json", "weights.bin")
    assert result.revision_assurance == "caller-assertion-only"
    observations = {o.subject: o for o in result.observations}
    assert set(observations) == {"bom-document", "approved-inventory", "model-file-set", "model-signing-resources"}
    assert observations["model-file-set"].recipe == RECIPE_ID
    assert observations["model-file-set"].value == str(case["current"].weights_hash)
    assert observations["model-signing-resources"].value == model_signing_digest(case["model"])
    assert observations["model-file-set"].value != observations["model-signing-resources"].value


def test_publisher_resource_subset_is_not_whole_snapshot_proof(case):
    # A genuine signature intentionally excludes the tokenizer. The existing
    # provenance function verifies it, but that cannot prove this full scope.
    hashing = case["ms"].hashing.Config().set_ignored_paths(paths=["tokenizer.json"])
    case["ms"].signing.Config().set_hashing_config(hashing).use_elliptic_key_signer(
        private_key=case["private"]
    ).sign(case["model"], case["signature"])
    prior = verify_provenance(case["current"], case["model"], case["signature"], public_key=case["public"])
    assert prior.verified, prior
    result = case["check"]()
    assert not result.verified and result.status == "scope-mismatch"
    assert not result.observations


def test_publisher_default_gitignore_exclusion_is_not_inferred_to_match(case):
    path = case["model"] / ".gitignore"
    path.write_bytes(b"local-cache/")
    pin = case["pin"].model_copy(deep=True)
    pin.files.append(FilePin(path=path.name, bom_ref="file:gitignore", sha256="sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()))
    doc = json.loads(case["bom"].read_text())
    doc["components"].append({"type": "file", "name": path.name, "bom-ref": "file:gitignore", "hashes": [{"alg": "SHA-256", "content": pin.files[-1].sha256[7:]}]})
    case["bom"].write_text(json.dumps(doc))
    result = case["check"](approved=pin, manifest=case["manifest"]())
    assert result.status == "scope-mismatch"


def test_clean_publisher_signature_does_not_replace_holder_authorization(case):
    assert case["check"](context=VerificationContext()).status == "authorization-failed"


@pytest.mark.parametrize("changes,code", [
    ({"recipe": "git-blob-sha1"}, "unsupported-recipe"),
    ({"source": ArtifactSource("revision-A", "remote-reported-hash")}, "unsupported-source"),
    ({"source": ArtifactSource("revision-OLD")}, "revision-mismatch"),
    ({"source": ArtifactSource("")}, "revision-mismatch"),
    ({"expected_revision": ""}, "revision-mismatch"),
])
def test_unsupported_recipe_origin_and_revision_are_not_verified(case, changes, code):
    assert case["check"](**changes).status == code


def test_tokenizer_only_change_refuses_original_approval(case):
    (case["model"] / "tokenizer.json").write_bytes(b'{"eos": 5}')
    assert case["check"]().status == "artifact-mismatch"


def test_weights_only_scope_cannot_silently_include_tokenizer(case):
    pin = case["pin"].model_copy(deep=True)
    pin.scope = "weights-only"
    pin.files = [p for p in pin.files if p.path == "weights.bin"]
    assert case["check"](approved=pin).status == "scope-mismatch"


def test_same_model_name_with_unapproved_file_is_not_same_scope(case):
    (case["model"] / "chat_template.txt").write_bytes(b"new template")
    assert case["check"]().status == "scope-mismatch"


def test_git_object_hash_cannot_substitute_for_raw_file_hash(case):
    pin = case["pin"].model_copy(deep=True)
    contents = (case["model"] / pin.files[0].path).read_bytes()
    pin.files[0].sha256 = "sha256:" + hashlib.sha256(b"blob " + str(len(contents)).encode() + b"\0" + contents).hexdigest()
    assert case["check"](approved=pin).status == "artifact-mismatch"


def test_independently_signed_wrong_wcm_digest_refused(case):
    assert case["check"](manifest=case["manifest"](weights="sha256:" + "0" * 64)).status == "artifact-mismatch"


def test_bom_inventory_difference_is_a_separate_failure(case):
    doc = json.loads(case["bom"].read_text())
    doc["components"][0]["hashes"][0]["content"] = "0" * 64
    case["bom"].write_text(json.dumps(doc))
    assert case["check"]().status == "aibom-mismatch"


def test_foreign_publisher_key_refuses(case, tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    foreign = tmp_path / "foreign.pub"
    foreign.write_bytes(ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    assert case["check"](public_key=foreign).status == "provenance-failed"


def test_invalid_signed_digest_refuses(case):
    assert case["check"](manifest=case["manifest"](provenance="sha256:" + "a" * 64)).status == "provenance-failed"


def test_source_change_between_passes_refuses(case, monkeypatch):
    original = binding.verify_provenance
    def changed(*args, **kwargs):
        result = original(*args, **kwargs)
        (case["model"] / "weights.bin").write_bytes(b"new version")
        return result
    monkeypatch.setattr(binding, "verify_provenance", changed)
    assert case["check"]().status == "snapshot-changed"


def test_snapshot_change_between_passes_refuses(case, monkeypatch):
    original = binding.verify_provenance
    def changed(manifest, model, *args, **kwargs):
        result = original(manifest, model, *args, **kwargs)
        (model / "tokenizer.json").write_bytes(b"changed")
        return result
    monkeypatch.setattr(binding, "verify_provenance", changed)
    assert case["check"]().status in {"snapshot-changed", "provenance-failed"}


def test_source_change_during_copy_refuses(case, monkeypatch):
    original = binding._copy_file
    def changed(source, target, expected):
        result = original(source, target, expected)
        source.write_bytes(b"changed during capture")
        return result
    monkeypatch.setattr(binding, "_copy_file", changed)
    assert case["check"]().status == "snapshot-changed"


@pytest.mark.parametrize("limits", [BindingLimits(files=1), BindingLimits(entries=1), BindingLimits(artifact_bytes=1)])
def test_snapshot_budget_refuses_before_any_copy(case, monkeypatch, limits):
    def no_copy(*args):
        pytest.fail("copy ran after a known exhausted resource budget")
    monkeypatch.setattr(binding, "_copy_file", no_copy)
    assert case["check"](limits=limits).status == "resource-limit"


def test_sidecar_byte_budget_refuses(case):
    assert case["check"](limits=BindingLimits(sidecar_bytes=1)).status == "invalid-evidence"


def test_missing_optional_dependency_is_not_a_pass(case, monkeypatch):
    def unavailable(*args, **kwargs):
        raise ImportError("dependency unavailable")
    monkeypatch.setattr(binding, "verify_provenance", unavailable)
    assert case["check"]().status == "dependency-unavailable"


@pytest.mark.parametrize("alteration", ["predicate", "algorithm", "duplicate-resource", "base64", "duplicate-key"])
def test_unsupported_or_ambiguous_signature_metadata_refuses(case, alteration):
    bundle = json.loads(case["signature"].read_text())
    statement = json.loads(base64.b64decode(bundle["dsseEnvelope"]["payload"]))
    if alteration == "predicate":
        statement["predicateType"] = "unknown/v9"
    elif alteration == "algorithm":
        statement["predicate"]["serialization"]["hash_type"] = "sha1"
    elif alteration == "duplicate-resource":
        statement["predicate"]["resources"].append(statement["predicate"]["resources"][0])
    bundle["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(statement).encode()).decode()
    if alteration == "base64":
        bundle["dsseEnvelope"]["payload"] = "!"
    text = json.dumps(bundle)
    if alteration == "duplicate-key":
        text = '{"mediaType":"bad",' + text[1:]
    case["signature"].write_text(text)
    result = case["check"]()
    assert not result.verified
    assert result.status in {"invalid-evidence", "unsupported-provenance-profile"}


def test_no_remote_fetch_even_with_bom_urls(case, monkeypatch):
    import socket
    def deny_network(*args, **kwargs):
        pytest.fail("binding verification attempted network I/O")
    monkeypatch.setattr(socket, "create_connection", deny_network)
    doc = json.loads(case["bom"].read_text())
    doc["externalReferences"] = [{"type": "distribution", "url": "https://untrusted.example/model"}]
    case["bom"].write_text(json.dumps(doc))
    assert case["check"]().verified


def test_private_copy_is_cleaned_up(case, tmp_path):
    parent = tmp_path / "private-copies"
    parent.mkdir()
    assert case["check"](snapshot_parent=parent).verified
    assert not list(parent.iterdir())
    # Fail after the private directory has been created, not just at parsing.
    (case["model"] / "weights.bin").write_bytes(b"altered")
    assert not case["check"](snapshot_parent=parent).verified
    assert not list(parent.iterdir())


def test_file_and_byte_budgets_accept_the_exact_boundary(case):
    total = sum(p.stat().st_size for p in case["model"].iterdir())
    assert case["check"](limits=BindingLimits(files=2, entries=2, artifact_bytes=total)).verified
    assert case["check"](limits=BindingLimits(artifact_bytes=total - 1)).status == "resource-limit"


def test_missing_control_file_is_a_refusal(case):
    case["signature"].unlink()
    assert case["check"]().status == "invalid-evidence"


def test_duplicate_approved_identity_is_refused(case):
    pin = case["pin"].model_copy(deep=True)
    pin.files.append(pin.files[0])
    assert case["check"](approved=pin).status == "invalid-scope"


def test_absent_provenance_never_passes_even_with_a_signature(case):
    manifest = case["current"].model_copy(deep=True, update={"provenance": None})
    # Changing signed provenance first invalidates holder authorization.
    assert case["check"](manifest=manifest).status == "authorization-failed"


def test_symlinked_artifact_refused(case, tmp_path):
    link = tmp_path / "linked-model"
    try:
        link.symlink_to(case["model"], target_is_directory=True)
    except OSError:
        pytest.skip("OS does not permit creation of a test directory symlink")
    assert case["check"](artifact_path=link).status == "invalid-snapshot"


@pytest.mark.parametrize("changes", [{"revision": None}, {"revision": "x" * 4097}, {"origin": False}])
def test_invalid_source_field_types_are_rejected(changes):
    values = {"revision": "revision-A"}
    values.update(changes)
    with pytest.raises(ValueError):
        ArtifactSource(**values)


@pytest.mark.parametrize("value", [0, -1, True, 1.5, 1 << 64])
def test_invalid_limits_are_rejected(value):
    with pytest.raises(ValueError):
        BindingLimits(files=value)
