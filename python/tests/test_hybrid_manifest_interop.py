"""Verify the shared native-Go fixture with WCM's role-bound manifest API."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest

from wcm import (
    SignatureRole,
    VerificationContext,
    WeightCustodyManifest,
    signing_pre_image,
    verify_manifest,
)


FIXTURE = Path(__file__).resolve().parents[2] / "conformance/interop/manifest-hybrid/testdata"
ROLES = ("builder", "custodian")


def decode(value: str) -> bytes:
    return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)


def pins() -> dict:
    return json.loads((FIXTURE / "trust.json").read_bytes())


def trust_context(trusted: dict) -> VerificationContext:
    context = VerificationContext()
    assert set(trusted) == set(ROLES)
    for role in ROLES:
        pin = trusted[role]
        assert pin["signer"] == f"interop-{role}"
        key_id = context.add_hybrid_key(decode(pin["ed25519"]), decode(pin["ml_dsa_65"]))
        context.bind_key(key_id, role=SignatureRole(role), signer=pin["signer"])
    return context


def document() -> dict:
    return json.loads((FIXTURE / "manifest.json").read_bytes())


def test_sdk_reconstructs_native_verifier_input():
    manifest = WeightCustodyManifest.model_validate(document())
    preimage = (FIXTURE / "signed-preimage.json").read_bytes()
    assert signing_pre_image(manifest.unsigned_dict()) == preimage
    result = verify_manifest(manifest, trust_context(pins()))
    assert result.ok
    assert {(r.role.value, r.signer, r.valid) for r in result.signatures} == {
        (role, f"interop-{role}", True) for role in ROLES
    }


@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("component", ["classical_signature", "pq_signature"])
def test_sdk_rejects_corrupt_component(role, component):
    raw = document()
    block = next(b for b in raw["signatures"] if b["role"] == role)
    damaged = bytearray(decode(block[component]))
    damaged[0] ^= 1
    block[component] = base64.urlsafe_b64encode(damaged).rstrip(b"=").decode("ascii")
    manifest = WeightCustodyManifest.model_validate(raw)
    assert not verify_manifest(manifest, trust_context(pins())).ok


@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("component", ["ed25519", "ml_dsa_65"])
def test_sdk_rejects_wrong_pinned_key(role, component):
    trusted = pins()
    other = "custodian" if role == "builder" else "builder"
    trusted[role][component] = trusted[other][component]
    manifest = WeightCustodyManifest.model_validate(document())
    assert not verify_manifest(manifest, trust_context(trusted)).ok


def test_sdk_rejects_changed_signed_field():
    raw = document()
    raw["weights_hash"] = "sha256:" + hashlib.sha256(b"alternate public test weights").hexdigest()
    manifest = WeightCustodyManifest.model_validate(raw)
    frozen_preimage = (FIXTURE / "signed-preimage.json").read_bytes()
    assert signing_pre_image(manifest.unsigned_dict()) != frozen_preimage
    assert not verify_manifest(manifest, trust_context(pins())).ok


def test_sdk_rejects_exchanged_role_claims_on_valid_signatures():
    raw = document()
    for block in raw["signatures"]:
        role = "custodian" if block["role"] == "builder" else "builder"
        block.update(role=role, signer=f"interop-{role}")
    manifest = WeightCustodyManifest.model_validate(raw)
    frozen_preimage = (FIXTURE / "signed-preimage.json").read_bytes()
    assert signing_pre_image(manifest.unsigned_dict()) == frozen_preimage
    assert not verify_manifest(manifest, trust_context(pins())).ok
