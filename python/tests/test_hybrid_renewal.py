"""WCM broker signing is independent of manifest roles and transport keys."""
from __future__ import annotations

import base64
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
import hashlib
import json

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from wcm import (
    HYBRID_RENEWAL_ALGORITHM,
    KeyBrokerService,
    RenewalDecision,
    canonicalize,
    generate_hybrid,
    renewal_public_key,
)
from wcm import renewal
from wcm.custody import EnclaveSession, RenewalDenied
from wcm.providers import SoftwareProvider
from wcm.renewal import manifest_identity


def _enc(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _dec(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


@pytest.fixture
def hybrid():
    # Native cryptography only. A fake signature or missing backend must not pass.
    return generate_hybrid()


class Lab:
    def __init__(self, manifest, signer):
        self.manifest = manifest
        self.signer = signer
        self.now = datetime(2026, 7, 19, 12, tzinfo=timezone.utc)
        self.transport = X25519PrivateKey.generate()
        self.broker = KeyBrokerService(
            {manifest.weights_hash: b"K" * 32}, now=self.clock,
            renewal_signing_key=signer, trusted_manifest_identities={manifest_identity(manifest)},
        )
        self.release = self.broker.verify_and_release(manifest, self.evidence())
        assert self.release.released
        self.pin = renewal_public_key(signer)
        assert self.release.renewal_public_key_b64url == self.pin
        self.session = self.start(self.pin)
        self.session.authorize_operation()
        self.now += timedelta(seconds=1)
        self.fresh = self.evidence()
        self.decision = self.broker.verify_for_renewal(manifest, self.fresh)
        assert self.decision.renewed

    def clock(self):
        return self.now

    def start(self, pin):
        return EnclaveSession.from_release(
            self.manifest, self.release, max_operations=1, now=self.clock,
            transport_private_key=self.transport, expected_renewal_public_key_b64url=pin,
        )

    def evidence(self):
        policy = self.manifest.release_policy
        current = next(
            m.measurement for m in policy.required_serving_image.accepted_measurements
            if m.status.value == "current"
        )
        return SoftwareProvider().produce(
            self.broker.issue_challenge(), serving_image_measurement=current,
            gpu_measurement=policy.required_gpu_measurement.rim_pin,
            transport_public_key=self.transport.public_key().public_bytes_raw().hex(),
        )

    def apply(self, decision):
        self.session.apply_renewal(self.manifest, decision, evidence=self.fresh)


@pytest.fixture
def lab(structural_manifest, hybrid):
    return Lab(structural_manifest, hybrid)


def test_full_hybrid_renewal_and_independent_component_verification(lab):
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

    decision = RenewalDecision(**json.loads(json.dumps(asdict(lab.decision))))
    assert decision.kind == "wcm-renewal/v1"
    assert decision.algorithm == HYBRID_RENEWAL_ALGORITHM == "hybrid-Ed25519-ML-DSA-65"
    assert not hasattr(decision, "key")
    public, sig = _dec(lab.pin), _dec(decision.signature_b64url)
    assert public == lab.signer.ed25519.public_bytes + lab.signer.ml_dsa65.public_bytes
    assert len(public) == 1984 and len(sig) == 3373
    doc = asdict(decision)
    del doc["signature_b64url"]
    message = canonicalize(doc)
    assert decision.renewal_id == "sha256:" + hashlib.sha256(message).hexdigest()
    Ed25519PublicKey.from_public_bytes(public[:32]).verify(sig[:64], message)
    MLDSA65PublicKey.from_public_bytes(public[32:]).verify(sig[64:], message)
    assert decision.verify(lab.pin)
    previous = lab.session.deadline
    assert lab.session.operations_remaining() == 0
    lab.apply(decision)
    assert lab.session.deadline > previous and lab.session.operations_remaining() == 1
    lab.session.authorize_operation()
    # A new signature on identical content cannot purchase another budget.
    new_pq = lab.signer.ml_dsa65.private_key.sign(message)
    signed_again = replace(decision, signature_b64url=_enc(sig[:64] + new_pq))
    assert signed_again.verify(lab.pin) and signed_again.renewal_id == decision.renewal_id
    with pytest.raises(ValueError, match="already applied"):
        lab.apply(signed_again)
    assert lab.session.operations_remaining() == 0


def test_signed_hybrid_denial_is_distinct_from_invalid_signature(lab):
    replay = lab.broker.verify_for_renewal(lab.manifest, lab.fresh)
    assert not replay.renewed and replay.verify(lab.pin)
    before = lab.session.deadline
    with pytest.raises(RenewalDenied) as denial:
        lab.apply(replay)
    assert "nonce_fresh" in denial.value.failed_check_names
    assert lab.session.deadline == before and lab.session.operations_remaining() == 0
    assert not replace(replay, renewed=True).verify(lab.pin)


def test_each_component_and_full_signed_payload_are_required(lab):
    decision = lab.decision
    sig = _dec(decision.signature_b64url)
    before = lab.session.deadline
    modified = [
        replace(decision, kind="wcm-renewal/v2"),
        replace(decision, algorithm="Ed25519"),
        replace(decision, algorithm="ML-DSA-65"),
        replace(decision, algorithm="unknown"),
        replace(decision, renewed=False),
        replace(decision, evidence_hash="sha256:" + "1" * 64),
        replace(decision, manifest_hash="sha256:" + "2" * 64),
        replace(decision, challenge_nonce_hash="sha256:" + "3" * 64),
        replace(decision, weights_hash="sha256:" + "4" * 64),
        replace(decision, issued_at=decision.expires_at),
        replace(decision, expires_at=decision.issued_at),
        replace(decision, evidence_expires_at=decision.expires_at),
        replace(decision, checks=decision.checks[:-1]),
        replace(decision, signature_b64url=decision.signature_b64url + "="),
        replace(decision, signature_b64url=""),
        replace(decision, signature_b64url=_enc(sig[:64])),
        replace(decision, signature_b64url=_enc(sig[64:])),
        replace(decision, signature_b64url=_enc(sig[:-1])),
        replace(decision, signature_b64url=_enc(sig + b"x")),
    ]
    for index in (0, 64, -1):
        bad = bytearray(sig)
        bad[index] ^= 1
        modified.append(replace(decision, signature_b64url=_enc(bad)))
    for record in modified:
        assert not record.verify(lab.pin)
        with pytest.raises(ValueError, match="signature or signer"):
            lab.apply(record)
        assert lab.session.deadline == before and lab.session.operations_remaining() == 0
    lab.apply(decision)


def test_neither_one_valid_component_nor_another_broker_can_renew(lab):
    original = lab.decision
    foreign = generate_hybrid()
    message = canonicalize(original.signing_payload())
    sig = _dec(original.signature_b64url)
    mixed = [
        foreign.ed25519.private_key.sign(message) + sig[64:],
        sig[:64] + foreign.ml_dsa65.private_key.sign(message),
    ]
    for raw in mixed:
        assert not replace(original, signature_b64url=_enc(raw)).verify(lab.pin)
    assert not original.verify(renewal_public_key(foreign))
    # A valid signature from the same Ed25519 key under the legacy profile is
    # still a downgrade when the session pins the full hybrid key.
    legacy_pin = _enc(lab.signer.ed25519.public_bytes)
    stripped = replace(original, public_key_b64url=legacy_pin, algorithm="Ed25519")
    ed_sig = lab.signer.ed25519.private_key.sign(canonicalize(stripped.signing_payload()))
    stripped = replace(stripped, signature_b64url=_enc(ed_sig))
    assert stripped.verify(legacy_pin)
    assert not stripped.verify(lab.pin) and not original.verify(legacy_pin)
    with pytest.raises(ValueError, match="signature or signer"):
        lab.apply(stripped)
    with pytest.raises(ValueError, match="renewal"):
        lab.start(legacy_pin)
    lab.release = replace(lab.release, renewal_public_key_b64url=legacy_pin)
    with pytest.raises(ValueError, match="renewal"):
        lab.start(lab.pin)
    assert lab.session.operations_remaining() == 0


def test_pin_is_canonical_complete_and_required(lab):
    raw = _dec(lab.pin)
    for value in ("", lab.pin + "=", _enc(raw[:-1]), _enc(raw + b"x"),
                  _enc(bytes(32) + raw[32:])):
        forged = replace(lab.decision, public_key_b64url=value)
        assert not forged.verify(value)
        lab.release = replace(lab.release, renewal_public_key_b64url=value)
        with pytest.raises(ValueError, match="renewal"):
            lab.start(value)


@pytest.mark.parametrize("binding", [None, "", "sha256:" + "0" * 64])
def test_pinned_session_checks_manifest_before_unsealing(lab, monkeypatch, binding):
    def unexpected_open(*args, **kwargs):
        pytest.fail("must validate the release binding before opening a key")

    monkeypatch.setattr("wcm.custody.open_sealed", unexpected_open)
    lab.release = replace(lab.release, manifest_hash=binding)
    with pytest.raises(ValueError, match="manifest"):
        lab.start(lab.pin)


def test_original_evidence_and_window_still_apply(lab):
    before = lab.session.deadline
    with pytest.raises(ValueError, match="different evidence"):
        lab.session.apply_renewal(lab.manifest, lab.decision, evidence=lab.evidence())
    lab.now += timedelta(seconds=61)
    with pytest.raises(ValueError, match="not currently valid"):
        lab.apply(lab.decision)
    assert lab.session.deadline == before and lab.session.operations_remaining() == 0


@pytest.mark.parametrize("error", [RuntimeError, UnsupportedAlgorithm])
def test_backend_failure_cannot_downgrade_a_renewal(lab, monkeypatch, error):
    def unavailable():
        raise error("missing ML-DSA backend")

    monkeypatch.setattr(renewal, "_mldsa_module", unavailable)
    assert not lab.decision.verify(lab.pin)
    with pytest.raises(ValueError, match="signature or signer"):
        lab.apply(lab.decision)
    with pytest.raises(error, match="missing ML-DSA backend"):
        lab.broker.verify_for_renewal(lab.manifest, lab.evidence())
    assert lab.session.operations_remaining() == 0


def test_invalid_config_cannot_silently_generate_a_classical_key(hybrid):
    with pytest.raises(TypeError):
        KeyBrokerService({}, renewal_signing_key=False)
    mismatched = replace(hybrid, ml_dsa65=replace(
        hybrid.ml_dsa65, public_key=generate_hybrid().ml_dsa65.public_key,
    ))
    with pytest.raises(ValueError, match="mismatched"):
        KeyBrokerService({}, renewal_signing_key=mismatched)


def test_ed25519_v1_wire_compatibility(structural_manifest, monkeypatch):
    def unavailable():
        pytest.fail("classical sessions must not load the ML-DSA backend")

    monkeypatch.setattr(renewal, "_mldsa_module", unavailable)
    key = Ed25519PrivateKey.generate()
    lab = Lab(structural_manifest, key)
    assert lab.pin == _enc(key.public_key().public_bytes_raw())
    decision = lab.decision
    assert decision.algorithm == "Ed25519" and decision.kind == "wcm-renewal/v1"
    message = canonicalize(decision.signing_payload())
    assert _enc(key.sign(message)) == decision.signature_b64url
    assert decision.verify(lab.pin)
    lab.apply(decision)
    # The new pin is opt-in. Preserve key access for authenticated legacy
    # releases that predate signed renewal support.
    lab.release = replace(lab.release, manifest_hash=None, renewal_public_key_b64url=None)
    with pytest.raises(ValueError, match="renewal"):
        lab.start(lab.pin)
    assert lab.start(None).use_key() == b"K" * 32


def test_hybrid_renewals_with_hybrid_transport(structural_manifest, hybrid):
    """Exercise the two independent profiles using a signed synthetic CPU quote."""
    from wcm import generate_hybrid_transport_keypair, open_hybrid_sealed
    from .test_hybrid_release import broker, evidence
    from .test_quote_verify import Pki

    pki = Pki()
    kbs = broker(structural_manifest, b"test-key", pki, renewal_signing_key=hybrid)
    private, public = generate_hybrid_transport_keypair()
    initial = evidence(kbs, structural_manifest, public, pki)
    released = kbs.verify_and_release(structural_manifest, initial)
    assert released.released and released.key is None
    assert open_hybrid_sealed(released.sealed_key, private) == b"test-key"
    pin = renewal_public_key(hybrid)
    assert released.renewal_public_key_b64url == pin
    valid = evidence(kbs, structural_manifest, public, pki)
    decision = kbs.verify_for_renewal(structural_manifest, valid)
    assert decision.renewed and decision.verify(pin)
    _, other = generate_hybrid_transport_keypair()
    swapped = evidence(kbs, structural_manifest, public, pki, bound=other)
    denied = kbs.verify_for_renewal(structural_manifest, swapped)
    assert not denied.renewed and denied.verify(pin)
    assert any(c["name"] == "cpu_quote_verified" and not c["passed"] for c in denied.checks)
