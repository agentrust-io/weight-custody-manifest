"""Configured HTTP hybrid release with real crypto under a synthetic test root.

The reports are synthetic; these tests establish neither hardware attestation
nor a deployed HTTP/TLS trust boundary. SDK renewals are exercised separately.
"""
from __future__ import annotations

import base64
import hashlib
import json

import pytest
from cryptography.exceptions import UnsupportedAlgorithm

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from wcm import (  # noqa: E402
    CompositeEvidence, CpuQuote, HYBRID_TRANSPORT_PROFILE, SealError,
    generate_hybrid_transport_keypair, generate_transport_keypair,
    open_hybrid_sealed, open_sealed,
)
from wcm.renewal import manifest_identity  # noqa: E402
from wcm.server import build_kbs_from_env, create_app  # noqa: E402
from .test_quote_verify import NOW, Pki, _container, _pem  # noqa: E402

KEY = b"synthetic-http-release-key"
LAUNCH = bytes(range(48))
MEASUREMENT = "sha256:" + hashlib.sha256(LAUNCH).hexdigest()
ENV_NAMES = (
    "WCM_KEYSTORE_FILE", "WCM_CPU_TRUST_ROOT_FILE",
    "WCM_CPU_LAUNCH_MEASUREMENT_OFFSET", "WCM_GPU_TRUST_ROOT_FILE",
    "WCM_TRUSTED_MANIFEST_IDENTITIES_FILE",
    "WCM_ALLOWED_PLATFORM_INSTANCES_FILE", "WCM_TRANSPORT_PROFILE",
)


@pytest.fixture(autouse=True)
def clean_config(monkeypatch):
    for name in ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr("wcm.kbs._utcnow", lambda: NOW)


@pytest.fixture
def configured(tmp_path, monkeypatch, example_manifest):
    def build(profile=None, *, root=True):
        manifest = example_manifest.model_copy(deep=True)
        manifest.release_policy.required_gpu_measurement = None
        for accepted in manifest.release_policy.required_serving_image.accepted_measurements:
            if accepted.status.value == "current":
                accepted.measurement = MEASUREMENT
        pki = Pki()
        files = {
            "WCM_KEYSTORE_FILE": json.dumps({manifest.weights_hash: base64.b64encode(KEY).decode()}),
            "WCM_TRUSTED_MANIFEST_IDENTITIES_FILE": json.dumps([manifest_identity(manifest)]),
        }
        if root:
            files["WCM_CPU_TRUST_ROOT_FILE"] = _pem(pki.root)
            monkeypatch.setenv("WCM_CPU_LAUNCH_MEASUREMENT_OFFSET", "64")
        for name, text in files.items():
            path = tmp_path / name
            path.write_text(text, encoding="utf-8")
            monkeypatch.setenv(name, str(path))
        if profile is not None:
            monkeypatch.setenv("WCM_TRANSPORT_PROFILE", profile)
        kbs = build_kbs_from_env()
        return TestClient(create_app(kbs)), kbs, manifest, pki
    return build


def request_body(client, manifest, pki, public, *, bound=None):
    nonce = client.post("/challenge").json()["nonce"]
    report_data = hashlib.sha256(bytes.fromhex(nonce) + bytes.fromhex(bound or public)).digest()
    quote = _container(pki, report_data + bytes(32) + LAUNCH)
    evidence = CompositeEvidence(cpu=CpuQuote(
        platform="amd-sev-snp", assurance_tier="hardware-attested",
        serving_image_measurement=MEASUREMENT, nonce_echo=nonce,
        attestation_key_id="synthetic-http-test", quote_b64=quote,
        transport_public_key=public,
    ))
    return {
        "manifest": manifest.model_dump(mode="json", exclude_none=True),
        "evidence": evidence.model_dump(mode="json", exclude_none=True),
    }


def assert_refused(data, check):
    assert data["released"] is False
    assert data["sealed_key_b64"] is None
    assert "key_b64" not in data
    assert any(c["name"] == check and not c["passed"] for c in data["checks"])


@pytest.mark.parametrize("profile", [None, "x25519", HYBRID_TRANSPORT_PROFILE],
                         ids=["legacy-default", "explicit-classical", "explicit-hybrid"])
def test_configured_http_release_round_trip_and_replay(configured, profile):
    client, _, manifest, pki = configured(profile)
    hybrid = profile == HYBRID_TRANSPORT_PROFILE
    private, public = (generate_hybrid_transport_keypair() if hybrid else generate_transport_keypair())
    body = request_body(client, manifest, pki, public)
    response = client.post("/release", json=body)
    assert response.status_code == 200
    result = response.json()
    assert result["released"] and "key_b64" not in result
    assert any(c["name"] == "cpu_quote_verified" and c["passed"] for c in result["checks"])
    sealed = base64.b64decode(result["sealed_key_b64"], validate=True)
    opener = open_hybrid_sealed if hybrid else open_sealed
    assert opener(sealed, private) == KEY
    assert_refused(client.post("/release", json=body).json(), "nonce_fresh")


@pytest.mark.parametrize("fault", ["classical", "mlkem", "x25519", "version"])
def test_http_hybrid_refuses_downgrade_and_descriptor_substitution(configured, fault):
    client, _, manifest, pki = configured(HYBRID_TRANSPORT_PROFILE)
    _, public = generate_hybrid_transport_keypair()
    _, foreign = generate_hybrid_transport_keypair()
    raw, other = bytes.fromhex(public), bytes.fromhex(foreign)
    changed = {
        "classical": generate_transport_keypair()[1],
        "mlkem": (raw[:5] + other[5:1189] + raw[1189:]).hex(),
        "x25519": (raw[:1189] + other[1189:]).hex(),
        "version": (b"WCMH\x01" + raw[5:]).hex(),
    }[fault]
    body = request_body(client, manifest, pki, changed, bound=public)
    # An untrusted request field cannot negotiate away the startup policy.
    body["transport_profile"] = "x25519"
    response = client.post("/release?transport_profile=x25519", json=body)
    assert response.status_code == 200
    check = "channel_binding" if fault in {"classical", "version"} else "cpu_quote_verified"
    assert_refused(response.json(), check)


@pytest.mark.parametrize("fault", ["missing", "untrusted", "altered", "wrong-launch"])
def test_http_hybrid_requires_authentic_bound_report(configured, fault):
    client, _, manifest, pki = configured(HYBRID_TRANSPORT_PROFILE)
    _, public = generate_hybrid_transport_keypair()
    body = request_body(client, manifest, Pki() if fault == "untrusted" else pki, public)
    cpu = body["evidence"]["cpu"]
    if fault == "missing":
        cpu.pop("quote_b64")
    elif fault in {"altered", "wrong-launch"}:
        container = json.loads(base64.b64decode(cpu["quote_b64"]))
        report = bytearray(base64.b64decode(container["report_b64"]))
        report[-1] ^= 1
        if fault == "wrong-launch":
            cpu["quote_b64"] = _container(pki, bytes(report))
        else:
            container["report_b64"] = base64.b64encode(report).decode()
            cpu["quote_b64"] = base64.b64encode(json.dumps(container).encode()).decode()
    assert_refused(client.post("/release", json=body).json(), "cpu_quote_verified")


def test_http_hybrid_without_trust_root_cannot_release(configured):
    client, _, manifest, pki = configured(HYBRID_TRANSPORT_PROFILE, root=False)
    assert client.get("/health").status_code == 200
    _, public = generate_hybrid_transport_keypair()
    body = request_body(client, manifest, pki, public)
    assert_refused(client.post("/release", json=body).json(), "cpu_quote_verified")


def test_http_hybrid_still_requires_pinned_manifest(configured):
    client, _, manifest, pki = configured(HYBRID_TRANSPORT_PROFILE)
    _, public = generate_hybrid_transport_keypair()
    manifest.weights_hash = "sha256:" + "aa" * 32
    body = request_body(client, manifest, pki, public)
    assert_refused(client.post("/release", json=body).json(), "manifest_authorized")


def test_profile_is_fixed_at_construction(configured, monkeypatch):
    client, _, manifest, pki = configured(HYBRID_TRANSPORT_PROFILE)
    monkeypatch.setenv("WCM_TRANSPORT_PROFILE", "x25519")
    private, public = generate_hybrid_transport_keypair()
    body = request_body(client, manifest, pki, public)
    body["transport_profile"] = "x25519"
    result = client.post("/release", json=body).json()
    assert result["released"]
    assert open_hybrid_sealed(base64.b64decode(result["sealed_key_b64"]), private) == KEY


@pytest.mark.parametrize("fault", [None, "classical", "changed", "missing-quote"])
def test_env_broker_sdk_renewal_keeps_hybrid_checks(configured, fault):
    client, kbs, manifest, pki = configured(HYBRID_TRANSPORT_PROFILE)
    private, public = generate_hybrid_transport_keypair()
    bound = public
    if fault == "classical":
        public = generate_transport_keypair()[1]
    elif fault == "changed":
        public = generate_hybrid_transport_keypair()[1]
    body = request_body(client, manifest, pki, public, bound=bound)
    if fault == "missing-quote":
        body["evidence"]["cpu"].pop("quote_b64")
    evidence = CompositeEvidence.model_validate(body["evidence"])
    decision = kbs.verify_and_release(manifest, evidence, renewal=True)
    if fault is None:
        assert decision.released and decision.key is None
        assert open_hybrid_sealed(decision.sealed_key, private) == KEY
    else:
        assert not decision.released
        assert decision.key is None and decision.sealed_key is None
    # The HTTP server intentionally exposes no renewal endpoint.
    assert client.post("/renew", json=body).status_code == 404


@pytest.mark.parametrize("profile", ["", " ", "mlkem-only", "X25519", HYBRID_TRANSPORT_PROFILE + " "])
def test_invalid_explicit_profile_refuses_startup(monkeypatch, profile):
    monkeypatch.setenv("WCM_TRANSPORT_PROFILE", profile)
    with pytest.raises(ValueError, match="WCM_TRANSPORT_PROFILE must be"):
        build_kbs_from_env()


@pytest.mark.parametrize("stage", ["keygen", "seal", "open", "wrong-round-trip"])
def test_unavailable_hybrid_backend_refuses_startup(monkeypatch, stage):
    monkeypatch.setenv("WCM_TRANSPORT_PROFILE", HYBRID_TRANSPORT_PROFILE)
    def unavailable(*args, **kwargs):
        raise SealError("synthetic unsupported backend")
    target = {
        "keygen": "generate_hybrid_transport_keypair",
        "seal": "seal_to_hybrid_public_key",
        "open": "open_hybrid_sealed",
        "wrong-round-trip": "open_hybrid_sealed",
    }[stage]
    replacement = (lambda *args: b"wrong") if stage == "wrong-round-trip" else unavailable
    monkeypatch.setattr("wcm.server." + target, replacement)
    with pytest.raises(ValueError, match="No classical fallback"):
        build_kbs_from_env()


@pytest.mark.parametrize("profile", [None, "x25519"])
def test_classical_startup_does_not_require_hybrid_backend(monkeypatch, profile):
    if profile is not None:
        monkeypatch.setenv("WCM_TRANSPORT_PROFILE", profile)
    def unavailable():
        raise AssertionError("classical startup must not probe ML-KEM")
    monkeypatch.setattr("wcm.server.generate_hybrid_transport_keypair", unavailable)
    assert build_kbs_from_env()._transport_profile == "x25519"


def test_backend_loss_after_startup_refuses_instead_of_falling_back(configured, monkeypatch):
    client, _, manifest, pki = configured(HYBRID_TRANSPORT_PROFILE)
    _, public = generate_hybrid_transport_keypair()
    body = request_body(client, manifest, pki, public)
    def unavailable(*args):
        raise UnsupportedAlgorithm("synthetic provider loss")
    monkeypatch.setattr("wcm.hybrid_seal._encapsulate", unavailable)
    assert_refused(client.post("/release", json=body).json(), "key_sealed")
