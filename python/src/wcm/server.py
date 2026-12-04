"""Reference KBS HTTP surface (SPEC.md section 3.2). Requires the ``[server]`` extra.

    POST /challenge  -> {nonce, issued_at, expires_at}
    POST /release    -> {manifest, evidence} -> {released, sealed_key_b64|null, checks}
    GET  /health     -> {status: "ok"}

This is the reference protocol surface; it wraps the library ``KeyBrokerService``
with identical semantics. It is imported only as ``wcm.server`` (never by the
base package), so ``import wcm`` needs no web dependency.

Channel binding: the enclave carries its attested transport public key in the
evidence (``cpu.transport_public_key``), and ``/release`` returns the key only as
``sealed_key_b64`` sealed to that key, never in the clear. A relayed quote (the
intra-handshake gap, CVE-2026-33697) therefore yields only ciphertext the relay
cannot open. The env-built KBS sets ``require_channel_binding=True``, so a
request without a transport key is denied.
"""
from __future__ import annotations

import base64
import binascii
import os
from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ValidationError

from . import __version__
from .attestation import CompositeEvidence
from .kbs import KeyBrokerService
from ._seal import SealError
from .hybrid_seal import (
    HYBRID_TRANSPORT_PROFILE,
    generate_hybrid_transport_keypair,
    open_hybrid_sealed,
    seal_to_hybrid_public_key,
)
from .models import WeightCustodyManifest
from .provisioning_wire import loads_strict
from .broker_config import BrokerConfigSpec, parse_launch_offset, parse_transport_profile, resolve_public_config


class ReleaseRequest(BaseModel):
    manifest: dict[str, Any]  # a WeightCustodyManifest document
    evidence: dict[str, Any]  # a CompositeEvidence document


def create_app(kbs: KeyBrokerService) -> FastAPI:
    """Build a FastAPI app backed by *kbs* (which holds the keystore + policy)."""
    app = FastAPI(title="WCM reference KBS", version=__version__)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/challenge")
    def challenge() -> dict[str, str]:
        c = kbs.issue_challenge()
        return {
            "nonce": c.nonce,
            "issued_at": c.issued_at.isoformat(),
            "expires_at": c.expires_at.isoformat(),
        }

    @app.post("/release")
    def release(req: ReleaseRequest) -> dict[str, Any]:
        try:
            manifest = WeightCustodyManifest.model_validate(req.manifest)
            evidence = CompositeEvidence.model_validate(req.evidence)
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=f"invalid manifest/evidence: {exc}")
        decision = kbs.verify_and_release(manifest, evidence)
        return {
            "released": decision.released,
            "sealed_key_b64": (
                base64.b64encode(decision.sealed_key).decode()
                if decision.sealed_key
                else None
            ),
            "checks": [
                {"name": c.name, "passed": c.passed, "detail": c.detail}
                for c in decision.checks
            ],
        }

    return app


_LAUNCH_OFFSET_ENV = "WCM_CPU_LAUNCH_MEASUREMENT_OFFSET"
_TRANSPORT_PROFILE_ENV = "WCM_TRANSPORT_PROFILE"


def _transport_profile_from_env(configured: str | None = None) -> str:
    """Choose the release transport once, from trusted startup configuration."""
    profile = parse_transport_profile(os.environ.get(_TRANSPORT_PROFILE_ENV, "x25519")
                                      if configured is None else configured)
    if profile == HYBRID_TRANSPORT_PROFILE:
        # An import alone does not establish native provider support. Exercise
        # the existing primitives with throwaway data; never export these keys.
        # This is a capability probe, not a FIPS self-test or certification.
        try:
            private, public = generate_hybrid_transport_keypair()
            sealed = seal_to_hybrid_public_key(public, b"")
            if open_hybrid_sealed(sealed, private) != b"":
                raise SealError("hybrid capability probe did not round-trip")
        except SealError as exc:
            raise ValueError(
                f"{_TRANSPORT_PROFILE_ENV} selects hybrid transport but the "
                "native cryptography backend cannot complete it; install a "
                "supported ML-KEM-768/X25519/SHA3-256/AES-256-GCM backend. "
                "No classical fallback is allowed."
            ) from exc
    return profile


def _launch_measurement_offset_from_env() -> int:
    """Read the byte offset of the 48-byte launch measurement in the report body.

    Required whenever ``WCM_CPU_TRUST_ROOT_FILE`` is set. Decimal or ``0x`` hex;
    0x90 for an AMD SEV-SNP attestation report.
    """
    return parse_launch_offset(os.environ.get(_LAUNCH_OFFSET_ENV))


def _load_json_strict(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as fh:
        return loads_strict(fh.read())


def build_kbs_from_env() -> KeyBrokerService:
    """Construct a KeyBrokerService from environment config (for the container).

    ``WCM_KEYSTORE_FILE`` points at a JSON object mapping ``weights_hash`` ->
    base64 decryption key. Absent, the keystore is empty (health/challenge work;
    release always denies with ``key_available`` false). Keys are supplied at
    runtime (mounted secret / KMS), never baked into the image.

    ``WCM_TRANSPORT_PROFILE`` selects ``x25519`` (default) or the explicit
    experimental hybrid profile. Selection is fixed at construction, not
    negotiated by a request. Invalid or unavailable hybrid configuration
    raises ``ValueError`` at startup, without classical fallback.

    ``WCM_ALLOWED_PLATFORM_INSTANCES_FILE``, optional, is a JSON array of
    SEV-SNP CHIP_IDs (128 hex characters each). When set, release also requires
    the verified report's CHIP_ID to be listed.

    ``WCM_CPU_TRUST_ROOT_FILE`` enables CPU quote verification and requires
    ``WCM_CPU_LAUNCH_MEASUREMENT_OFFSET``: the serving-image measurement is
    taken from the signed report at that offset, and evidence whose report
    yields none is refused. Setting the root without the offset raises
    ``ValueError`` at startup.
    """
    spec = BrokerConfigSpec.from_environment(os.environ)
    transport_profile = _transport_profile_from_env(spec.transport_profile)
    public = resolve_public_config(spec)
    keystore: dict[str, bytes] = {}
    path = spec.keystore_path
    if path:
        raw = _load_json_strict(path)
        if not isinstance(raw, dict) or not all(
            isinstance(wh, str) and isinstance(k, str) for wh, k in raw.items()
        ):
            raise ValueError("WCM_KEYSTORE_FILE must contain a JSON object mapping weights_hash to base64 key")
        for wh, k in raw.items():
            try:
                keystore[wh] = base64.b64decode(k, validate=True)
            except binascii.Error as exc:
                raise ValueError(
                    f"WCM_KEYSTORE_FILE entry for {wh!r} is not valid base64: {exc}"
                ) from exc
    # A network release surface must not silently downgrade to structural CPU
    # evidence. Without a trusted root it serves health/challenges but refuses
    # every release.
    return KeyBrokerService(
        keystore,
        cpu_quote_verifier=public.cpu_verifier(),
        gpu_report_verifier=public.gpu_verifier,
        require_channel_binding=True,
        require_cpu_quote_verification=True,
        require_gpu_report_verification=True,
        trusted_manifest_identities=public.identities,
        allowed_platform_instances=public.instances,
        transport_profile=transport_profile,
    )


def app_from_env() -> FastAPI:
    """uvicorn factory entrypoint: ``uvicorn wcm.server:app_from_env --factory``."""
    return create_app(build_kbs_from_env())
