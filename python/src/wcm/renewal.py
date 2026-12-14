"""Signed, keyless renewal decisions for long-lived WCM custody sessions."""
from __future__ import annotations

import binascii
import hashlib
from dataclasses import asdict, dataclass, replace
from typing import Any, Iterable, Optional

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ._canonicalize import canonical_hash, canonicalize
from ._signing import (
    HybridKeyPair, _SMALL_ORDER_POINTS, _b64url_decode, _b64url_encode,
    _mldsa_module, signing_pre_image,
)
from .attestation import CompositeEvidence
from .models import WeightCustodyManifest

REQUIRED_RENEWAL_CHECKS = frozenset({
    "nonce_fresh",
    "manifest_authorized",
    "channel_binding",
    "cpu_platform_allowed",
    "assurance_tier",
    "serving_image",
    "gpu",
    "memory_fingerprint",
    "attestation_revocation",
    "cpu_quote_verified",
    "gpu_report_verified",
    "key_available",
})


# The algorithm and both public keys are part of the signed WCM v1 payload.
# The trust anchor selects the profile. No negotiation or fallback is allowed.
HYBRID_RENEWAL_ALGORITHM = "hybrid-Ed25519-ML-DSA-65"
RenewalSigningKey = Ed25519PrivateKey | HybridKeyPair
_ED_PK = 32
_ED_SIG = 64
_HYBRID_PK = _ED_PK + 1952  # ML-DSA-65 raw public key, FIPS 204
_HYBRID_SIG = _ED_SIG + 3309


def _unb64url(value: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise ValueError("invalid base64url")
    return _b64url_decode(value)


def _decode_fixed(value: str, size: int) -> bytes:
    # Bound untrusted inputs before decoding. The shared decoder checks the
    # URL-safe alphabet, omitted padding and canonical trailing bits.
    if not isinstance(value, str) or len(value) != (size * 8 + 5) // 6:
        raise ValueError("invalid renewal field length")
    raw = _unb64url(value)
    if len(raw) != size:
        raise ValueError("invalid renewal field length")
    return raw


def _parse_renewal_pin(pin: str) -> tuple[str, bytes]:
    """Derive the only admissible algorithm from the trusted public key."""
    if not isinstance(pin, str):
        raise ValueError("invalid renewal public key")
    if len(pin) == (_ED_PK * 8 + 5) // 6:
        algorithm, raw = "Ed25519", _decode_fixed(pin, _ED_PK)
    else:
        algorithm, raw = HYBRID_RENEWAL_ALGORITHM, _decode_fixed(pin, _HYBRID_PK)
    if raw[:_ED_PK] in _SMALL_ORDER_POINTS:
        raise ValueError("small-order Ed25519 renewal key")
    return algorithm, raw


def manifest_identity(manifest: WeightCustodyManifest) -> str:
    material = signing_pre_image(manifest.model_dump(mode="json", exclude_none=True))
    return "sha256:" + hashlib.sha256(material).hexdigest()


def evidence_identity(evidence: CompositeEvidence) -> str:
    return canonical_hash(evidence.model_dump(mode="json", exclude_none=True))


@dataclass(frozen=True)
class RenewalDecision:
    kind: str
    algorithm: str
    renewed: bool
    weights_hash: str
    manifest_hash: str
    challenge_nonce_hash: str
    evidence_hash: str
    issued_at: str
    expires_at: str
    #: The instant the revocation evidence behind this decision stops being
    #: valid, or None when nothing time-bounded was consulted. Distinct from
    #: expires_at, which bounds how long this decision may be applied: this
    #: bounds how long custody may continue once it has been. Signed with the
    #: rest of the payload, and optional so a decision without one behaves as
    #: before.
    evidence_expires_at: Optional[str]
    checks: tuple[dict[str, Any], ...]
    public_key_b64url: str
    signature_b64url: str

    def signing_payload(self) -> dict[str, Any]:
        value = asdict(self)
        value.pop("signature_b64url")
        return value

    @property
    def renewal_id(self) -> str:
        return canonical_hash(self.signing_payload())

    def verify(self, expected_public_key_b64url: str) -> bool:
        """Check authenticity against a trusted pin, including both hybrid components.

        This alone does not establish freshness or authorize an operation.
        Never use a public key taken from the untrusted renewal as a trust anchor.
        """
        if self.kind != "wcm-renewal/v1" or self.public_key_b64url != expected_public_key_b64url:
            return False
        try:
            algorithm, raw = _parse_renewal_pin(expected_public_key_b64url)
            if self.algorithm != algorithm:
                return False
            hybrid = algorithm == HYBRID_RENEWAL_ALGORITHM
            sig = _decode_fixed(self.signature_b64url, _HYBRID_SIG if hybrid else _ED_SIG)
            message = canonicalize(self.signing_payload())
            classical = Ed25519PublicKey.from_public_bytes(raw[:_ED_PK])
            classical.verify(sig[:_ED_SIG], message)
            if hybrid:
                pq = _mldsa_module().MLDSA65PublicKey.from_public_bytes(raw[_ED_PK:])
                pq.verify(sig[_ED_SIG:], message)
        except (binascii.Error, ValueError, TypeError, InvalidSignature,
                UnsupportedAlgorithm, RuntimeError, OverflowError):
            return False
        return True


def renewal_public_key(signing_key: RenewalSigningKey) -> str:
    """Return the complete public pin for a dedicated broker signing key."""
    if isinstance(signing_key, Ed25519PrivateKey):
        return _b64url_encode(signing_key.public_key().public_bytes_raw())
    if not isinstance(signing_key, HybridKeyPair):
        raise TypeError("expected an Ed25519PrivateKey or HybridKeyPair for renewals")
    classical = signing_key.ed25519
    pq = signing_key.ml_dsa65
    if (not isinstance(classical.private_key, Ed25519PrivateKey)
            or not isinstance(pq.private_key, _mldsa_module().MLDSA65PrivateKey)):
        raise TypeError("hybrid renewals require Ed25519 and ML-DSA-65 private keys")
    if (classical.private_key.public_key().public_bytes_raw() != classical.public_bytes
            or pq.private_key.public_key().public_bytes_raw() != pq.public_bytes):
        raise ValueError("mismatched hybrid renewal key pair")
    return _b64url_encode(classical.public_bytes + pq.public_bytes)


def sign_renewal_decision(
    *,
    signing_key: RenewalSigningKey,
    renewed: bool,
    manifest: WeightCustodyManifest,
    evidence: CompositeEvidence,
    issued_at: str,
    expires_at: str,
    checks: Iterable[dict[str, Any]],
    evidence_expires_at: Optional[str] = None,
) -> RenewalDecision:
    unsigned = RenewalDecision(
        kind="wcm-renewal/v1",
        algorithm=HYBRID_RENEWAL_ALGORITHM if isinstance(signing_key, HybridKeyPair) else "Ed25519",
        renewed=renewed,
        weights_hash=str(manifest.weights_hash),
        manifest_hash=manifest_identity(manifest),
        challenge_nonce_hash="sha256:" + hashlib.sha256(
            evidence.cpu.nonce_echo.encode("utf-8")
        ).hexdigest(),
        evidence_hash=evidence_identity(evidence),
        issued_at=issued_at,
        expires_at=expires_at,
        evidence_expires_at=evidence_expires_at,
        checks=tuple(dict(check) for check in checks),
        public_key_b64url=renewal_public_key(signing_key),
        signature_b64url="",
    )
    message = canonicalize(unsigned.signing_payload())
    if isinstance(signing_key, HybridKeyPair):
        signature = (signing_key.ed25519.private_key.sign(message)
                     + signing_key.ml_dsa65.private_key.sign(message))
    else:
        signature = signing_key.sign(message)
    return replace(unsigned, signature_b64url=_b64url_encode(signature))
