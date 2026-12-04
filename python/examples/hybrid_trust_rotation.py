"""Local trust-rotation exercise using real WCM signature verification.

The administrator activates snapshots; a verification request supplies only a
manifest. Epoch storage and the clock must remain under trusted administration.
This example does not rotate deployment keys or revoke running workers.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime
from typing import Callable

from cryptography.exceptions import UnsupportedAlgorithm

from wcm import VerificationContext, verify_manifest
from wcm._canonicalize import canonicalize
from wcm.hybrid_seal import HYBRID_TRANSPORT_PROFILE
from wcm.models import SignatureAlgorithm, SignatureRole, WeightCustodyManifest
from wcm.provisioning_state import OwnerEpochStore


@dataclass(frozen=True)
class RoleKey:
    role: SignatureRole
    signer: str
    algorithm: SignatureAlgorithm
    classical_public: bytes
    pq_public: bytes = b""

    def add_to(self, context: VerificationContext) -> str:
        if self.algorithm == SignatureAlgorithm.ed25519 and not self.pq_public:
            key_id = context.add_key(self.classical_public)
        elif self.algorithm == SignatureAlgorithm.hybrid:
            # Validate the public material even though add_hybrid_key itself
            # stores the combined material without constructing a verifier.
            from wcm._signing import HybridVerifier
            HybridVerifier(self.classical_public, self.pq_public)
            key_id = context.add_hybrid_key(self.classical_public, self.pq_public)
        else:
            raise ValueError("unsupported rotation signature profile")
        context.bind_key(key_id, role=self.role, signer=self.signer)
        return key_id


@dataclass(frozen=True)
class TrustSnapshot:
    epoch: int
    phase: str
    keys: tuple[RoleKey, ...]
    valid_from: datetime
    valid_until: datetime
    hybrid_only: bool
    transport_profile: str = "x25519"

    def __post_init__(self) -> None:
        if type(self.epoch) is not int or self.epoch < 0 or self.phase not in ('prepare', 'overlap', 'retire'):
            raise ValueError("invalid rotation epoch or phase")
        if (self.valid_from.utcoffset() is None or self.valid_until.utcoffset() is None
                or self.valid_until <= self.valid_from):
            raise ValueError("a positive timezone-aware policy interval is required")
        if type(self.hybrid_only) is not bool or (self.phase == 'retire' and not self.hybrid_only):
            raise ValueError("retire requires hybrid-only authorization")
        if self.transport_profile not in ('x25519', HYBRID_TRANSPORT_PROFILE):
            raise ValueError("unknown independently selected transport profile")
        if not isinstance(self.keys, tuple) or not 2 <= len(self.keys) <= 32:
            raise ValueError("a bounded immutable set of role keys is required")
        if self.hybrid_only and any(k.algorithm != SignatureAlgorithm.hybrid for k in self.keys):
            raise ValueError("hybrid-only policy cannot trust a classical-only key")
        if not {SignatureRole.builder, SignatureRole.custodian}.issubset({k.role for k in self.keys}):
            raise ValueError("builder and custodian bindings are required")
        # A rotation snapshot must not allow one component key to operate two
        # roles, even when differently composed hybrid key IDs would differ.
        ownership: dict[tuple[str, bytes], SignatureRole] = {}
        for key in self.keys:
            if not isinstance(key.signer, str) or not key.signer.strip():
                raise ValueError("a signer identity is required")
            for kind, material in [('ed25519', key.classical_public), ('ml-dsa-65', key.pq_public)]:
                if not material:
                    continue
                previous = ownership.setdefault((kind, material), key.role)
                if previous != key.role:
                    raise ValueError("a signing component cannot be shared across roles")
        self.context()  # Validate keys and role bindings before admitting policy.

    def context(self) -> VerificationContext:
        context = VerificationContext()
        seen: set[tuple[str, SignatureRole, str]] = set()
        for key in self.keys:
            key_id = key.add_to(context)
            binding = (key_id, key.role, key.signer)
            if binding in seen:
                raise ValueError("duplicate key binding")
            seen.add(binding)
        return context

    def commitment(self) -> bytes:
        bindings = [{
            'role': k.role.value, 'signer': k.signer, 'algorithm': k.algorithm.value,
            'classical_public': base64.b64encode(k.classical_public).decode('ascii'),
            'pq_public': base64.b64encode(k.pq_public).decode('ascii'),
        } for k in self.keys]
        bindings.sort(key=lambda x: (x['role'], x['signer'], x['algorithm'], x['classical_public'], x['pq_public']))
        return canonicalize({
            'schema': 'wcm-hybrid-trust-rotation/v1', 'epoch': self.epoch, 'phase': self.phase,
            'keys': bindings, 'valid_from': self.valid_from.isoformat(),
            'valid_until': self.valid_until.isoformat(), 'hybrid_only': self.hybrid_only,
            'transport_profile': self.transport_profile,
        })


class RotationVerifier:
    """An example control-plane object; never accept activate() input from requests."""

    def __init__(self, policy: TrustSnapshot, store: OwnerEpochStore, *, now: Callable[[], datetime]):
        self._policy = policy
        self._store = store
        self._now = now

    def activate(self) -> None:
        """Explicit administrator operation, serialized on trusted persistent storage."""
        with self._store.guard(self._policy.epoch, self._policy.commitment(), admit=True):
            pass

    def verify(self, manifest: WeightCustodyManifest) -> dict[str, object]:
        result: dict[str, object] = {
            'schema': 'wcm-hybrid-trust-rotation-result/v1', 'accepted': False,
            'epoch': self._policy.epoch, 'phase': self._policy.phase,
            'signature_policy': 'hybrid-only' if self._policy.hybrid_only else 'pinned-algorithms',
            'transport_profile': self._policy.transport_profile,
            'transport_capability_verified': False, 'runtime_revoked': False,
            'status': 'policy-not-current',
        }
        try:
            # Keep the guard through the decision so another administrator
            # cannot advance the same namespace between policy check and verify.
            with self._store.guard(self._policy.epoch, self._policy.commitment()):
                now = self._now()
                if now.utcoffset() is None:
                    result['status'] = 'clock-unestablished'
                    return result
                if not self._policy.valid_from <= now < self._policy.valid_until:
                    result['status'] = 'policy-window-refused'
                    return result
                try:
                    verification = verify_manifest(manifest, self._policy.context())
                except (ValueError, RuntimeError, UnsupportedAlgorithm):
                    result['status'] = 'signature-verification-unavailable'
                    return result
                result['accepted'] = verification.ok
                result['status'] = 'authorized' if verification.ok else 'authorization-refused'
                return result
        except ValueError:
            return result
