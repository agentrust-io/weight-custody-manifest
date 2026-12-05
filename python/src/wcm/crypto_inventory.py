"""Redacted operation-level inventory, not a deployment security appraisal."""
from __future__ import annotations

from typing import Any

from ._verify import VerificationContext, verify_manifest
from .hybrid_seal import HYBRID_TRANSPORT_PROFILE
from .models import WeightCustodyManifest

TRANSPORTS = {"x25519": ["X25519", "HKDF-SHA256", "ChaCha20-Poly1305"],
              HYBRID_TRANSPORT_PROFILE: ["ML-KEM-768", "X25519", "one-step SHA3-256 KDF", "AES-256-GCM"]}


def crypto_inventory(manifest: WeightCustodyManifest, *,
                     context: VerificationContext | None = None,
                     transport_profile: str | None = None) -> dict[str, Any]:
    """Verify signatures only when trust is supplied; never infer a running broker.

    Export an explicit allowlist of values. Do not serialize signer identities,
    key bytes/IDs, model hashes, evidence, node identifiers or caller paths.
    """
    if transport_profile is not None and not isinstance(transport_profile, str):
        raise ValueError("transport_profile must be a string")
    verification = verify_manifest(manifest, context) if context is not None else None
    signatures = []
    for i, sig in enumerate(manifest.signatures):
        state = "declared" if verification is None else (
            "verified" if verification.signatures[i].valid else "invalid")
        signatures.append({"operation": "manifest-signature", "algorithm": sig.algorithm.value,
                           "role": sig.role.value, "status": state,
                           "source": f"manifest.signatures[{i}]",
                           "trust_source": "caller-supplied" if context is not None else "absent"})
    transport_status = "unknown" if transport_profile is None else (
        "configured" if transport_profile in TRANSPORTS else "unsupported")
    return {"format": "wcm/crypto-inventory/v1", "inventory_only": True,
            "manifest_authorization": "unestablished" if verification is None else (
                "verified" if verification.ok else "invalid"),
            "signatures": signatures,
            "key_transport": {"operation": "key-transport", "status": transport_status,
                              "profile": transport_profile if transport_profile in TRANSPORTS else None,
                              "algorithms": list(TRANSPORTS.get(transport_profile or "", [])),
                              "source": "caller-supplied-configuration" if transport_profile is not None else "absent",
                              "deployed_configuration_verified": False},
            "hardware_evidence": [{"operation": op, "status": "unknown", "algorithms": [],
                                   "source": "no-appraised-evidence-supplied"}
                                  for op in ["cpu-attestation", "gpu-attestation"]],
            "fips_validation": "unestablished", "whole_system_pq": "unestablished"}
