"""Provenance interop: cross-verify an OpenSSF model-signing signature (SPEC.md 3.9).

WCM is the custody-and-release layer; it does not itself sign the model files. A
manifest can carry a ``provenance.model_signing`` reference (see ``models``) to a
signature produced by OpenSSF model-signing. This module cryptographically checks
that reference: it verifies the model-signing signature over the model files and
binds it to the manifest by re-deriving the same ``signed_digest``.

model-signing is an optional dependency: install ``weight-custody-manifest[model-signing]``.

Scope: binding WCM's own ``weights_hash`` to the same physical artifact is the
caller's responsibility (the two hashes are computed differently). This function
proves that the referenced model-signing signature is genuine and covers exactly
the digest the manifest recorded; ``verify_manifest`` records the reference as a
non-blocking note.
"""
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from typing import Any, Optional, Union

from .models import WeightCustodyManifest

_PathLike = Union[str, os.PathLike[str]]


@dataclass(frozen=True)
class ProvenanceResult:
    verified: bool
    reason: Optional[str] = None


def _require_model_signing() -> Any:
    try:
        import model_signing
    except ImportError as exc:
        raise ImportError(
            "model-signing is required for verify_provenance; install it with "
            'pip install "weight-custody-manifest[model-signing]"'
        ) from exc
    return model_signing


def model_signing_digest(model_path: _PathLike) -> str:
    """Derive WCM's stable digest of an OpenSSF model-signing manifest.

    model-signing hashes each model resource; this folds every resource descriptor
    (identifier, algorithm, hex digest), sorted, into one stable ``sha256:...``
    string so it is single-valued whatever the file count. Record it as
    ``provenance.model_signing.signed_digest`` when building a manifest;
    ``verify_provenance`` re-derives and compares it.
    """
    ms = _require_model_signing()
    hashed = ms.hashing.Config().hash(os.fspath(model_path))
    parts = [
        f"{rd.identifier}\x00{rd.digest.algorithm}\x00{rd.digest.digest_hex}"
        for rd in hashed.resource_descriptors()
    ]
    payload = "\x1e".join(sorted(parts)).encode("utf-8")
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def verify_provenance(
    manifest: WeightCustodyManifest,
    model_path: _PathLike,
    signature_path: _PathLike,
    *,
    public_key: _PathLike,
) -> ProvenanceResult:
    """Cryptographically verify the manifest's model-signing provenance.

    Two checks, both must pass:

      1. the OpenSSF model-signing signature at ``signature_path`` verifies over
         the model files at ``model_path`` under the elliptic-curve ``public_key``;
      2. the digest re-derived from those files equals the ``signed_digest``
         recorded in ``manifest.provenance.model_signing``, binding the manifest's
         reference to this exact artifact.

    Returns a ``ProvenanceResult``; ``verified`` is true only if both hold.
    """
    prov = manifest.provenance
    if prov is None or prov.model_signing is None:
        return ProvenanceResult(False, "manifest has no provenance.model_signing reference")

    ms = _require_model_signing()
    try:
        ms.verifying.Config().use_elliptic_key_verifier(
            public_key=os.fspath(public_key)
        ).verify(os.fspath(model_path), os.fspath(signature_path))
    except Exception as exc:  # model-signing raises ValueError (and others) on any mismatch
        return ProvenanceResult(False, f"model-signing signature did not verify: {exc}")

    actual = model_signing_digest(model_path)
    expected = prov.model_signing.signed_digest
    if actual != expected:
        return ProvenanceResult(
            False,
            f"signed_digest mismatch: manifest records {expected}, model files hash to {actual}",
        )
    return ProvenanceResult(True)


@dataclass(frozen=True)
class IntakeTrust:
    """An independently authorized identity and its local OMS public-key file."""
    identity: str
    public_key: _PathLike


@dataclass(frozen=True)
class IntakeEvidence:
    """Paths to a signed importer receipt; these are evidence, never trust pins."""
    receipt: _PathLike
    signature: _PathLike


@dataclass(frozen=True)
class IntakeResult:
    accepted: bool
    artifact_matches: bool
    importer_acceptance: str
    publisher_proof: str
    importer_identity: Optional[str]
    publisher_identity: Optional[str]
    reasons: tuple[str, ...] = ()


def verify_intake(
    manifest: WeightCustodyManifest,
    model_path: _PathLike,
    *,
    importer: Optional[IntakeEvidence] = None,
    importer_trust: Optional[IntakeTrust] = None,
    publisher_signature: Optional[_PathLike] = None,
    publisher_trust: Optional[IntakeTrust] = None,
    allow_local_intake: bool = False,
) -> IntakeResult:
    """Verify optional local admission without substituting it for publisher proof.

    The caller must authenticate/approve ``manifest`` independently. The artifact
    must match its weights_hash using wcm-artifact-digest/v1. Importer receipts
    are versioned external JSON documents signed by OpenSSF model-signing. The
    default requires publisher evidence, as does verify_provenance unchanged.
    """
    from pathlib import Path
    from .artifact_digest import RECIPE_ID, artifact_digest
    from .provisioning_wire import loads_strict

    reasons: list[str] = []
    try:
        matches = str(artifact_digest(Path(model_path))) == str(manifest.weights_hash)
    except (ValueError, OSError) as exc:
        matches = False
        reasons.append(str(exc))
    if not matches:
        reasons.append("local artifact does not match approved weights_hash")
    importer_status, publisher_status = "absent", "absent"
    importer_id: Optional[str] = None
    publisher_id: Optional[str] = None
    if importer is not None:
        importer_status = "failed"
        try:
            if importer_trust is None or not importer_trust.identity.strip():
                raise ValueError("independent importer identity/key pin required")
            ms = _require_model_signing()
            ms.verifying.Config().use_elliptic_key_verifier(
                public_key=os.fspath(importer_trust.public_key)
            ).verify(os.fspath(importer.receipt), os.fspath(importer.signature))
            receipt = loads_strict(Path(importer.receipt).read_bytes())
            expected = {
                "profile": "wcm-local-intake/v1", "issuer_role": "importer",
                "issuer": importer_trust.identity, "recipe": RECIPE_ID,
                "weights_hash": str(manifest.weights_hash),
            }
            if receipt != expected:
                raise ValueError("receipt fields do not match importer, profile or approved artifact")
            importer_status, importer_id = "verified", importer_trust.identity
        except Exception as exc:
            reasons.append(f"importer receipt failed: {exc}")
    if publisher_signature is not None:
        publisher_status = "failed"
        if publisher_trust is None or not publisher_trust.identity.strip():
            reasons.append("independent publisher identity/key pin required")
        else:
            result = verify_provenance(manifest, model_path, publisher_signature,
                                       public_key=publisher_trust.public_key)
            if result.verified:
                publisher_status, publisher_id = "verified", publisher_trust.identity
            else:
                reasons.append(result.reason or "publisher proof failed")
    # Supplied invalid evidence is never silently ignored by a more lenient policy.
    accepted = matches and "failed" not in (importer_status, publisher_status) and (
        publisher_status == "verified" or
        (allow_local_intake and importer_status == "verified")
    )
    return IntakeResult(accepted, matches, importer_status, publisher_status,
                        importer_id, publisher_id, tuple(reasons))
