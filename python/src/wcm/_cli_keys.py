"""Versioned local CLI key files; cryptography stays in the existing SDK.

Secret JSON is plaintext. POSIX output files are created owner-only; Windows
operators must protect the destination directory with appropriate ACLs.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

from ._signing import (
    Ed25519Signer, HybridKeyPair, HybridSigner, MlDsa65Signer,
    Ed25519Verifier, MlDsa65Verifier, _b64url_decode,
    ed25519_from_private_b64url, generate_ed25519, generate_hybrid,
    generate_ml_dsa65, ml_dsa65_from_seed_b64url,
)
from ._verify import VerificationContext
from .provisioning_wire import loads_strict

ALGORITHMS = ("Ed25519", "ML-DSA-65", "hybrid-Ed25519-ML-DSA-65")
KEY_FORMAT = "wcm-signing-key/v1"
Signer = Ed25519Signer | MlDsa65Signer | HybridSigner


def _key_object(value: Any, kind: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("typed signing key must be a JSON object")
    if value.get("format") != KEY_FORMAT or value.get("kind") != kind:
        raise ValueError(f"expected a {KEY_FORMAT} {kind} key")
    algorithm = value.get("algorithm")
    if algorithm not in ALGORITHMS:
        raise ValueError("unknown signing key algorithm")
    if kind == "public":
        fields = ({"ed25519_public_key_b64url", "ml_dsa65_public_key_b64url"}
                  if algorithm == ALGORITHMS[2] else {"public_key_b64url"})
    else:
        fields = ({"ed25519_private_key_b64url", "ml_dsa65_seed_b64url"}
                  if algorithm == ALGORITHMS[2] else
                  {"seed_b64url"} if algorithm == ALGORITHMS[1] else
                  {"private_key_b64url"})
    if set(value) != {"format", "kind", "algorithm", "key_id"} | fields:
        raise ValueError("missing or unrecognized signing key fields")
    if any(not isinstance(value[name], str) for name in value):
        raise ValueError("signing key members must be strings")
    kid = value["key_id"]
    if len(kid) != 64 or any(c not in "0123456789abcdef" for c in kid):
        raise ValueError("key_id must be a lowercase SHA-256 digest")
    return value


def generate_key_documents(algorithm: str) -> tuple[str, str, dict[str, Any]]:
    """Return private/public file text and explicit keygen stdout representation."""
    if algorithm == "Ed25519":
        ed = generate_ed25519()
        return ed.private_b64url(), ed.public_b64url(), {
            "key_id": ed.key_id, "public_key_b64url": ed.public_b64url(),
            "private_key_b64url": ed.private_b64url(),
        }
    if algorithm == "ML-DSA-65":
        pq = generate_ml_dsa65()
        kid = pq.key_id
        secret = {"seed_b64url": pq.private_b64url()}
        public = {"public_key_b64url": pq.public_b64url()}
    elif algorithm == "hybrid-Ed25519-ML-DSA-65":
        pair = generate_hybrid()
        kid = pair.key_id
        secret = {"ed25519_private_key_b64url": pair.ed25519.private_b64url(),
                  "ml_dsa65_seed_b64url": pair.ml_dsa65.private_b64url()}
        public = {"ed25519_public_key_b64url": pair.ed25519.public_b64url(),
                  "ml_dsa65_public_key_b64url": pair.ml_dsa65.public_b64url()}
    else:
        raise ValueError("unknown signing key algorithm")
    head = {"format": KEY_FORMAT, "algorithm": algorithm, "key_id": kid}
    private_doc = {**head, "kind": "private", **secret}
    public_doc = {**head, "kind": "public", **public}
    return json.dumps(private_doc, indent=2), json.dumps(public_doc, indent=2), {
        "key_id": kid, "private": private_doc, "public": public_doc,
    }


def signer_from_text(text: str, algorithm: str | None = None) -> Signer:
    """Legacy raw text is Ed25519 only; PQ keys must declare their type."""
    if not text.startswith("{"):
        if algorithm not in (None, "Ed25519"):
            raise ValueError("PQ signing requires a typed private key file from keygen")
        return Ed25519Signer(ed25519_from_private_b64url(text))
    value = _key_object(loads_strict(text), "private")
    actual = value["algorithm"]
    if algorithm is not None and algorithm != actual:
        raise ValueError("requested algorithm does not match the private key type")
    signer: Signer
    if actual == "Ed25519":
        signer = Ed25519Signer(ed25519_from_private_b64url(value["private_key_b64url"]))
    elif actual == "ML-DSA-65":
        signer = MlDsa65Signer(ml_dsa65_from_seed_b64url(value["seed_b64url"]))
    else:
        signer = HybridSigner(HybridKeyPair(
            ed25519_from_private_b64url(value["ed25519_private_key_b64url"]),
            ml_dsa65_from_seed_b64url(value["ml_dsa65_seed_b64url"]),
        ))
    if signer.key_id != value["key_id"]:
        raise ValueError("private key identity does not match key_id")
    return signer


def add_public_key(context: VerificationContext, text: str, *, typed: bool) -> str:
    if not text.startswith("{"):
        return context.add_key_b64url(text)
    if not typed:
        raise ValueError("typed public keys require --trust-key ROLE SIGNER FILE")
    value = _key_object(loads_strict(text), "public")
    algorithm = value["algorithm"]
    if algorithm == "hybrid-Ed25519-ML-DSA-65":
        ed = _b64url_decode(value["ed25519_public_key_b64url"])
        pq = _b64url_decode(value["ml_dsa65_public_key_b64url"])
        # Validate both before inserting: add_hybrid_key stores bytes lazily.
        Ed25519Verifier(ed)
        MlDsa65Verifier(pq)
        kid = hashlib.sha256(ed + pq).hexdigest()
        if kid != value["key_id"]:
            raise ValueError("public key identity does not match key_id")
        return context.add_hybrid_key(ed, pq)
    raw = _b64url_decode(value["public_key_b64url"])
    if hashlib.sha256(raw).hexdigest() != value["key_id"]:
        raise ValueError("public key identity does not match key_id")
    if algorithm == "Ed25519":
        return context.add_key(raw)
    return context.add_ml_dsa65_key(raw)


def write_key_files(prefix: str, secret: str, public: str) -> None:
    """Create a new pair without truncating existing files or following links.

    No cross-file atomicity or secure erasure is promised. Use a trusted parent
    directory. On failure, a fresh private file may remain, but has POSIX0600.
    """
    private_path, public_path = Path(prefix), Path(prefix + ".pub")
    # Check both before creating either, with O_EXCL still closing the race.
    if any(p.exists() or p.is_symlink() for p in (private_path, public_path)):
        raise ValueError("refusing to overwrite an existing key file; choose a new prefix")
    private_fd = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(private_fd, "w", encoding="utf-8") as handle:
        public_fd = os.open(public_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        with os.fdopen(public_fd, "w", encoding="utf-8") as public_handle:
            handle.write(secret + "\n")
            public_handle.write(public + "\n")
