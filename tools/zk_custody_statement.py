"""Review-only public-input encoding; this does NOT verify a ZK proof or grant permission."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any, NoReturn

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python/src"))
from wcm._canonicalize import canonicalize  # noqa: E402

PROFILE = "wcm/zk-custody-statement/proposal-v1"
CLAIM_TYPE = "approved-release-membership"
DOMAIN = b"WCM-ZK-CUSTODY-STATEMENT\x00proposal-v1\x00"
MAX_BYTES = 16384
MAX_EPOCH = 9007199254740991
PUBLIC_INPUT_ORDER = (
    "approved_set_root", "audience", "challenge", "claim_commitment", "claim_type",
    "commitment_profile", "epoch", "policy_digest", "profile", "proof_system",
    "release_commitment", "verification_key_digest", "verifier_program_digest",
)
_DIGEST_FIELDS = {"approved_set_root", "policy_digest", "verification_key_digest", "verifier_program_digest"}
_COMMITMENT_FIELDS = {"release_commitment", "claim_commitment"}
_ID = re.compile(r"[a-z0-9][a-z0-9._/-]{0,95}\Z")
_AUDIENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,191}\Z")
_HEX = re.compile(r"[0-9a-f]{64}\Z")


def validate_public_fields(value: Any) -> dict[str, str]:
    if not isinstance(value, dict) or set(value) != set(PUBLIC_INPUT_ORDER):
        raise ValueError("statement fields must exactly match the proposal schema")
    if any(not isinstance(v, str) for v in value.values()):
        raise ValueError("all public values are strings; JSON numbers, booleans and null are refused")
    if value["profile"] != PROFILE or value["claim_type"] != CLAIM_TYPE:
        raise ValueError("unsupported statement profile or claim type")
    for name in _DIGEST_FIELDS:
        if not value[name].startswith("sha256:") or not _HEX.fullmatch(value[name][7:]):
            raise ValueError(f"{name} must be a canonical SHA-256 identifier")
    for name in _COMMITMENT_FIELDS:
        if not value[name].startswith("commitment:") or not _HEX.fullmatch(value[name][11:]):
            raise ValueError(f"{name} must carry 32 canonical encoded bytes")
    if not _HEX.fullmatch(value["challenge"]):
        raise ValueError("challenge must be 32 lowercase hexadecimal bytes")
    if not _AUDIENCE.fullmatch(value["audience"]):
        raise ValueError("audience must be a bounded ASCII opaque identifier")
    if any(not _ID.fullmatch(value[name]) for name in ("proof_system", "commitment_profile")):
        raise ValueError("proof and commitment profile IDs must be bounded ASCII identifiers")
    epoch = value["epoch"]
    if not re.fullmatch(r"0|[1-9][0-9]{0,15}", epoch) or int(epoch) > MAX_EPOCH:
        raise ValueError("epoch must be an unpadded decimal string in 0..2^53-1")
    return {name: value[name] for name in PUBLIC_INPUT_ORDER}


def encode_public_inputs(value: Any) -> bytes:
    """Canonical ASCII-only subset of existing WCM JCS conventions, no newline."""
    encoded = canonicalize(validate_public_fields(value), exclude_none=False)
    if len(encoded) > MAX_BYTES:
        raise ValueError("statement exceeds the proposal limit")
    return encoded


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("duplicate JSON member")
        result[name] = value
    return result


def _number(_: str) -> NoReturn:
    raise ValueError("JSON numbers are not part of this statement encoding")


def parse_canonical(encoded: bytes) -> dict[str, str]:
    if not isinstance(encoded, bytes) or not encoded or len(encoded) > MAX_BYTES:
        raise ValueError("statement must be bounded non-empty bytes")
    try:
        value = json.loads(encoded.decode("utf-8"), object_pairs_hook=_unique,
                           parse_int=_number, parse_float=_number, parse_constant=_number)
    except (UnicodeError, RecursionError) as exc:
        raise ValueError("invalid statement encoding") from exc
    checked = validate_public_fields(value)
    if encode_public_inputs(checked) != encoded:
        raise ValueError("noncanonical statement bytes")
    return checked


def statement_digest(encoded: bytes) -> str:
    parse_canonical(encoded)
    return "sha256:" + hashlib.sha256(DOMAIN + encoded).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("statement", type=Path, help="strict canonical JSON public inputs")
    args = parser.parse_args()
    try:
        with args.statement.open("rb") as stream:
            encoded = stream.read(MAX_BYTES + 1)
        digest = statement_digest(encoded)
    except (OSError, ValueError) as exc:
        parser.exit(2, f"Invalid statement encoding: {exc}\n")
    print(json.dumps({"status": "encoding-only", "statement_digest": digest,
                      "proof_verified": False, "authorization_established": False}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
