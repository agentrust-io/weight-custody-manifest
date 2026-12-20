"""Generate a separate public test vector. Private signing keys stay in memory."""
from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path

from wcm import HybridSigner, WeightCustodyManifest, generate_hybrid, signing_pre_image


def public_text(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def generate(destination: Path) -> None:
    root = Path(__file__).resolve().parents[3]
    source = json.loads((root / "python/examples/manifest.example.json").read_bytes())
    keys = {role: generate_hybrid() for role in ("builder", "custodian")}
    identities = {role: f"interop-{role}" for role in keys}
    source["builder"] = {
        "identity": identities["builder"],
        "signing_key": "hybrid:" + keys["builder"].key_id,
    }
    source["custody"]["custodian"] = identities["custodian"]
    model = WeightCustodyManifest.model_validate(source)
    unsigned = model.unsigned_dict()
    manifest = model.with_signatures([
        HybridSigner(key).sign(unsigned, role=role, signer=identities[role])
        for role, key in keys.items()
    ])
    pins = {
        role: {
            "signer": identities[role],
            "ed25519": public_text(key.ed25519.public_bytes),
            "ml_dsa_65": public_text(key.ml_dsa65.public_bytes),
        }
        for role, key in keys.items()
    }
    destination.mkdir()
    (destination / "manifest.json").write_bytes(
        (manifest.model_dump_json(indent=2, exclude_none=True) + "\n").encode()
    )
    (destination / "trust.json").write_bytes((json.dumps(pins, indent=2) + "\n").encode())
    (destination / "signed-preimage.json").write_bytes(signing_pre_image(unsigned))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, help="new directory for the public vector")
    generate(parser.parse_args().destination)
