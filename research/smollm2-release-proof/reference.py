"""Bind two complete checkpoint files to WCM approvals and check a named tensor's conversion."""

from __future__ import annotations

import argparse
import json
import os
import tempfile
from pathlib import Path

from precision import quantize
from release_manifests import verify_releases, write_releases
from reexport import FP8_SHA256, FP8_SIZE
from safetensor_reader import PARENT_FILENAME, PARENT_REPO, PARENT_REVISION, read_parent_tensor, read_tensor


TENSOR = "model.layers.0.input_layernorm.weight"
SHAPE = (576,)
FP8 = "F8_E4M3"  # Safetensors spelling for E4M3FN.


def measure_pair(parent_path: Path, child_path: Path):
    source = read_parent_tensor(parent_path, TENSOR, expected_shape=SHAPE)
    target = read_tensor(child_path, TENSOR, expected_dtype=FP8, expected_shape=SHAPE,
                         expected_file_sha256=FP8_SHA256, expected_file_size=FP8_SIZE,
                         inventory_name=PARENT_FILENAME)
    if target.data != quantize(source.data):
        raise ValueError("derived tensor differs from exact BF16 to E4M3FN conversion")
    return source, target


def prepare(parent_path: Path, child_path: Path, evidence: Path, trust: Path):
    if evidence.exists() or trust.exists():
        raise FileExistsError("choose a new evidence directory and a new public trust file")
    source, target = measure_pair(parent_path, child_path)
    with tempfile.TemporaryDirectory(prefix="wcm-prepare-", dir=evidence.parent) as tmp:
        stage = Path(tmp) / "evidence"
        stage.mkdir()
        stage_trust = Path(tmp) / "public-trust.json"
        write_releases(stage, stage_trust, source.wcm_weights_hash, target.wcm_weights_hash)
        verify_releases(stage, stage_trust, source.wcm_weights_hash, target.wcm_weights_hash)
        with trust.open("xb") as out:
            out.write(stage_trust.read_bytes())
            created = os.fstat(out.fileno())
        try:
            stage.rename(evidence)
        except OSError:
            if os.path.samestat(created, trust.stat()):
                trust.unlink()
            raise
    return source, target


def verify(parent_path: Path, child_path: Path, evidence: Path, trust: Path):
    source, target = measure_pair(parent_path, child_path)
    verify_releases(evidence, trust, source.wcm_weights_hash, target.wcm_weights_hash)
    return source, target


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("prepare", "verify"))
    parser.add_argument("--parent", required=True, type=Path, help="pinned public model.safetensors")
    parser.add_argument("--fp8", required=True, type=Path, help="pinned full FP8 model.safetensors")
    parser.add_argument("--evidence", required=True, type=Path)
    parser.add_argument("--trust", required=True, type=Path, help="separately distributed public signer pins")
    args = parser.parse_args()
    if args.command == "prepare":
        source, target = prepare(args.parent, args.fp8, args.evidence, args.trust)
    else:
        source, target = verify(args.parent, args.fp8, args.evidence, args.trust)
    print(json.dumps({
        "upstream": PARENT_REPO, "revision": PARENT_REVISION,
        "tensor": TENSOR, "shape": SHAPE, "child_scope": "complete unscaled FP8 re-export",
        "bf16_weights_hash": source.wcm_weights_hash, "fp8_weights_hash": target.wcm_weights_hash,
        "hybrid_approvals": "verified", "wcm_lineage": "verified",
        "fp8_conversion": "verified for all 576 elements of the named tensor",
    }, indent=2))


if __name__ == "__main__":
    main()
