"""Create or replay the SmolLM2 WCM proof bundle, using independently selected public trust."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

from projection import COEFFICIENTS, project
from reference import SHAPE, TENSOR, prepare, verify
from safetensor_reader import PARENT_FILENAME, PARENT_REPO, PARENT_REVISION


def accepted(engine, vk, context, commitment, numerator, proof):
    result = subprocess.run(
        [engine, "verify", vk, context, commitment, str(numerator), proof],
        capture_output=True, text=True,
    )
    if result.returncode == 2:
        return False
    if result.returncode:
        raise RuntimeError(f"proofengine exited {result.returncode}: {result.stderr.strip()}")
    return True


def check_proofs(pair, bundle: Path, trust: Path, engine: Path):
    # Verify and hash the same bounded copies. Proofs arrive separately from the caller's trust.
    with tempfile.TemporaryDirectory() as tmp:
        frozen = Path(tmp)
        for name, source, limit in (("verifying.key", trust, 65536), ("bf16.proof", bundle, 2048),
                                    ("fp8.proof", bundle, 2048)):
            with (source / name).open("rb") as stream:
                contents = stream.read(limit + 1)
            if not 0 < len(contents) <= limit:
                raise ValueError(f"invalid {name} size")
            (frozen / name).write_bytes(contents)
        vk_sha256 = hashlib.sha256((frozen / "verifying.key").read_bytes()).hexdigest()
        if vk_sha256 != (trust / "verifying.key.sha256").read_text().strip():
            raise ValueError("verification key differs from the selected trust pin")
        return check_statements(pair, frozen, engine, vk_sha256)


def check_statements(pair, bundle: Path, engine: Path, vk_sha256: str):
    vk = bundle / "verifying.key"
    projections = [project(tensor) for tensor in pair]
    report = {"relation": "WCM-SMOLLM2-Q16-V1", "scheme": "Groth16/BN254",
              "verification_key_sha256": vk_sha256, "artifact_digest_recipe": "wcm-artifact-digest/v1",
              "inventory_filename": PARENT_FILENAME, "upstream": PARENT_REPO, "revision": PARENT_REVISION,
              "tensor": TENSOR, "shape": list(SHAPE), "quantization_checked_elements": SHAPE[0],
              "projected_indices": [0, 1, 2, 3], "coefficients": list(COEFFICIENTS),
              "denominator": 65536, "releases": {}}
    for label, tensor, projection in zip(("bf16", "fp8"), pair, projections, strict=True):
        proof = bundle / f"{label}.proof"
        valid = accepted(engine, vk, tensor.wcm_weights_hash, projection.commitment, projection.numerator, proof)
        if not valid:
            raise ValueError(f"{label} proof did not verify for the measured release and projection")
        report["releases"][label] = {
            "checkpoint_sha256": tensor.file_sha256, "size": tensor.file_size,
            "weights_hash": tensor.wcm_weights_hash, "tensor_sha256": hashlib.sha256(tensor.data).hexdigest(),
            "q16_values": list(projection.values), "public_commitment": projection.commitment,
            "projection_numerator": projection.numerator, "proof_sha256": hashlib.sha256(proof.read_bytes()).hexdigest(),
        }
    a, b = pair
    pa, pb = projections
    # The third case varies only the release context. The fourth varies only the commitment.
    cases = [
        (a.wcm_weights_hash, pa.commitment, pa.numerator, "fp8", "substituted proof"),
        (a.wcm_weights_hash, pa.commitment, pa.numerator + 1, "bf16", "changed output"),
        (b.wcm_weights_hash, pa.commitment, pa.numerator, "bf16", "changed release"),
        (a.wcm_weights_hash, pb.commitment, pa.numerator, "bf16", "changed weight commitment"),
    ]
    for context, commitment, result, label, reason in cases:
        if accepted(engine, vk, context, commitment, result, bundle / f"{label}.proof"):
            raise ValueError(f"unexpected proof acceptance for {reason}")
    report["refused"] = [case[-1] for case in cases]
    return report


def create(parent: Path, fp8: Path, bundle: Path, trust: Path, engine: Path) -> None:
    if bundle.exists() or trust.exists():
        raise FileExistsError("choose new bundle and trust directories")
    # The directories are staged next to their destinations, on the same filesystem.
    with (tempfile.TemporaryDirectory(dir=bundle.parent) as work,
          tempfile.TemporaryDirectory(dir=trust.parent) as trust_work):
        scratch = Path(work)
        stage, pins = scratch / "bundle", Path(trust_work) / "trust"
        pins.mkdir()
        pair = prepare(parent, fp8, stage, pins / "role-keys.json")
        pk, vk = scratch / "proving.key", pins / "verifying.key"
        subprocess.run([engine, "setup", pk, vk], check=True)
        (pins / "verifying.key.sha256").write_text(hashlib.sha256(vk.read_bytes()).hexdigest() + "\n", encoding="ascii")
        for label, tensor in zip(("bf16", "fp8"), pair, strict=True):
            projection = project(tensor)
            witness = scratch / "values.bin"
            witness.write_bytes(projection.encoded)
            subprocess.run([engine, "prove", pk, tensor.wcm_weights_hash, witness,
                            str(projection.numerator), stage / f"{label}.proof"], check=True)
        report = check_proofs(pair, stage, pins, engine)
        (stage / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        pins.rename(trust)
        try:
            stage.rename(bundle)
        except OSError:
            trust.rename(pins)
            raise


def replay(parent: Path, fp8: Path, bundle: Path, trust: Path, engine: Path):
    pair = verify(parent, fp8, bundle, trust / "role-keys.json")
    report = check_proofs(pair, bundle, trust, engine)
    if report != json.loads((bundle / "report.json").read_bytes()):
        raise ValueError("report differs from independently recomputed evidence")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("create", "verify"))
    for arg in ("parent", "fp8", "bundle", "trust", "engine"):
        parser.add_argument(f"--{arg}", required=True, type=Path)
    args = parser.parse_args()
    paths = (args.parent, args.fp8, args.bundle, args.trust, args.engine.resolve(strict=True))
    if args.command == "create":
        create(*paths)
        print("Created and verified both WCM proofs.")
    else:
        print(json.dumps(replay(*paths), indent=2))


if __name__ == "__main__":
    main()
