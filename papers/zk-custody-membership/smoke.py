"""Exercise the real CLI using fresh setup and separate public-file verification.

Standard library only. No network or VM operations. The private demo directory
must not be published; public-only/ contains the recipient verification inputs.
"""
from __future__ import annotations

import argparse
import copy
import json
import os
from pathlib import Path
import shutil
import subprocess


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    out = args.out.resolve()
    out.mkdir(parents=False, exist_ok=False)
    env = dict(os.environ, GOMAXPROCS="2")

    def invoke(arguments, cwd=out):
        return subprocess.run([str(binary), *map(str, arguments)], cwd=cwd,
                              env=env, capture_output=True, timeout=180)

    demo = out / "demo-private-and-public"
    generated = invoke(["demo", "--out", demo])
    if generated.returncode:
        raise RuntimeError("Fresh demo failed: " + generated.stderr.decode(errors="replace"))
    metrics = json.loads(generated.stdout)
    public = out / "public-only"
    shutil.copytree(demo / "public", public)
    original = json.loads((public / "bundle-01.json").read_bytes())
    cases = []

    def check(name, bundle="bundle-01.json", expected="expected-01.json",
              vk="verifying-key.bin", want="verified-historical-custody-proof", exit_code=0):
        run = invoke(["verify", "--bundle", bundle, "--expected", expected,
                      "--trust", "trust.json", "--vk", vk], public)
        answer = json.loads(run.stdout)
        assert run.returncode == exit_code, (name, run.returncode, run.stderr)
        assert answer["status"] == want, (name, answer)
        assert answer["proof_valid"] == (exit_code == 0), (name, answer)
        assert answer["current_authorization"] == "unestablished", answer
        assert answer["model_execution"] == "unestablished", answer
        cases.append({"name": name, "exit_code": run.returncode, "result": answer})

    check("fresh-public-proof-01")
    check("fresh-public-proof-02", "bundle-02.json", "expected-02.json")
    fresh = out / "fresh-proof.bin"
    proved = invoke(["prove", "--setup", demo / "private/setup", "--statement",
                     public / "expected-01.json", "--witness", demo / "private/witness-01.json",
                     "--out", fresh])
    assert proved.returncode == 0, proved.stderr
    fresh_bundle = copy.deepcopy(original)
    fresh_bundle["proof_hex"] = fresh.read_bytes().hex()
    assert fresh_bundle["proof_hex"] != original["proof_hex"], "expected randomized new proof"
    (public / "fresh-proof-bundle.json").write_bytes(encode(fresh_bundle))
    check("fresh-prover-command-public-verification", "fresh-proof-bundle.json")

    mutations = []
    b = copy.deepcopy(original); b["approvals"] = b["approvals"][:1]
    mutations.append(("missing-holder", b, "authorization-invalid"))
    b = copy.deepcopy(original); b["approvals"][1] = copy.deepcopy(b["approvals"][0])
    mutations.append(("repeated-holder", b, "authorization-invalid"))
    b = copy.deepcopy(original); b["approvals"][0]["signature_hex"] = "00" * 64
    mutations.append(("altered-signature", b, "authorization-invalid"))
    b = copy.deepcopy(original); b["statement"]["request_digest"] = "sha256:" + "00" * 32
    mutations.append(("different-request", b, "statement-mismatch"))
    b = copy.deepcopy(original); b["statement"]["challenge"] = "00" * 32
    mutations.append(("different-challenge", b, "statement-mismatch"))
    b = copy.deepcopy(original)
    b["proof_hex"] = json.loads((public / "bundle-02.json").read_bytes())["proof_hex"]
    mutations.append(("proof-for-other-release", b, "proof-invalid"))
    b = copy.deepcopy(original); proof = bytearray.fromhex(b["proof_hex"]); proof[10] ^= 1
    b["proof_hex"] = proof.hex(); mutations.append(("altered-proof", b, "proof-invalid"))
    b = copy.deepcopy(original); b["proof_hex"] += "00"
    mutations.append(("trailing-proof-data", b, "proof-invalid"))
    b = copy.deepcopy(original); proof = bytearray.fromhex(b["proof_hex"])
    proof[192:196] = b"\xff" * 4; b["proof_hex"] = proof.hex()
    mutations.append(("oversized-proof-internal-count", b, "proof-invalid"))
    for name, bundle, status in mutations:
        filename = name + ".json"
        (public / filename).write_bytes(encode(bundle))
        check(name, filename, want=status, exit_code=1)
    for name, raw in [("malformed-json", b"{oops"), ("oversized-json", b" " * 32769),
                      ("duplicate-member", encode(original).replace(b'{', b'{"format":"wrong",', 1))]:
        filename = name + ".json"
        (public / filename).write_bytes(raw)
        check(name, filename, want="malformed-input", exit_code=2)
    bad_vk = bytearray((public / "verifying-key.bin").read_bytes()); bad_vk[10] ^= 1
    (public / "foreign-key.bin").write_bytes(bad_vk)
    check("unpinned-verifying-key", vk="foreign-key.bin", want="invalid-trust-configuration", exit_code=1)
    for filename in public.iterdir():
        assert not any(token in filename.name for token in ("witness", "proving-key", "setup"))
    report = {"format": "wcm/zk-cli-validation/v1", "metrics": metrics, "cases": cases,
              "passed": len(cases), "scope": "fresh local single-party setup; synthetic statements; no live authority or inference"}
    (out / "results.json").write_bytes(encode(report))
    print(json.dumps({"passed": len(cases), "fresh_proofs": 3, "metrics": metrics}, indent=2))


if __name__ == "__main__":
    main()
