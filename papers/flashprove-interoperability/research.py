"""Pinned offline FlashProve compatibility research, outside the WCM runtime."""
from __future__ import annotations
import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import types

REVISION = "9e2bdd8ff5bf9c62f18263d7dac189b0400b260c"
HEX = re.compile(r"[0-9a-f]{64}\Z")
ROOT = Path(__file__).resolve().parent


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path, limit):
    with Path(path).open("rb") as source:
        raw = source.read(limit + 1)
    if not raw or len(raw) > limit:
        raise ValueError("input exceeds fixed bound")
    return raw


def pins():
    return json.loads(read(ROOT / "upstream-lock.json", 32768))


def check_files(upstream, paths):
    root = Path(upstream).resolve(strict=True)
    lock = pins()
    result = {}
    for name in paths:
        path = (root / name).resolve(strict=True)
        if not path.is_relative_to(root):
            raise ValueError("file escapes the pinned public source root")
        entry = lock["files"][name]
        raw = read(path, entry["bytes"])
        if len(raw) != entry["bytes"] or sha(raw) != entry["sha256"]:
            raise ValueError("pinned public file differs: " + name)
        result[name] = raw
    return result


def verify_toy(upstream):
    """Run unmodified upstream Python arithmetic, on the pinned false toy only.

    This is the secondary verifier's function API. Parameters and source bytes
    are independently pinned here, never read from a submitted proof package.
    """
    lock = pins()
    files = check_files(upstream, lock["toy_files"])
    def module(name, path):
        result = types.ModuleType(name)
        result.__file__ = str(Path(upstream) / path)
        # Execute exactly the hash-checked source, never an unpinned bytecode cache.
        sys.modules[name] = result
        exec(compile(files[path], result.__file__, "exec"), result.__dict__)
        return result
    old_argv, old_path = sys.argv[:], sys.path[:]
    old_rules = sys.modules.get("format_rules")
    try:
        sys.argv = ["pinned-toy-check", str(Path(upstream)/"docs/format")]
        module("format_rules", "docs/format/format_rules.py")
        checker = module("wcm_pinned_flashprove_toy", "tests/new/second/toy_check.py")
        raw = files[lock["toy_parameters"]]
        started = time.perf_counter()
        try:
            checker.verify(checker.parse_parameters(raw), raw,
                           files[lock["toy_configuration"]], files[lock["toy_proof"]], [])
            status, reason = "valid", "ACCEPTED"
        except checker.Refused as error:
            status, reason = "invalid", str(error)
        return dict(arithmetic=status, reason=reason,
                    elapsed_ms=round((time.perf_counter()-started)*1000,3),
                    relation="toy-product-a_i*b_i=c_i", decoding="not-applicable",
                    scope="upstream-secondary-Python-verifier-under-pinned-parameters",
                    source_revision=REVISION, proof_sha256=sha(files[lock["toy_proof"]]),
                    expected_arithmetic="invalid", expected_reason="BASE: the linear check fails",
                    inference_claim="unestablished", event_time="unknown")
    finally:
        sys.argv, sys.path = old_argv, old_path
        sys.modules.pop("wcm_pinned_flashprove_toy", None)
        if old_rules is None:
            sys.modules.pop("format_rules", None)
        else:
            sys.modules["format_rules"] = old_rules


def verify_model(upstream, binary=None, binary_sha256=None):
    """Optional actual cp_verify invocation, with independent fixture/binary pins."""
    lock = pins()
    check_files(upstream, lock["model_files"])
    result = dict(arithmetic="unestablished", relation="synthetic-integer-model",
                  commitment=lock["model_commitment"], decoding="integer-greedy-argmax",
                  event_time="unknown", source_revision=REVISION,
                  verifier_binary_sha256=None, exit_code=None, last_line=None)
    if binary is None:
        return dict(result, missing_input="independently-built-and-pinned-cp_verify; upstream requires Linux and g++13+; no native verifier available")
    if not isinstance(binary_sha256,str) or not HEX.fullmatch(binary_sha256):
        raise ValueError("an independent verifier binary SHA-256 pin is required")
    binary = Path(binary).resolve(strict=True)
    if sha(read(binary,64*1024*1024)) != binary_sha256:
        raise ValueError("verifier binary pin differs")
    fixture = Path(upstream).resolve() / "examples/accepted-proof"
    command = [str(binary), str(fixture/"config"), str(fixture/"ivk"),
               str(fixture/"example.req"),str(fixture/"example.y"),str(fixture/"example.proof"),
               "-id",lock["model_commitment"]]
    # Temporary files bound retained output without letting a process fill RAM.
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        started=time.perf_counter()
        done=subprocess.run(command,stdout=output,stderr=errors,timeout=120,check=False)
        output.seek(0); raw=output.read(1024*1024+1)
        errors.seek(0); error_raw=errors.read(32769)
    if len(raw)>1024*1024 or len(error_raw)>32768:
        raise ValueError("verifier output exceeds bound")
    lines=raw.decode("utf-8",errors="strict").splitlines()
    summaries=[s for s in lines if s.startswith("result-v1 ")]
    result.update(exit_code=done.returncode,last_line=lines[-1] if lines else "",
                  verifier_binary_sha256=binary_sha256,elapsed_ms=round((time.perf_counter()-started)*1000,3),
                  covered=[s for s in lines if s.startswith("covered:")],result_v1=summaries,
                  stdout_sha256=sha(raw),stderr_sha256=sha(error_raw))
    if done.returncode==0 and result["last_line"]=="YES" and len(summaries)==1:
        pairs=[part.split("=",1) for part in summaries[0].split()[1:]]
        if any(len(p)!=2 for p in pairs) or len({p[0] for p in pairs})!=len(pairs):
            raise ValueError("malformed verifier result")
        values=dict(pairs)
        expected={"status":"0","claim":"exact-match","id":lock["model_commitment"],
                  "r":"60","e":"64","T":"64","tokens":"61..63","y":"yes","policy":"exact-match"}
        if any(values.get(k)!=v for k,v in expected.items()) or not HEX.fullmatch(values.get("build","")):
            raise ValueError("verifier result does not match pinned expected statement")
        result.update(arithmetic="valid",verifier_source_build=values["build"])
    elif done.returncode==1 and result["last_line"].startswith("NO:"):
        result["arithmetic"]="invalid"
    return result


@dataclass(frozen=True)
class Binding:
    """Recipient-admin input after independent authentication, never proof input."""
    authority_record: str
    release: str
    representation: str
    commitment: str
    decoding: str


@dataclass(frozen=True)
class Approval:
    """Recipient-admin policy/time input; bounds cover current decision time."""
    authority_record: str
    not_before: int
    deadline: int
    earliest: int
    latest: int
    clock_source: str


def assess(observation, *, release, representation, decoding, binding=None, approval=None):
    """Pure comparison, not cryptographic verification or a serving decision.

    Observation comes from verify_model, or explicitly labelled unit-policy tests.
    Even a complete match establishes only this committed integer representation.
    It never establishes equivalence with a floating-point source model.
    """
    arithmetic=observation["arithmetic"]
    if arithmetic not in ("valid","invalid","unestablished"):
        raise ValueError("unknown arithmetic status")
    relation=observation.get("relation")
    release_status="unestablished"
    if binding is not None and binding.authority_record:
        release_status="matched" if (binding.release==release and binding.representation==representation
                          and binding.commitment==observation.get("commitment")) else "unmatched"
    decoding_status="matched" if decoding==observation.get("decoding") else "unmatched"
    if binding is not None and binding.decoding!=decoding:
        decoding_status="unmatched"
    reason="permission-unestablished"
    if approval is not None and approval.authority_record and approval.clock_source:
        values=(approval.not_before,approval.deadline,approval.earliest,approval.latest)
        if any(type(v) is not int or v<0 or v>2**53-1 for v in values) or not approval.not_before<approval.deadline or approval.earliest>approval.latest:
            reason="trusted-time-unestablished"
        elif approval.earliest<approval.not_before or approval.latest>=approval.deadline:
            reason="expired-or-uncertain"
        elif arithmetic!="valid":
            reason="arithmetic-not-established-valid"
        elif release_status!="matched":
            reason="release-not-matched"
        elif decoding_status!="matched":
            reason="decoding-not-matched"
        elif relation!="synthetic-integer-model":
            reason="unsupported-inference-relation"
        else:
            reason="policy-comparison-satisfied"
    return dict(historical_arithmetic=arithmetic,release_binding=release_status,
                decoding=decoding_status,current_use="comparison-only" if reason=="policy-comparison-satisfied" else "refused",
                acceptance_reason=reason,event_time=observation.get("event_time","unknown"),
                exact_source_inference="unestablished",hardware_execution="unestablished")


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--upstream",type=Path,required=True)
    parser.add_argument("--binary",type=Path)
    parser.add_argument("--binary-sha256")
    parser.add_argument("--out",type=Path,required=True)
    args=parser.parse_args()
    toy=verify_toy(args.upstream)
    if toy["arithmetic"]!="invalid" or toy["reason"]!=toy["expected_reason"]:
        raise RuntimeError("pinned negative control gave an unexpected verdict")
    model=verify_model(args.upstream,args.binary,args.binary_sha256)
    release=json.loads(read(ROOT / "release-fixture.json", 32768))
    if "sha256:"+sha(release["artifact_text"].encode()) != release["manifest"]["weights_hash"]:
        raise ValueError("synthetic release artifact digest differs")
    result=dict(toy=toy,model=model,release_fixture=release["manifest"]["weights_hash"],compatibility=assess(model,release=release["manifest"]["weights_hash"],
                  representation="unestablished",decoding="integer-greedy-argmax"),
                production_dependency=False,provider_affiliation=False)
    args.out.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(result,sort_keys=True))

if __name__=="__main__":
    main()
