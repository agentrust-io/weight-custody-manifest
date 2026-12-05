import json
from pathlib import Path
import runpy
import shutil
import subprocess
import pytest
from wcm._canonicalize import canonicalize

PYTHON_ROOT=Path(__file__).resolve().parents[1]
PROFILE=next((parent/"conformance/interop/trace-authorization"
              for parent in Path(__file__).resolve().parents
              if (parent/"conformance/interop/trace-authorization").is_dir()), None)
assert PROFILE is not None, "authorization corpus must ship in the sdist"
REPLAY=runpy.run_path(str(PYTHON_ROOT/"examples/trace_authorization.py"))["replay"]
CASES=json.loads((PROFILE/"matrix.json").read_text())["cases"]


@pytest.mark.parametrize("case",CASES,ids=lambda c:c["id"])
def test_reference_matrix(case):
    result=REPLAY(case)
    assert result["runtime_record"] == "verified"
    assert result["link"] == case["expected_link"]
    assert result["authorization_at_event_time"] == case["expected_time"]
    assert result["new_release_grant"] is False


def test_independent_encoding_and_verdicts():
    raw=json.loads((PROFILE/"decision.json").read_text())
    assert canonicalize(raw) == (PROFILE/"decision.canonical.json").read_bytes()
    assert canonicalize(raw,exclude_none=False) == (PROFILE/"decision.null-retained.canonical.json").read_bytes()
    assert canonicalize(raw) != canonicalize(raw,exclude_none=False)
    node=shutil.which("node")
    if not node:pytest.skip("Node.js is needed only for the independent interoperability reader")
    result=subprocess.run([node,str(PROFILE/"verify.mjs")],check=True,text=True,capture_output=True)
    assert json.loads(result.stdout) == [{"id":c["id"],**REPLAY(c)} for c in CASES]


def test_tampered_decision_is_rejected_even_with_updated_reference(tmp_path):
    shutil.copytree(PROFILE,tmp_path/"case");p=tmp_path/"case/decision.json"
    raw=json.loads(p.read_text());raw["expires_at"]="2027-12-01T00:01:00Z";p.write_text(json.dumps(raw))
    assert REPLAY({"reference_from_decision":True},tmp_path/"case")["link"] == "signature-invalid"


def test_tampered_time_evidence_cannot_establish_execution_time(tmp_path):
    shutil.copytree(PROFILE,tmp_path/"case");p=tmp_path/"case/time-evidence.json"
    raw=json.loads(p.read_text());raw["event_time"]="2026-12-01T00:00:20Z";p.write_text(json.dumps(raw))
    result=REPLAY(CASES[0],tmp_path/"case")
    assert result["link"] == "verified" and result["authorization_at_event_time"] == "untrusted-time-evidence"
