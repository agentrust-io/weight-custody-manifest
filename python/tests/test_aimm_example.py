"""Real offline signatures; synthetic policy appraisal, no external service."""
import copy
import json
from pathlib import Path
import runpy
import shutil
import pytest

PYTHON_ROOT = Path(__file__).resolve().parents[1]
MODULE = runpy.run_path(str(PYTHON_ROOT / "examples/aimm_example.py"))
FIXTURE = Path(__file__).resolve().parent / "fixtures/aimm"


def replay(path=FIXTURE, **kwargs):
    return MODULE["replay"](path, **kwargs)


@pytest.fixture
def package(tmp_path):
    shutil.copytree(FIXTURE, tmp_path / "case")
    return tmp_path / "case"


def outcomes(report):
    return [row["result"] for row in report["rows"]]


def test_fixed_report_and_retained_evidence():
    report = replay()
    assert report == json.loads((FIXTURE / "expected-report.json").read_text())
    assert outcomes(report) == ["verified", "verified", "satisfied-simulation"]
    assert report["deployment_grant"] is False
    for row in report["rows"]:
        assert (FIXTURE / row["artifact"]).is_file()
        assert row["source_version"] == "1.0, 2026-09-07"
        assert row["scope"] and row["verifier"] and row["source"].endswith(".pdf")


def test_changed_artifact_fails_level_one(package):
    (package / "child.bin").write_bytes(b"tampered")
    assert outcomes(replay(package)) == ["failed", "failed", "unsatisfied"]


def test_missing_parent_is_incomplete(package):
    (package / "parent.manifest.json").unlink()
    assert outcomes(replay(package)) == ["verified", "incomplete", "unsatisfied"]


def test_parent_signature_is_checked_before_lineage(package):
    path = package / "parent.manifest.json"
    d = json.loads(path.read_text());d["release_terms"]["derivatives"] = "unrestricted"
    path.write_text(json.dumps(d))
    assert outcomes(replay(package)) == ["verified", "failed", "unsatisfied"]


def test_missing_appraisal_does_not_erase_valid_lower_rows(package):
    (package / "appraisal.json").unlink()
    assert outcomes(replay(package)) == ["verified", "verified", "unsatisfied"]


def test_changed_appraisal_and_expired_appraisal_are_unsatisfied(package):
    assert outcomes(replay(package, now="2026-12-04T00:00:00Z"))[-1] == "unsatisfied"
    path = package / "appraisal.json";d=json.loads(path.read_text());d["criterion"]="different";path.write_text(json.dumps(d))
    assert outcomes(replay(package))[-1] == "unsatisfied"


def test_untrusted_manifest_signer_fails(package):
    trust=json.loads((package / "trust.json").read_text());trust["builder"]=trust["appraiser"]
    (package / "trust.json").write_text(json.dumps(trust))
    assert outcomes(replay(package, trust_directory=package)) == ["failed", "failed", "unsatisfied"]
