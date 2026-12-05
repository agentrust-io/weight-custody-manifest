"""Portable fixed-byte observations, no hardware/runtime completeness claim."""
import json
from pathlib import Path
from datetime import datetime
from unittest.mock import patch
import shutil
import subprocess
import pytest
from wcm._canonicalize import canonicalize
from wcm._challenge import ChallengeStore
from wcm.model_memory import ModelMemoryBaseline, ModelMemoryObservation, ModelMemoryVerifier

PROFILE = next((parent / "conformance/profiles/model-memory-observation"
                for parent in Path(__file__).resolve().parents
                if (parent / "conformance/profiles/model-memory-observation").is_dir()), None)
assert PROFILE is not None, "portable model-memory corpus must ship in the sdist"
INDEX = json.loads((PROFILE / "index.json").read_text())


def verifier(case):
    store=ChallengeStore(ttl_seconds=30,now=lambda:datetime.fromisoformat(INDEX["challenge_issued_at"]))
    with patch("wcm._challenge.secrets.token_hex",return_value=INDEX["challenge_nonce"]):
        assert store.issue().nonce == INDEX["challenge_nonce"]
    return ModelMemoryVerifier(baseline=ModelMemoryBaseline.model_validate_json((PROFILE / case["baseline"]).read_text()), observer_public_key_b64url=case.get("observer_public_key_b64url",INDEX["observer_public_key_b64url"]), transport_public_key=case.get("transport_public_key",INDEX["transport_public_key"]), challenge_store=store)


def observe(case):
    return ModelMemoryObservation.model_validate_json((PROFILE / case["observation"]).read_text())


@pytest.mark.parametrize("case",INDEX["cases"],ids=lambda c:c["id"])
def test_declared_buffer_portable_cases(case):
    assert verifier(case).verify(observe(case),challenge_nonce=INDEX["challenge_nonce"])[0] is case["expected"]


def test_acceptance_consumes_the_issued_challenge():
    case=INDEX["cases"][0];v=verifier(case)
    assert v.verify(observe(case),challenge_nonce=INDEX["challenge_nonce"])[0]
    assert not v.verify(observe(case),challenge_nonce=INDEX["challenge_nonce"])[0]


def test_canonical_known_answers_and_independent_node_reader():
    baseline=json.loads((PROFILE / "baseline.json").read_text())
    obs=json.loads((PROFILE / "accept.json").read_text());obs.pop("signature_b64url")
    assert canonicalize(baseline) == (PROFILE / "baseline.canonical.json").read_bytes()
    assert canonicalize(obs) == (PROFILE / "observation.unsigned.canonical.json").read_bytes()
    node=shutil.which("node")
    if not node: pytest.skip("Node.js is needed only for the independent interoperability reader")
    run=subprocess.run([node,str(PROFILE / "verify.mjs")],check=True,capture_output=True,text=True)
    assert json.loads(run.stdout) == [{"id":c["id"],"accepted":c["expected"]} for c in INDEX["cases"]]+[{"id":"replay","accepted":False}]
