"""Executable encoding groundwork, deliberately not a ZK proof test."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools/zk_custody_statement.py"
if not TOOL.exists():
    pytest.skip("source-only ZK proposal tool is not shipped in the SDK", allow_module_level=True)
spec = importlib.util.spec_from_file_location("zk_statement_tool", TOOL)
assert spec and spec.loader
statement = importlib.util.module_from_spec(spec)
spec.loader.exec_module(statement)
VECTORS = json.loads((ROOT / "conformance/proposals/zk-custody/statement-vectors.json").read_text())
BASE_BYTES = bytes.fromhex(VECTORS["cases"][0]["canonical_json_hex"])
BASE = json.loads(BASE_BYTES)


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c:c["id"])
def test_frozen_encoding_vectors(case):
    raw = bytes.fromhex(case["canonical_json_hex"])
    if not case["encoding_accepted"]:
        with pytest.raises(ValueError): statement.parse_canonical(raw)
        return
    parsed = statement.parse_canonical(raw)
    # Independent ASCII-only encoder and preimage construction, not the SDK JCS.
    alternate = json.dumps(parsed, ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")
    assert alternate == raw
    assert statement.encode_public_inputs(dict(reversed(list(parsed.items())))) == raw
    independent = hashlib.sha256(b"WCM-ZK-CUSTODY-STATEMENT\x00proposal-v1\x00"+alternate).hexdigest()
    assert statement.statement_digest(raw) == case["statement_digest"] == "sha256:"+independent


def test_every_variable_field_has_a_distinct_bound_mutation():
    valid = [c for c in VECTORS["cases"] if c["encoding_accepted"]]
    changed = {c["changed_field"] for c in valid if "changed_field" in c}
    assert changed == set(BASE)-{"profile","claim_type"}
    assert len({c["statement_digest"] for c in valid}) == len(valid)
    assert VECTORS["public_input_order"] == list(statement.PUBLIC_INPUT_ORDER) == sorted(BASE)
    for c in valid[1:]:
        parsed = json.loads(bytes.fromhex(c["canonical_json_hex"]))
        assert {k for k in parsed if parsed[k]!=BASE[k]} == {c["changed_field"]}


def test_example_has_no_raw_release_identifier_or_witness():
    assert not set(BASE)&{"weights_hash","manifest_hash","lease_id","release_id","witness","release_descriptor","release_name"}
    assert BASE["proof_system"].startswith("unregistered-")
    assert BASE["commitment_profile"].startswith("unregistered-")
    assert (ROOT / "conformance/proposals/zk-custody/example.canonical.json").read_bytes() == BASE_BYTES


@pytest.mark.parametrize("epoch", ["0","9007199254740991"])
def test_integer_string_endpoints(epoch):
    value=copy.deepcopy(BASE);value["epoch"]=epoch
    assert statement.parse_canonical(statement.encode_public_inputs(value))["epoch"]==epoch


@pytest.mark.parametrize("raw", [b"",b"x"*16385,b"\xff",b"["*1100+b"]"*1100])
def test_bounded_parser_errors_are_value_errors(raw):
    with pytest.raises(ValueError):statement.parse_canonical(raw)


def test_cli_never_claims_proof_or_authorization(tmp_path):
    path=tmp_path/"statement.json";path.write_bytes(BASE_BYTES)
    result=subprocess.run([sys.executable,str(TOOL),str(path)],capture_output=True,text=True)
    assert result.returncode==0
    value=json.loads(result.stdout)
    assert value["status"]=="encoding-only"
    assert value["proof_verified"] is False and value["authorization_established"] is False
    path.write_bytes(BASE_BYTES+b"\n")
    bad=subprocess.run([sys.executable,str(TOOL),str(path)],capture_output=True,text=True)
    assert bad.returncode==2 and not bad.stdout and "Invalid statement encoding" in bad.stderr


def test_cli_bounds_the_read_before_parsing(monkeypatch, capsys, tmp_path):
    import io

    path = tmp_path / "oversized.json"
    requested = []

    class GuardedReader(io.BytesIO):
        def read(self, size=-1):
            assert size == statement.MAX_BYTES + 1, "CLI attempted an unbounded or oversized read"
            requested.append(size)
            return super().read(size)

    def open_guarded(self, mode):
        assert self == path and mode == "rb"
        return GuardedReader(b"x" * (statement.MAX_BYTES * 2))

    monkeypatch.setattr(statement.Path, "open", open_guarded)
    monkeypatch.setattr(sys, "argv", [str(TOOL), str(path)])
    with pytest.raises(SystemExit) as refused:
        statement.main()
    assert refused.value.code == 2
    assert requested == [statement.MAX_BYTES + 1]
    output = capsys.readouterr()
    assert not output.out and "bounded non-empty bytes" in output.err


def test_cli_refuses_oversized_file_without_success_output(tmp_path):
    path = tmp_path / "oversized.json"
    path.write_bytes(b"x" * (statement.MAX_BYTES * 2))
    result = subprocess.run([sys.executable, str(TOOL), str(path)], capture_output=True, text=True)
    assert result.returncode == 2
    assert not result.stdout
    assert "bounded non-empty bytes" in result.stderr
