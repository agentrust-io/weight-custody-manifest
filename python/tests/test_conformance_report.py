import json
from pathlib import Path

import jsonschema

from wcm.cli import main
from wcm.conformance import load_vectors, run_reference
from wcm.conformance_report import corpus_identity, report_document


def schema():
    for parent in Path(__file__).resolve().parents:
        candidate = parent / "schema/wcm-conformance-report-v1.schema.json"
        if candidate.exists():
            return json.loads(candidate.read_text())
    raise AssertionError("schema missing")


def test_reference_json_reconciles_with_text(capsys):
    report = run_reference(level="L4")
    assert main(["conformance", "--level", "L4", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    jsonschema.validate(data, schema())
    assert data["total"] == data["passed"] == report.levels[0].total
    assert data["source"] == "reference-self-test"
    assert data["selected_level"] == "L4"
    assert main(["conformance", "--level", "L4"]) == 0
    assert "reference self-test" in capsys.readouterr().out


def test_external_missing_extra_and_nonstring_identity(tmp_path, capsys):
    vectors = load_vectors(level="L4")
    results = [{"id": v["id"], "verdict": v["expect"],
                **({"code": v["code"]} if v["expect"] == "reject" else {})}
               for v in vectors]
    path = tmp_path / "results.json"
    for rows, expected in [(results, 0), (results[:-1], 1),
                           (results + [{"id": "foreign", "verdict": "accept"}], 1)]:
        path.write_text(json.dumps({"implementation": "other/v1", "results": rows}))
        assert main(["conformance", "--level", "L4", "--json", "--results", str(path)]) == expected
        data = json.loads(capsys.readouterr().out)
        jsonschema.validate(data, schema())
        assert data["source"] == "external-results"
        assert data["ok"] is (expected == 0)


def test_live_status_does_not_change_scored_result():
    report = run_reference(level="L4")
    first = report_document(report, implementation="reference", external=False)
    report.live.append(("vendor-test", False, "expired at wall-clock time"))
    second = report_document(report, implementation="reference", external=False)
    assert first["levels"] == second["levels"]
    assert first["ok"] == second["ok"]
    assert second["live_capture_evaluation"]["affects_score"] is False
    jsonschema.validate(second, schema())


def test_corpus_digest_commits_to_bytes_and_trust_roots(tmp_path, monkeypatch):
    import wcm.conformance_report as module
    (tmp_path / "vectors/x").mkdir(parents=True)
    (tmp_path / "roots").mkdir()
    vector = tmp_path / "vectors/x/a.json"
    root = tmp_path / "roots/root.pem"
    vector.write_bytes(b'{"x":1}')
    root.write_bytes(b'root one')
    monkeypatch.setattr(module, "vectors_dir", lambda: tmp_path / "vectors")
    a = corpus_identity()
    assert a == corpus_identity()
    root.write_bytes(b'root two')
    b = corpus_identity()
    assert a["sha256"] != b["sha256"]
    vector.write_bytes(b'{"x":2}')
    assert b["sha256"] != corpus_identity()["sha256"]
    assert all(str(tmp_path) not in entry["path"] for entry in a["files"])


def test_list_with_json_is_refused(capsys):
    assert main(["conformance", "--json", "--list-codes"]) == 1
    assert not capsys.readouterr().out
