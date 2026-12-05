"""Source-only research checks, collected by the existing SDK CI matrix."""
import copy
import importlib.util
import json
from fractions import Fraction
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
PAPER = ROOT / "papers/zk-audit-disclosure"
if not (PAPER / "benchmark.py").exists():
    pytest.skip("source-only disclosure research is not shipped in the SDK", allow_module_level=True)
spec = importlib.util.spec_from_file_location("disclosure_benchmark", PAPER / "benchmark.py")
assert spec and spec.loader
benchmark = importlib.util.module_from_spec(spec)
spec.loader.exec_module(benchmark)


def fixture():
    return json.loads((PAPER / "synthetic.json").read_text(encoding="utf-8"))


def test_known_counts_and_independent_metric_calculation():
    corpus = fixture()
    result = benchmark.evaluate(corpus)
    assert result == json.loads((PAPER / "results.json").read_text(encoding="utf-8"))
    expected_ties = {"exact_scores": 0, "first_rounded": 2, "second_rounded": 2,
                     "joined_rounded": 1, "minimized_policy": 4, "published_digest": 0}
    for name, fields in corpus["views"].items():
        equal = sum(tuple(row["reports"]["release-A"][f] for f in fields) ==
                    tuple(row["reports"]["release-B"][f] for f in fields) for row in corpus["inputs"])
        assert equal == expected_ties[name]
        row = result["views"][name]
        assert row["ties"] == equal
        assert row["distinguishable_fraction"] == float(Fraction(4-equal,4))
        assert Fraction(row["identification_numerator"],row["identification_denominator"]) == Fraction(8-equal,8)
        assert row["equal_prior_identification_accuracy"] == float(Fraction(8-equal,8))


def test_regeneration_is_exact():
    subprocess.run([sys.executable, str(PAPER / "generate.py"), "--check"], check=True)


def test_observer_only_receives_selected_public_fields():
    result = benchmark.evaluate(fixture())
    for row in result["views"]["minimized_policy"]["per_input"]:
        for report in row["public_views"].values():
            assert set(report) == {"policy"}
            assert "sha256:" not in json.dumps(report)
    assert {r["input"] for r in result["views"]["joined_rounded"]["per_input"] if r["distinguishable"]} == {"input-1", "input-2", "input-4"}


def test_release_order_does_not_change_metrics():
    corpus = fixture()
    before = benchmark.evaluate(corpus)["views"]
    corpus["release_labels"].reverse()
    assert benchmark.evaluate(corpus)["views"] == before


@pytest.mark.parametrize("fault", ["duplicate-label", "duplicate-input", "unknown-report-field", "missing-report-field",
                                   "nontext-report", "unknown-view-field", "unequal-prior", "empty-inputs", "extra-top-field"])
def test_ambiguous_or_different_experiments_refused(fault):
    c = fixture()
    if fault == "duplicate-label": c["release_labels"][1] = c["release_labels"][0]
    elif fault == "duplicate-input": c["inputs"][1]["id"] = c["inputs"][0]["id"]
    elif fault == "unknown-report-field": c["inputs"][0]["reports"]["release-A"]["secret"] = "value"
    elif fault == "missing-report-field": del c["inputs"][0]["reports"]["release-A"]["policy"]
    elif fault == "nontext-report": c["inputs"][0]["reports"]["release-A"]["policy"] = 1
    elif fault == "unknown-view-field": c["views"]["extra"] = ["unknown"]
    elif fault == "unequal-prior": c["assumptions"]["release_prior"] = "0.9"
    elif fault == "empty-inputs": c["inputs"] = []
    else: c["unknown"] = "value"
    with pytest.raises(ValueError): benchmark.evaluate(c)


@pytest.mark.parametrize("text", ['{"x":1,"x":2}', '{"x":NaN}'])
def test_ambiguous_json_refused(tmp_path,text):
    p = tmp_path / "input.json"; p.write_text(text)
    with pytest.raises(ValueError): benchmark.load_json(p)
