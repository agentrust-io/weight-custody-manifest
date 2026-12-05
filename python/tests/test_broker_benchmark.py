import importlib.util
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "examples/benchmark_broker.py"
spec = importlib.util.spec_from_file_location("broker_benchmark", SCRIPT)
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)


def test_actual_broker_roundtrip_and_keyless_renewal():
    result = bench.run_benchmark(SCRIPT.parent / "benchmark-data/manifest.json", iterations=3, warmups=1)
    assert result["ok"] and result["synthetic_evidence"]
    assert len(result["rows"]) == 4
    for row in result["rows"]:
        assert row["unique_challenges"] == row["unique_recipient_keys"] == 4
        assert len(row["samples"]) == 3 and not row["failures"]
        assert row["broker_ms"]["median"] >= 0
        assert row["broker_ms"]["p95_nearest_rank"] >= row["broker_ms"]["median"]
        for sample in row["samples"]:
            assert sample["verified"] and sample["replay_refused"]
            assert sample["broker_ms"] >= 0 and sample["local_cycle_with_checks_ms"] >= sample["broker_ms"]
            assert sample["request_json_bytes"] > 0 and sample["response_json_bytes"] > 0
            assert (sample["sealed_payload_bytes"] == 0) == (row["operation"] == "signed-keyless-renewal")


@pytest.mark.parametrize("iterations,warmups",[(0,1),(-1,0),(True,0),(1,-1),(1,1001)])
def test_bad_sample_counts(iterations,warmups):
    with pytest.raises(ValueError):
        bench.run_benchmark("unused",iterations=iterations,warmups=warmups)


def test_result_verification_is_not_bypassed(monkeypatch):
    monkeypatch.setattr(bench,"open_sealed",lambda *args: b"wrong recovered key")
    result=bench.run_benchmark(SCRIPT.parent / "benchmark-data/manifest.json",iterations=1,warmups=0,mode="classical")
    assert not result["ok"]
    assert result["rows"][0]["failures"]
