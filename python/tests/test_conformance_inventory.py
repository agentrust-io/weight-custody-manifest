"""The generated inventory must describe the actual corpus, including drift."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import shutil
from collections import Counter

import pytest

from wcm.conformance import load_vectors

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools" / "check_conformance_inventory.py"
if not SCRIPT.is_file():
    pytest.skip("source-tree documentation tool is not included in SDK-only installs", allow_module_level=True)
spec = importlib.util.spec_from_file_location("conformance_inventory_tool", SCRIPT)
assert spec and spec.loader
inventory_tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inventory_tool)


@pytest.fixture
def checkout(tmp_path):
    shutil.copytree(ROOT / "conformance", tmp_path / "conformance")
    for name in inventory_tool.DOCUMENTS:
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, target)
    return tmp_path


def test_current_inventory_matches_loader_and_generated_docs(capsys):
    inventory = inventory_tool.build_inventory(ROOT)
    expected = Counter(vector["level"] for vector in load_vectors())
    assert {row["id"]: row["count"] for row in inventory["levels"]} == dict(expected)
    assert inventory["total_vectors"] == len(load_vectors())
    assert inventory["vendor_fixture_ids"] == sorted(v["id"] for v in load_vectors(kind="vendor"))
    assert inventory_tool.main(["--check"]) == 0
    assert not capsys.readouterr().err


@pytest.mark.parametrize("change", ["add", "remove"])
def test_changed_corpus_reports_level_and_all_stale_documents(checkout, capsys, change):
    path = next((checkout / "conformance/vectors/lineage").glob("*.json"))
    inventory = inventory_tool.build_inventory(checkout)
    count = next(row["count"] for row in inventory["levels"] if row["id"] == "L4")
    if change == "remove":
        path.unlink()
        expected_count = count - 1
    else:
        vector = json.loads(path.read_text(encoding="utf-8"))
        vector["id"] = "inventory-test-additional-lineage"
        (path.parent / "inventory-added.json").write_text(json.dumps(vector), encoding="utf-8")
        expected_count = count + 1
    assert inventory_tool.main(["--root", str(checkout), "--check"]) == 1
    result = capsys.readouterr()
    assert f"L4={expected_count}" in result.err
    assert "out of date: conformance/inventory.json" in result.err
    for name in inventory_tool.DOCUMENTS:
        assert f"out of date: {name}" in result.err
    assert inventory_tool.main(["--root", str(checkout), "--write"]) == 0
    assert inventory_tool.main(["--root", str(checkout), "--check"]) == 0


def test_content_change_updates_identity_without_changing_count(checkout, capsys):
    before = inventory_tool.build_inventory(checkout)
    path = next((checkout / "conformance/vectors/lineage").glob("*.json"))
    vector = json.loads(path.read_text(encoding="utf-8"))
    vector["description"] = "changed inventory test description"
    path.write_text(json.dumps(vector), encoding="utf-8")
    after = inventory_tool.build_inventory(checkout)
    assert after["total_vectors"] == before["total_vectors"]
    assert after["corpus_digest"] != before["corpus_digest"]
    assert inventory_tool.main(["--root", str(checkout)]) == 1
    result = capsys.readouterr()
    assert "out of date: conformance/README.md" in result.err
    assert "out of date: docs/conformance.md" in result.err


def test_formatting_and_line_endings_do_not_change_identity(checkout):
    before = inventory_tool.build_inventory(checkout)
    path = next((checkout / "conformance/vectors/lineage").glob("*.json"))
    vector = json.loads(path.read_text(encoding="utf-8"))
    path.write_bytes((json.dumps(vector, ensure_ascii=False, indent=4) + "\n").replace("\n", "\r\n").encode("utf-8"))
    assert inventory_tool.build_inventory(checkout) == before


def test_removed_vendor_fixture_is_removed_from_generated_ids(checkout):
    path = checkout / "conformance/vectors/vendor/accept-tdx-gcp-seam15-nonce-digest.json"
    vector_id = json.loads(path.read_text(encoding="utf-8"))["id"]
    path.unlink()
    assert inventory_tool.main(["--root", str(checkout), "--write"]) == 0
    generated = (checkout / "conformance/README.md").read_text(encoding="utf-8")
    block = generated.split(inventory_tool.BEGIN)[1].split(inventory_tool.END)[0]
    assert vector_id not in block
    assert "archived offline inputs" in block
    assert inventory_tool.main(["--root", str(checkout), "--check"]) == 0


def test_missing_markers_are_an_error_before_any_write(checkout, capsys):
    path = checkout / "docs/conformance.md"
    path.write_text(path.read_text().replace(inventory_tool.BEGIN, ""), encoding="utf-8")
    original = (checkout / "conformance/inventory.json").read_bytes()
    assert inventory_tool.main(["--root", str(checkout), "--write"]) == 1
    assert "expected exactly one" in capsys.readouterr().err
    assert (checkout / "conformance/inventory.json").read_bytes() == original


@pytest.mark.parametrize("fault", ["duplicate-id", "unknown-level", "kind-mismatch", "duplicate-json-member"])
def test_ambiguous_or_inconsistent_fixture_is_refused(checkout, capsys, fault):
    path = next((checkout / "conformance/vectors/lineage").glob("*.json"))
    vector = json.loads(path.read_text(encoding="utf-8"))
    if fault == "duplicate-id":
        (path.parent / "duplicate.json").write_text(json.dumps(vector), encoding="utf-8")
    elif fault == "unknown-level":
        vector["level"] = "L99"
        path.write_text(json.dumps(vector), encoding="utf-8")
    elif fault == "kind-mismatch":
        vector["kind"] = "manifest"
        path.write_text(json.dumps(vector), encoding="utf-8")
    else:
        path.write_text('{"id":"a","id":"b"}', encoding="utf-8")
    assert inventory_tool.main(["--root", str(checkout), "--check"]) == 1
    assert "conformance inventory:" in capsys.readouterr().err


def test_stale_index_summary_is_detected_and_refreshed(checkout, capsys):
    path = checkout / "docs/index.md"
    expected = path.read_text(encoding="utf-8")
    path.write_text(expected.replace("portable conformance vectors", "stale corpus summary"), encoding="utf-8")
    assert inventory_tool.main(["--root", str(checkout), "--check"]) == 1
    result = capsys.readouterr()
    assert "out of date: docs/index.md" in result.err
    assert "out of date: docs/conformance.md" not in result.err
    assert inventory_tool.main(["--root", str(checkout), "--write"]) == 0
    assert path.read_text(encoding="utf-8") == expected
    assert inventory_tool.main(["--root", str(checkout), "--check"]) == 0
