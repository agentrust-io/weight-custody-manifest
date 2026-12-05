"""Keep the 2026 OWASP guide and its machine-readable evidence links in sync."""
import ast
import json
from pathlib import Path

import pytest


ROOT = next((parent for parent in Path(__file__).resolve().parents
             if (parent / "docs/assets/owasp-genai-2026.json").is_file()), None)
if ROOT is None:
    pytest.skip("OWASP documentation index is a repository-only asset", allow_module_level=True)
RISK_SLUGS = {
    "LLM04:2026": "llm042026-supply-chain",
    "LLM05:2026": "llm052026-data-and-model-poisoning",
}


def _test_ref_exists(node_id):
    file_name, _, function = node_id.partition("::")
    path = ROOT / file_name
    if not function.startswith("test_") or not path.resolve().is_relative_to(ROOT / "python/tests"):
        return False
    if not path.is_file():
        return False
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return any(isinstance(node, ast.FunctionDef) and node.name == function for node in tree.body)


def test_owasp_control_index_matches_documented_cases():
    guide = (ROOT / "docs/owasp-genai-2026.md").read_text(encoding="utf-8")
    index = json.loads((ROOT / "docs/assets/owasp-genai-2026.json").read_text(encoding="utf-8"))
    assert index["edition"] == 2026
    rows = index["controls"]
    assert sorted(row["risk"] for row in rows) == sorted(RISK_SLUGS)
    for row in rows:
        assert row["source"] == f"https://genai.owasp.org/llm2026/{RISK_SLUGS[row['risk']]}/"
        assert row["risk"] in guide and row["source"] in guide
        assert row["scope"] and row["outside_scope"] and row["evidence"]
        for node_id in row["evidence"]:
            assert _test_ref_exists(node_id), node_id


@pytest.mark.parametrize("node_id", [
    "python/tests/missing_control_file.py::test_missing",
    "python/tests/test_provenance.py::test_missing_control",
])
def test_dangling_control_test_identifier_is_rejected(node_id):
    assert not _test_ref_exists(node_id)


def _fixture_exists(name):
    path = (ROOT / name).resolve()
    return path.is_relative_to(ROOT / "python/tests/fixtures") and path.is_file()


def test_retained_fixture_references_are_present():
    index = json.loads((ROOT / "docs/assets/owasp-genai-2026.json").read_text())
    for row in index["controls"]:
        assert row["evidence_class"] == "offline replay"
        assert row["expected"] and row["fixtures"]
        assert all(_fixture_exists(name) for name in row["fixtures"])
    broken = index["controls"][0]["fixtures"][0] + ".missing"
    assert not _fixture_exists(broken)
