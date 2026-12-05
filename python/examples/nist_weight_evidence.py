"""Consistency checker for a bounded PS.1.3 evidence index; no compliance score."""
from __future__ import annotations
import ast
import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
INDEX=ROOT/"docs/assets/nist-ssdf-model-weights.json"


def validate_index(index, root=ROOT):
    seen=set()
    for row in index["rows"]:
        identity=(row["scenario"],row["recommendation"])
        if identity in seen:raise ValueError("duplicate recommendation in scenario")
        seen.add(identity)
        if row["scenario"] not in {"public","proprietary"} or row["recommendation"] not in {"PS.1.3.R1","PS.1.3.R2","PS.1.3.R3","PS.1.3.R4"}:raise ValueError("unknown recommendation")
        if not row.get("scope") or not row.get("remaining_evidence") or not row.get("remaining_owner"):raise ValueError("missing scope or remaining evidence owner")
        if row.get("complete_weights_and_configuration_verified") is not False:raise ValueError("partial samples cannot establish complete coverage")
        fixture=(root/row["fixture"]).resolve()
        if not fixture.is_relative_to(root.resolve()) or not fixture.is_file():raise ValueError("missing fixture")
        if row["claim"] == "partial-evidence" and not row["evidence"]:raise ValueError("positive claim has no evidence")
        for evidence in row["evidence"]:
            file,sep,function=evidence["node"].partition("::")
            path=(root/file).resolve()
            if evidence["class"] not in {"simulated","offline replay","live hardware"}:raise ValueError("unknown evidence class")
            if not path.is_relative_to((root/"python/tests").resolve()) or not path.is_file():raise ValueError("missing evidence path")
            if not sep or not any(isinstance(n,ast.FunctionDef) and n.name==function for n in ast.parse(path.read_text()).body):raise ValueError("missing evidence test")
    expected={(s,"PS.1.3."+r) for s in ("public","proprietary") for r in ("R1","R2","R3","R4")}
    if seen != expected:raise ValueError("incomplete recommendation index")
    return True


if __name__ == "__main__":
    index=json.loads(INDEX.read_text());validate_index(index)
    print(json.dumps({"index_valid":True,"scenarios":["public","proprietary"],"compliance_assessed":False},indent=2))
