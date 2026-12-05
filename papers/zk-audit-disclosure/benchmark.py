"""Offline identification experiment over two explicitly known synthetic releases."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

PROFILE = "wcm/release-disclosure-fixture/v1"
ASSUMPTIONS = {
    "release_prior": "equal-independent-half",
    "input_weighting": "uniform-known-input",
    "reference_knowledge": "both-release-reports-for-each-input",
    "matching": "exact-published-text",
    "tie_rule": "uniform-random-guess",
}


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("duplicate JSON member")
        result[name] = value
    return result


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))


def names(values: Any, what: str) -> list[str]:
    if not isinstance(values, list) or not values:
        raise ValueError(f"{what} must be a non-empty list")
    if any(not isinstance(v, str) or not v or v.strip() != v for v in values):
        raise ValueError(f"{what} must contain non-empty unpadded strings")
    if len(set(values)) != len(values):
        raise ValueError(f"{what} must contain distinct names")
    return values


def evaluate(corpus: Any) -> dict[str, Any]:
    """Measure only the declared equal-prior, known-reference experiment."""
    required = {"format", "assumptions", "release_labels", "fields", "views", "inputs", "generation"}
    if not isinstance(corpus, dict) or set(corpus) != required or corpus["format"] != PROFILE:
        raise ValueError("unsupported corpus fields or format")
    if corpus["assumptions"] != ASSUMPTIONS:
        raise ValueError("unsupported experiment assumptions")
    if not isinstance(corpus["generation"], dict):
        raise ValueError("generation metadata must be an object")
    releases = names(corpus["release_labels"], "release labels")
    if len(releases) != 2:
        raise ValueError("exactly two releases are required")
    fields = names(corpus["fields"], "report fields")
    views = corpus["views"]
    if not isinstance(views, dict) or not views:
        raise ValueError("views must be a non-empty object")
    names(list(views), "view names")
    for name, selected in views.items():
        if not set(names(selected, name)).issubset(fields):
            raise ValueError("view selects an undeclared field")
    inputs = corpus["inputs"]
    if not isinstance(inputs, list) or not inputs:
        raise ValueError("inputs must be non-empty")
    if any(not isinstance(row, dict) or set(row) != {"id", "request", "reports"} for row in inputs):
        raise ValueError("invalid input row")
    names([row["id"] for row in inputs], "input IDs")
    outcomes: dict[str, list[dict[str, Any]]] = {name: [] for name in views}
    for row in inputs:
        if not isinstance(row["request"], str):
            raise ValueError("request must be published text")
        reports = row["reports"]
        if not isinstance(reports, dict) or set(reports) != set(releases):
            raise ValueError("reports must match the two declared releases")
        for report in reports.values():
            if not isinstance(report, dict) or set(report) != set(fields):
                raise ValueError("report fields differ from the declared schema")
            if any(not isinstance(value, str) for value in report.values()):
                raise ValueError("published fields must be text")
        for name, selected in views.items():
            projected = {label: {field: reports[label][field] for field in selected} for label in releases}
            differs = projected[releases[0]] != projected[releases[1]]
            outcomes[name].append({"input": row["id"], "request": row["request"],
                                   "public_views": projected, "distinguishable": differs})
    n = len(inputs)
    summary = {}
    for name, rows in outcomes.items():
        d = sum(row["distinguishable"] for row in rows)
        c = n - d
        summary[name] = {
            "fields": views[name], "distinguishable_inputs": d, "ties": c,
            "distinguishable_fraction": d / n,
            "identification_numerator": 2 * n - c, "identification_denominator": 2 * n,
            "equal_prior_identification_accuracy": (2 * n - c) / (2 * n),
            "per_input": rows,
        }
    return {"format": "wcm/release-disclosure-results/v1", "assumptions": ASSUMPTIONS,
            "release_labels": releases, "total_inputs": n, "views": summary}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path)
    args = parser.parse_args()
    try:
        result = evaluate(load_json(args.corpus))
    except (OSError, ValueError) as exc:
        parser.exit(2, f"Invalid corpus: {exc}\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
