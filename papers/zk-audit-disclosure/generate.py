"""Regenerate the frozen, synthetic two-release experiment using decimal arithmetic."""
from __future__ import annotations
import argparse
from decimal import Decimal, ROUND_HALF_EVEN
import hashlib
import json
from pathlib import Path
from typing import Any

from benchmark import ASSUMPTIONS, PROFILE, evaluate, load_json
ROOT = Path(__file__).resolve().parent


def rendered(value: Any) -> str:
    return json.dumps(value, indent=2, sort_keys=True) + "\n"


def generate() -> dict[str, Any]:
    release_names = ["release-A", "release-B"]
    releases = {name: load_json(ROOT / "releases" / (name + ".json")) for name in release_names}
    hashes = {name: "sha256:" + hashlib.sha256((ROOT / "releases" / (name + ".json")).read_bytes()).hexdigest()
              for name in release_names}
    fields = ["first_exact", "second_exact", "first_rounded", "second_rounded", "policy", "release_digest"]
    views = {"exact_scores": fields[:2], "first_rounded": [fields[2]], "second_rounded": [fields[3]],
             "joined_rounded": fields[2:4], "minimized_policy": ["policy"], "published_digest": ["release_digest"]}
    rows = []
    for number, features in enumerate(((1, 0), (0, 1), (0, 0), (1, 1)), 1):
        reports = {}
        for name, release in releases.items():
            scores = [Decimal(bias) + sum((Decimal(weight) * value for weight, value in zip(weights, features)), Decimal(0))
                      for bias, weights in zip(release["intercept"], release["weights"])]
            reports[name] = {
                "first_exact": format(scores[0], ".3f"), "second_exact": format(scores[1], ".3f"),
                "first_rounded": format(scores[0].quantize(Decimal("0.01"), rounding=ROUND_HALF_EVEN), ".2f"),
                "second_rounded": format(scores[1].quantize(Decimal("0.01"), rounding=ROUND_HALF_EVEN), ".2f"),
                "policy": "eligible-under-demo-policy", "release_digest": hashes[name],
            }
        rows.append({"id": f"input-{number}", "request": f"x={features[0]},y={features[1]}", "reports": reports})
    return {"format": PROFILE, "assumptions": ASSUMPTIONS, "release_labels": release_names,
            "fields": fields, "views": views, "inputs": rows,
            "generation": {"release_format": "synthetic-affine-pair/v1", "arithmetic": "exact decimal",
                           "scores": "intercept + weight_x*x + weight_y*y", "rounding": "ROUND_HALF_EVEN to 0.01",
                           "scope": "four fixed inputs; synthetic functions, not trained AI models"}}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    corpus = generate()
    for name, value in (("synthetic.json", corpus), ("results.json", evaluate(corpus))):
        text = rendered(value)
        path = ROOT / name
        if args.check:
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                parser.exit(1, f"stale: {name}\n")
        else:
            path.write_text(text, encoding="utf-8", newline="\n")
    print("Synthetic corpus and results match" if args.check else "Synthetic corpus and results written")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
