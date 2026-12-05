"""Machine-readable conformance evidence, with explicit corpus and scope."""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict
from typing import Any

from .conformance import COVERAGE_NOTES, DECLARED_ONLY_LEVELS, NOT_YET_VECTORED_CODES
from .conformance import SuiteReport, vectors_dir


def corpus_identity() -> dict[str, Any]:
    """Commit to exact vector and root bytes in the checkout or installed wheel.

    Paths are relative and sorted. The digest covers canonical JSON describing
    each file's SHA-256; it is not a claim about a vendor's current hardware.
    """
    root = vectors_dir().parent
    entries = []
    for directory in (root / "vectors", root / "roots"):
        for path in sorted(directory.rglob("*")):
            if path.is_file():
                entries.append({"path": path.relative_to(root).as_posix(),
                                "sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
    entries.sort(key=lambda entry: entry["path"])
    encoded = json.dumps(entries, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=True).encode("ascii")
    return {"recipe": "wcm/conformance-corpus-sha256/v1",
            "sha256": hashlib.sha256(encoded).hexdigest(), "files": entries}


def report_document(report: SuiteReport, *, implementation: str,
                    external: bool, selected_level: str | None = None) -> dict[str, Any]:
    """Serialize scoring, keeping wall-clock vendor replays outside the score."""
    return {
        "format": "wcm/conformance-report/v1",
        "implementation": implementation,
        "source": "external-results" if external else "reference-self-test",
        "selected_level": selected_level,
        "corpus": corpus_identity(),
        "ok": report.ok,
        "total": sum(level.total for level in report.levels),
        "passed": sum(level.passed for level in report.levels),
        "levels": [{"level": level.level, "vectored": level.vectored,
                    "ok": level.ok, "total": level.total, "passed": level.passed,
                    "outcomes": [asdict(outcome) for outcome in level.outcomes]}
                   for level in report.levels],
        "live_capture_evaluation": {"affects_score": False,
            "outcomes": [{"vector_id": vector_id, "verified": verified, "reason": reason}
                         for vector_id, verified, reason in report.live]},
        "coverage": {"notes": list(COVERAGE_NOTES),
                     "declared_only_levels": list(DECLARED_ONLY_LEVELS),
                     "not_yet_vectored_codes": sorted(NOT_YET_VECTORED_CODES),
                     "unscoreable": list(report.unscoreable)},
        "limits": ["This unsigned report is not a certification.",
                   "External results are submitter-supplied and are not independently executed.",
                   "Passing a vector corpus is not a whole-system security appraisal."],
    }
