"""Generate/check documentation inventory for this checkout's portable vectors.

This is a source-tree maintenance tool, not a verifier or an installed SDK API.
It hashes a versioned, normalized JSON representation for drift detection only;
that identifier is neither a WCM signing preimage nor an attestation.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python" / "src"))
from wcm.conformance import LEVELS  # noqa: E402

BEGIN = "<!-- BEGIN GENERATED WCM CONFORMANCE INVENTORY -->"
END = "<!-- END GENERATED WCM CONFORMANCE INVENTORY -->"
DOCUMENTS = {
    "README.md": "summary",
    "ROADMAP.md": "summary",
    "conformance/README.md": "full",
    "docs/conformance.md": "full",
    "docs/index.md": "summary",
}
INVENTORY = "conformance/inventory.json"


def normalized(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON member: {key}")
        result[key] = value
    return result


def build_inventory(root: Path) -> dict[str, Any]:
    corpus = root / "conformance" / "vectors"
    if not corpus.is_dir():
        raise ValueError(f"missing vector corpus: {corpus}")
    records = []
    counts: Counter[str] = Counter()
    kinds: dict[str, set[str]] = {level: set() for level in LEVELS}
    seen: set[str] = set()
    for kind_dir in sorted(p for p in corpus.iterdir() if p.is_dir()):
        for path in sorted(kind_dir.glob("*.json")):
            vector = json.loads(path.read_text(encoding="utf-8"),
                                object_pairs_hook=unique_object)
            if not isinstance(vector, dict):
                raise ValueError(f"{path}: vector must be an object")
            identity, level, kind = (vector.get(k) for k in ("id", "level", "kind"))
            if not isinstance(identity, str) or not identity.strip() or identity in seen:
                raise ValueError(f"{path}: missing or duplicate vector identity")
            if not isinstance(level, str) or level not in LEVELS:
                raise ValueError(f"{path}: unknown level {level!r}")
            if kind != kind_dir.name or kind not in LEVELS[level].kinds:
                raise ValueError(f"{path}: kind does not match its directory/level")
            seen.add(identity)
            counts[level] += 1
            kinds[level].add(kind)
            records.append({"id": identity, "level": level, "kind": kind,
                            "path": path.relative_to(corpus).as_posix(),
                            "document_sha256": hashlib.sha256(normalized(vector)).hexdigest()})
    if not records:
        raise ValueError("vector corpus is empty")
    records.sort(key=lambda row: row["path"])
    corpus_identity = {"profile": "wcm-conformance-inventory/v1", "vectors": records}
    return {
        "profile": corpus_identity["profile"],
        "scope": "portable vectors only; inventory is not a test verdict",
        "digest_recipe": "SHA-256 of ASCII JSON with sorted keys, compact separators and no nonfinite numbers; profile and vectors fields only",
        "corpus_digest": "sha256:" + hashlib.sha256(normalized(corpus_identity)).hexdigest(),
        "total_vectors": len(records),
        "levels": [{"id": key, "title": value.title, "count": counts[key],
                    "kinds": sorted(kinds[key])} for key, value in LEVELS.items()],
        "vendor_fixture_ids": sorted(r["id"] for r in records if r["kind"] == "vendor"),
        "vectors": records,
    }


def render(inventory: dict[str, Any], mode: str) -> str:
    totals = ", ".join(f"{row['count']} at {row['id']}" for row in inventory["levels"])
    lines = [BEGIN, ""]
    if mode == "summary":
        lines.append(f"**{inventory['total_vectors']} portable conformance vectors** ({totals}).")
        lines.append("Counts describe fixtures, not successful test executions or live hardware coverage.")
    else:
        lines += ["| Level | Title | Vectors | Vector kinds |", "| --- | --- | ---: | --- |"]
        for row in inventory["levels"]:
            lines.append(f"| {row['id']} | {row['title']} | {row['count']} | {', '.join(row['kinds']) or 'none'} |")
        lines += ["", f"**Total: {inventory['total_vectors']} portable vectors.**", "",
                  f"Corpus identity: `{inventory['corpus_digest']}`.", "",
                  "Vendor-format fixture IDs (archived offline inputs):", ""]
        lines.extend(f"- `{value}`" for value in inventory["vendor_fixture_ids"])
        if not inventory["vendor_fixture_ids"]:
            lines.append("- None in this corpus.")
    lines += ["", END]
    return "\n".join(lines)


def replace_block(text: str, block: str, path: str) -> str:
    if text.count(BEGIN) != 1 or text.count(END) != 1:
        raise ValueError(f"{path}: expected exactly one generated inventory block")
    start, end = text.index(BEGIN), text.index(END)
    if end < start:
        raise ValueError(f"{path}: reversed inventory markers")
    return text[:start] + block + text[end + len(END):]


def planned_files(root: Path, inventory: dict[str, Any]) -> dict[str, str]:
    planned = {INVENTORY: json.dumps(inventory, indent=2, ensure_ascii=True) + "\n"}
    for name, mode in DOCUMENTS.items():
        text = (root / name).read_text(encoding="utf-8")
        planned[name] = replace_block(text, render(inventory, mode), name)
    return planned


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="source checkout to inspect")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true", help="fail on stale generated files (default)")
    group.add_argument("--write", action="store_true", help="refresh the documented inventory")
    args = parser.parse_args(argv)
    try:
        inventory = build_inventory(args.root)
        planned = planned_files(args.root, inventory)
        stale = [name for name, text in planned.items()
                 if not (args.root / name).is_file()
                 or (args.root / name).read_text(encoding="utf-8") != text]
        if args.write:
            for name in stale:
                (args.root / name).write_text(planned[name], encoding="utf-8", newline="\n")
        elif stale:
            totals = ", ".join(f"{row['id']}={row['count']}" for row in inventory["levels"])
            print(f"Current corpus: {totals}; {inventory['corpus_digest']}", file=sys.stderr)
            for name in stale:
                print(f"out of date: {name}", file=sys.stderr)
            print("Run python tools/check_conformance_inventory.py --write", file=sys.stderr)
            return 1
    except (OSError, ValueError, TypeError) as exc:
        print(f"conformance inventory: {exc}", file=sys.stderr)
        return 1
    print(f"Conformance inventory {'updated' if args.write else 'matches'}: {inventory['total_vectors']} vectors")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
