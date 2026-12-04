# Resource-bounded AIBOM reconciliation

The optional CycloneDX 1.6 reconciler accepts untrusted UTF-8 JSON and compares
its declared file inventory with independently approved pins and local model
files. `AibomLimits` bounds that work. A limit breach raises
`AibomLimitError`, a `ValueError` subtype, and never returns partial approval.
The exception exposes `code="aibom-limit-exceeded"`, `limit_name` and `limit`.
Ordinary changed or missing files retain the existing `mismatch` result;
metadata-only documents remain `insufficient`.

```python
from pathlib import Path
from wcm.aibom import AibomLimitError, AibomLimits, reconcile_aibom

limits = AibomLimits(document_bytes=2 << 20, artifact_bytes=32 << 30)
try:
    result = reconcile_aibom(
        Path("model.aibom.json"), Path("model"),
        approved=approved_inventory, limits=limits,
    )
except AibomLimitError as exc:
    # Refuse this attempt; do not automatically retry with a larger limit.
    print(exc.code, exc.limit_name, exc.limit)
```

`approved_inventory` is an `InventoryPin` independently trusted by the caller.
Limits must also come from caller policy, not values suggested by an untrusted
BOM. Existing calls continue to work with the documented defaults.

| Limit | Default | Enforcement |
|---|---:|---|
| `document_bytes` | 8 MiB | File size checked first; read at most the ceiling plus one byte. |
| `nesting_depth` | 32 | Count containers before descending, before full JSON decoding. Configurable up to 128. |
| `string_bytes` | 64 KiB | Count UTF-8 wire bytes between quotes, including escapes, before decoding strings. |
| `scalar_bytes` | 256 | Bound number/literal tokens before JSON conversion. |
| `object_members` | 100,000 | Count members across the whole document during preflight. |
| `json_values` | 200,000 | Count values across the whole document during preflight. |
| `components` | 10,000 | Count every top-level component, including non-file metadata, before allocating its value. |
| `artifact_entries` | 50,000 | Bound directory traversal, including directories and excluded bookkeeping entries. |
| `artifact_files` | 10,000 | Bound approved, declared and discovered file counts before hashing. |
| `artifact_bytes` | 1 TiB | Sum discovered regular-file sizes before hashing; reads are bounded to those sizes, with an extra byte used only to detect growth. |

The defaults are policy ceilings, not measured capacity guarantees. In
particular, the generous artifact-byte default accommodates large weight sets;
deployments should select a lower operational budget when appropriate.

The structural preflight retains only bounded parser state and a bounded
object key when needed. It recognises escaped spellings of `components`.
Ignored metadata still consumes the limits. The existing strict decoder then
rejects duplicate keys, nonfinite constants and overflow floats. External URLs
are never fetched and model or producer code is never executed.

Traversal uses the artifact recipe's existing bookkeeping exclusions and prunes
excluded directories rather than walking their descendants. Links, Windows
junctions and other reparse points, and special files are refused. Both the
artifact root and each traversed member are checked without following links;
pending directories are checked again before traversal. File bytes are read
from a descriptor whose identity and size
are checked against the inventory, with growth, shrinkage and supported stat
changes refused. `O_NOFOLLOW` and nonblocking open are used where the native
platform provides them. Windows does not provide the same leaf-link race
protection through these flags. Tests for POSIX-only filesystem behaviour must
run on native POSIX before that behaviour is claimed validated.

These checks report **detected changes**. They do not establish an atomic
snapshot, a trusted filesystem, hardware isolation or protection against an
administrator who can modify the process. Byte and count ceilings also do not
impose a hard elapsed-time bound on a stalled device or remote filesystem. A
deployment requiring wall-clock cancellation or stronger process isolation must
provide it outside this synchronous library call.

Matching a BOM and its files still does not establish publisher identity,
model safety, runtime execution or custody. See [AIBOM interoperability](aibom-interoperability.md).
