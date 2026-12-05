# Offline CycloneDX 1.6 file reconciliation

`wcm.aibom.reconcile_aibom(bom_path, artifact_path, approved=inventory_pin)`
compares a supplied BOM and local bytes with an independently approved
`InventoryPin(scope=..., files=[FilePin(path=..., bom_ref=..., sha256=...)])`.
The full file list is the approval pin; a repository name or model-card claim
cannot select an approved release. Do not derive this pin from untrusted BOMs.

The documented subset uses `bomFormat: CycloneDX`, `specVersion: 1.6` and flat
`components`. File components have `type: file`, unique nonempty `bom-ref`, a
canonical relative POSIX `name`, and exactly one `hashes` item with
`alg: SHA-256` and 64 lowercase hex digits in `content`. Non-file metadata and
external references are ignored. Nested components, ambiguous paths, duplicate
references, malformed hashes and non-SHA256 file hashes are rejected. This is
not a general CycloneDX schema validator or an OWASP producer implementation.

The checker requires the exact pinned file set, using WCM artifact inventory
exclusions and default symlink refusal. Missing/extra files, changed bytes,
unresolved Git LFS pointers and a substituted approved inventory yield
`mismatch`. A metadata-only BOM yields `insufficient`. Stable input order yields
the same result. Snapshot bytes must stay unchanged during the read.

`inventory_pin_digest` identifies this scoped approval description. It is not a
CycloneDX document hash, a per-file hash or WCM `weights_hash`. Use the existing
artifact recipe and manifest verification separately for WCM release approval.
A match proves only file agreement in this scope; publisher identity, rights,
safety and runtime execution require separate evidence.

The pinned OWASP fixture comes from the official generator's metadata-only
output-contract sample at revision
[45851cb96dbe16209f29c88fc3f5b9d9d19ecf7e](https://github.com/GenAI-Security-Project/aibom-generator/blob/45851cb96dbe16209f29c88fc3f5b9d9d19ecf7e/tests/test_aibom_output_contract.py).
The projection omits the optional document `serialNumber`; it retains model
metadata and is not represented as an unmodified producer output.
Its source/fixture digests, extraction notes and Apache-2.0 notice are in
`python/tests/fixtures/aibom/SOURCE.md`. The two-file positive fixture is original
synthetic data. Tests disable socket access and producer subprocesses; the
checker does not fetch references, import model code or run a producer.

## Local input boundary

Verification assumes stable local artifacts and evidence files during the call.
The artifact recipe excludes `.cache`, `.git`, `.gitattributes` and `.huggingface`
bookkeeping entries; a match covers the recipe inventory, not every filesystem
entry. This helper does not create an atomic snapshot or protect against a hostile
local administrator replacing files during verification.
