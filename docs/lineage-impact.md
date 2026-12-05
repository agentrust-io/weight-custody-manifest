# Read-only derivative impact inventory

`wcm lineage-impact manifests/ --trust signers.json --affected sha256:... --scope "release inventory 2026-12-04"`
reads only the directory's immediate `*.json` manifest files. Symlinked inputs
are refused. The independent trust file is an array of `{role, signer,
public_key}` pins using base64url raw Ed25519 keys and exact identities, as in
the offline lineage profile. Keep that file outside the inventory directory.

The SDK `wcm.lineage_impact.lineage_impact` accepts a mapping of source labels to
manifest documents. It verifies joint signatures, then reuses forward lineage
and monotone rights checks. Confirmed direct and transitive descendants are
sorted by weights hash and carry a parent, distance, source and full-manifest
evidence digest. This evidence digest is distinct from `weights_hash`.

Missing intermediate records, invalid signatures and malformed manifests are
reported separately from confirmed impact. Cycles or conflicting records for
one identity are refused. Exit 0 means the supplied inventory resolved; exit 1
means invalid or incomplete evidence, with confirmed partial results still
reported when possible. Input ordering does not change normalized output.

Completeness means only the supplied finite inventory. This is an investigation
report, not a statement about every deployed model or current revocation status.
It never fetches, executes model code, writes manifests or revokes anything.
Organizations decide remediation separately. The offline signed-lineage module
provides status/checkpoint checks when required.
