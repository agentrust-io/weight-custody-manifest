# Offline signed lineage verification

`wcm verify-lineage bundle.json --trust policy.json --leaf sha256:...` composes
manifest approval, inclusion-proof and forward lineage checks without network
access or changing state. The SDK exposes `verify_signed_lineage`,
`LineageBundle` and `LineageTrust` in `wcm.lineage_bundle`.

The bundle holds `manifests`, a `checkpoint` (the existing SignedTreeHead fields),
and `entries`. Each entry has `entry_type`, full `statement`, and `proof`
(`leaf_index`, `tree_size`, lowercase-hex `leaf_hash`, hex `audit_path`). Manifest
statements must equal the complete JSON manifest, including signatures.
Duplicate/conflicting identities and duplicate leaf positions fail closed.

The independent policy contains `signers` (role, exact signer identity,
base64url raw Ed25519 public key), `log_public_key`, `checkpoint_root`,
`checkpoint_size`, timezone-qualified `as_of`, and `max_age_seconds`. Never
accept policy from the evidence provider without independent authorization.
This optional profile supports Ed25519 pins; existing lower-level signature
APIs retain all existing algorithms and behavior.

`authoritative_status_log` defaults false. Enable it only when independent
policy authorizes that log to publish validated revocation status, including
checking the required revocation authority before admission. A log signature
alone does not establish that a builder/custodian authorized a revocation.
Revocation statements identify `weights_hash` and may carry a reason.

The report separates `cryptographic`, `ancestry` and `revocation`. A valid
revocation at the trusted checkpoint cascades. Nonrevocation requires a complete
export containing every leaf index in the pinned tree, with every inclusion
verified, a fresh checkpoint under the explicit `as_of` policy and a trusted
status authority. Missing, stale, uninterpretable or incomplete status is
`unknown`; an evidence-supplied completeness flag is never trusted. Freshness
applies to both revocation and nonrevocation: a stale or future checkpoint
cannot establish status at the policy observation time, even when its valid
inclusion proofs contain a revocation. The complete
export requirement is intentionally simple and can be expensive for large logs.

`not-revoked-at-checkpoint` is a historical, finite-log claim, never global or
current nonrevocation. It does not attest model bytes, runtime behavior or
hardware. `python/tests/test_lineage_bundle.py` supplies a tiny full JSON example
builder with real local signatures and inclusion proofs. The v1 manifest schema
and existing low-level SDK defaults are unchanged.
