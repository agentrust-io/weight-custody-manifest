# Operation-level cryptographic inventory

`wcm inspect MANIFEST --crypto-inventory` emits `wcm/crypto-inventory/v1` JSON.
Without independently supplied trust, signer algorithms are **declared**, not
verified. Add repeated `--trust-key ROLE SIGNER PUBLIC_KEY_FILE` options to run
the existing role-bound joint-signature verifier. Individual valid signatures
remain separate from the complete manifest authorization verdict.

`--transport-profile x25519` or the documented hybrid transport profile reports
caller-supplied **configuration**. The command does not inspect a running broker,
attest that its configuration is in force, or infer transport from a PQ signature.
An unknown profile is reported as unsupported with exit status 1. Missing broker
configuration and unappraised CPU/GPU cryptography stay unknown.

Only an explicit output allowlist is exported: operation, algorithm/profile,
role, status and source category. Model hashes, signer names, key IDs, private
material, signature bytes, receipts, node identifiers and file paths are omitted.
This is migration inventory evidence, not a FIPS validation or whole-system PQ
security claim. Default human-readable `inspect` output remains unchanged.
