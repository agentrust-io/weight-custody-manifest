# Signed conversion records (optional experimental profile)

`wcm.conversion.verify_conversion` composes the existing manifest-signature,
`derived_from`/rights and OpenSSF model-signing checks. The versioned record is
external to the frozen WCM v1 wire schema. Existing manifests need no record.

A `wcm-conversion/v1` JSON record contains `input_weights_hash`,
`output_weights_hash`, `converter`, `converter_version`, `options_digest` and
`side_assets` (an exact name-to-SHA256 mapping). Compute `options_digest` with
the exported helper over the conversion-options object. Explicit null options
are preserved and differ from absent options. Sign the exact record
file using OpenSSF model-signing and an elliptic key. Supply the independently
trusted record key, approved parent/child signature contexts, both local
artifacts, expected options and side-asset paths to `verify_conversion`.

Side-asset payloads are hashed in 64 KiB chunks, so read memory does not grow
with the size of a side asset.

The artifact hashes use `wcm-artifact-digest/v1`; record-file, options and asset
hashes are separate identities. Parent and child must be distinct and child
`derived_from` must name the parent. Both approvals and monotone structured
rights must verify. This convenience workflow accepts a root parent; longer
ancestry requires the lineage workflow. It never invokes a converter or fetches
assets. Record, signature and key files belong outside model inventories.

`python/tests/test_conversion.py` is a tiny reproducible offline parent/child
example with freshly generated keys and synthetic bytes. It tests child,
option, record, signer, asset and approval substitutions.

This is a signed conversion claim. It does not establish that a conversion
actually ran, behavioral equivalence, rights, safety or hardware execution.

## Local input boundary

Verification assumes stable local artifacts and evidence files during the call.
The artifact recipe excludes `.cache`, `.git`, `.gitattributes` and `.huggingface`
bookkeeping entries; a match covers the recipe inventory, not every filesystem
entry. This helper does not create an atomic snapshot or protect against a hostile
local administrator replacing files during verification.
