# Schema and conformance

For anyone building their own WCM implementation, or checking one. The schema is
a machine-readable description of a valid manifest, and the conformance suite is
a set of test cases that shows whether an implementation behaves as the
specification says.

These two machine-readable files sit alongside the specification text, so an
independent implementation has something to build and check against rather than
prose to interpret.

## The manifest JSON Schema

[`schema/wcm-manifest-v1.schema.json`](https://github.com/agentrust-io/weight-custody-manifest/blob/main/schema/wcm-manifest-v1.schema.json)
is the normative machine-readable form of `SPEC.md` §3.1. JSON Schema 2020-12,
identified by `https://wcm.agentrust-io.com/schema/manifest/v1.json`.

It is **frozen at v1 and additive-only**: new things can be added, nothing
existing changes. Fields and permitted enum values may be
added; nothing is removed, renamed, made required, narrowed, or repurposed. A
breaking change would publish `.../manifest/v2.json` alongside rather than edit
v1. The specification itself is still pre-1.0, so this is a deliberate trade:
implementers get a stable target now, and whatever the spec grows into arrives as
an addition.

From Python:

```python
from wcm.schema import manifest_schema
schema = manifest_schema()
```

**One constraint is not expressible in JSON Schema:** `derived_from` must not
equal `weights_hash`. Standard JSON Schema cannot compare the values at two
instance locations, so this stays a verifier-side check. It matters, because a
self-derived manifest makes the lineage walk in §3.4 non-terminating. An
implementation that delegates all structural validation to the schema will fail
the corresponding conformance vector. See
[`schema/README.md`](https://github.com/agentrust-io/weight-custody-manifest/blob/main/schema/README.md).

## The conformance suite

[`conformance/`](https://github.com/agentrust-io/weight-custody-manifest/tree/main/conformance)
holds language-neutral JSON vectors and a scoring contract. Four levels are
defined, matching the four protocol layers:

<!-- BEGIN GENERATED WCM CONFORMANCE INVENTORY -->

| Level | Title | Vectors | Vector kinds |
| --- | --- | ---: | --- |
| L1 | Manifest and joint signature | 38 | manifest, signature |
| L2 | Attestation-gated release | 44 | gate, vendor |
| L3 | Runtime custody | 12 | custody |
| L4 | Derivative lineage | 10 | lineage |

**Total: 104 portable vectors.**

Corpus identity: `sha256:71b6661194587ef419e81a605575237047d0804e59e7d5e96962dc4c35c9a5e1`.

Vendor-format fixture IDs (archived offline inputs):

- `accept-snp-azure-attestation-key`
- `accept-tdx-gcp-seam15-nonce-digest`

<!-- END GENERATED WCM CONFORMANCE INVENTORY -->

All four levels are vectored and every reportable error code is
exercised by at least one vector, which a test enforces. L1 and L4 ask a question
about a document. Most L2 vectors and every L3 vector ask what a system does over
*time*, so they are ordered scenarios with an injected clock and named nonces; L2
also carries vendor evidence.

Two limits remain, and `wcm conformance` prints both on every full run rather than
leaving a green result to be over-read:

- **Vendor evidence is offline replay.** The corpus contains an Azure AMD
  SEV-SNP report and an externally captured GCP Intel TDX quote, each verified
  against an independently staged vendor root with the mandatory refusal matrix.
  Injected time and a recorded nonce do not establish fresh hardware observation,
  transport-key binding or complete platform TCB/revocation appraisal.
- **GPU-side cryptographic verification is not vectored.** The quote vectors cover
  the CPU quote; the NVIDIA device chain is covered by the SDK's H100 fixture.

The archived GCP fixture `accept-tdx-gcp-seam15-nonce-digest` covers its
nonce-digest binding. It does not fill the separate Azure TDX vTPM task
[#216](https://github.com/agentrust-io/weight-custody-manifest/issues/216).
L3 uses injected clocks; neither this inventory nor an offline pass establishes
trusted hardware time, restart/rollback protection or live key erasure.

The counts and vendor IDs above are generated from `conformance/vectors/`.
`conformance/inventory.json` records every vector ID, level, kind and normalized
JSON content digest. Its versioned corpus identity is a documentation drift
identifier, not a WCM signing preimage or a verification verdict. Optional
interop/profile fixtures outside `vectors/` are excluded from L1-L4 counts.
Run `python tools/check_conformance_inventory.py --write` from a source checkout
after changing the corpus; CI runs `--check`. Install the development
requirements first. Human-authored scope descriptions still require review.

Running it (the first command tests this SDK itself; the last one scores another
implementation's results):

```sh
pip install weight-custody-manifest

wcm conformance                              # self-test this SDK
wcm conformance --level L4
wcm conformance --list-vectors
wcm conformance --list-codes

wcm conformance --results my-results.json    # score another implementation
```

An implementation in any language reads the vectors, emits a results file naming
each vector's verdict and, for a rejection, its `WCM-*` code, and gets scored.
Three rules make a pass mean something: every valid input must be accepted, every
invalid one must be rejected *for the declared reason*, and a vector with no
reported result counts as a failure. So neither "reject everything" nor a partial
submission can claim a level.

The error codes are listed in
[`conformance/codes.md`](https://github.com/agentrust-io/weight-custody-manifest/blob/main/conformance/codes.md),
and the full contract, including two interop details that trip implementations
(defaults must be materialized before the signing pre-image is computed, and the
self-derivation check has to live outside the schema), is in
[`conformance/README.md`](https://github.com/agentrust-io/weight-custody-manifest/blob/main/conformance/README.md).
