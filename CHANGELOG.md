# Changelog

Notable changes to the Weight Custody Manifest specification and Python SDK.
Format loosely follows [Keep a Changelog](https://keepachangelog.com/); the SDK
uses semantic-ish versioning while pre-1.0.

## Unreleased (after 0.34.0)

**Added, optional.** Reconcile WCM, AIBOM and verified OpenSSF model-signing provenance over a bounded private file copy. Refuse signed publisher subsets that differ from the approved inventory. Source revision remains a caller assertion; the result does not bind a later serving worker.

**Hardened.** Bound AIBOM document parsing, structure, traversal and hashing work; refuse detected file substitutions and reparse points. Budgets do not establish an atomic or hostile-filesystem snapshot.

**Fixed.** Refuse malformed external conformance-result identities and duplicate
IDs before scoring, instead of converting IDs or silently overwriting a row.
The CLI reports input diagnostics; well-formed empty or incomplete results
remain scored failures. This does not authenticate externally supplied results.

**Docs.** Generate portable-conformance counts, vendor fixture IDs and a
versioned corpus inventory from the checked-out vectors. CI detects stale
coverage tables. Captured GCP TDX replay remains separate from Azure TDX, GPU
vendor vectors and trusted-time qualification.

**Added, interoperability.** Publish fixed opening vectors for the experimental
ML-KEM-768 + X25519 envelope: two accepted payloads and eight refusal cases,
including truncated encodings and altered key-establishment data. The corpus
ships with the SDK and is checked against a separate primitive-level receiver.
It adds no protocol changes, hardware evidence, or mandatory conformance tier.

**Added.** Portable synthetic known-answer fixtures for the optional
`wcm-artifact-digest/v1` recipe, including binary shards, tokenizer changes,
renamed paths, metadata exclusions and an empty inventory refusal. The fixtures
ship in the SDK distributions and do not change mandatory L1-L4 conformance.

**Added.** Offline `wcm digest-artifact PATH [--json]` command for the existing
artifact digest recipe. Input errors return a nonzero exit without a digest;
the command requires neither network access nor optional model-signing packages.

**Fixed.** Refuse a symbolic-link directory supplied as the artifact root by
default, consistent with existing file and nested-link handling. Explicit SDK
`follow_symlinks=True` remains available.

**Added, interoperability.** A test-only native Go reader opens the frozen
hybrid-envelope corpus using Go's standard-library cryptography, independently
checks the receiver descriptor and reports each expected refusal without plaintext.
CI pins the compiler and checks the standalone binary without Python or network.
No production transport, mandatory conformance level or certification changes.

**Added.** CLI generation, signing and role-bound verification for the existing
ML-DSA-65 and dual Ed25519 + ML-DSA-65 profiles. Typed key files reject ambiguous
inputs and algorithm mismatches; explicit PQ requests never fall back. Legacy
Ed25519 commands remain supported. Key generation now refuses existing paths
and creates POSIX private files with owner-only permissions.

**Added.** Trusted startup selection of the existing hybrid release transport
for the reference HTTP broker via `WCM_TRANSPORT_PROFILE`. Unset preserves
X25519; unknown profiles and unavailable hybrid operations refuse startup.
Requests cannot negotiate a downgrade, and existing quote/manifest checks remain.

**Research.** Add a reproducible synthetic release-disclosure experiment with
exact, rounded, joined and minimized public views. Raw projections and explicit
observer assumptions accompany identification counts; no ZK or model privacy
guarantee is claimed.

**Proposal.** Define review-only ZK custody public inputs, a shared-release
witness requirement and explicit disclosure/recipient trust boundaries. Frozen
encoding examples and refusal tests do not implement proof verification,
authorization or model execution.

**Research.** Add opt-in, CPU-only ZK custody membership proofs using pinned
gnark/Groth16 on BLS12-381. A real verifier checks the shared release witness,
recipient-selected context, independently pinned program/key, and two distinct
holder signatures. Bounded parsers and adversarial cases refuse invalid inputs.
Historical proof verification does not establish current permission, inference
execution or post-quantum security; SDK and broker behavior are unchanged.

**Added, optional adoption tools.** Export redacted per-operation cryptographic
inventory and versioned conformance reports with exact corpus identities; keep
wall-clock vendor replay status outside scored results. Benchmark actual broker
release and signed keyless renewal with disposable synthetic evidence. An
independent Go reader exercises the portable L4 lineage contract.

**Added, artifact evidence.** Optional safetensors completeness preflight, explicit
importer acceptance, signed conversion records, offline signed lineage and
read-only descendant impact reports. Reconcile a supplied CycloneDX file inventory
against approved local bytes; absent file-level evidence remains incomplete.
No publisher identity or current nonrevocation is inferred from missing evidence.

**Added, assurance examples.** Replayable OWASP GenAI, CoSAI AIMM and NIST SSDF
PS.1.3 examples retain their scope boundaries. Portable declared-memory and TRACE
reference fixtures include independent readers. They are not certification,
continuous integrity, full TRACE validation or proof of model behavior.

**Research.** Add optional recipient-side durable acceptance after real custody
proof verification, with withdrawal, epoch, replay, time-bound and process-crash
cases. Add pinned FlashProve comparison groundwork and an actual public negative
toy check; positive native model-proof verification remains pending. Optional
research CI is separate from the default SDK; no model serving is enabled.

## 0.34.0 - 2026-12-05

Changes since 0.33.1. The manifest schema remains v1. Both new capabilities
below are opt-in; the default transport remains X25519. Existing callers should
review the input and integer compatibility changes before upgrading.

**Fixed, security (#221).** Remove the emSign ECC Root CA - G3 and Comodo AAA
Services root from the pinned Bookworm system trust stores used by the KBS and
composed-agent images. Image builds check both the concatenated CA bundle and
OpenSSL hashed CA directory after pruning. Before rollout, deployment owners
must rebuild affected images and repin and approve their image and launch
measurements; this change does not establish the state of a deployed image.

**Added, experimental.** Opt-in `wcm.hybrid_seal` and an explicit KBS
`transport_profile` for ML-KEM-768 + X25519 key/share sealing using finalized
NIST SP 800-227 / SP 800-56C guidance and AES-256-GCM. Versioned descriptors
bind both keys to verified CPU quote evidence; hybrid mode has no classical
fallback or structural-only evidence waiver, including on renewal.
Existing X25519 APIs/defaults and the manifest schema are unchanged. This WCM
envelope is experimental, not a NIST standard, FIPS-validated module,
deployment or end-to-end PQ claim. See `docs/hybrid-key-sealing.md`.

**Added, experimental.** Opt-in `wcm.model_memory` checks of declared loaded-model
buffers against a pinned, separately approved baseline. Signed observations bind
the baseline, runtime transport key and single-use challenge; a pre-dispatch
guard latches closed and invokes teardown on mismatches or reader errors. No
manifest, KBS or default custody behavior changes. This does not establish
hardware integrity, prevent DMA, or prove continuous integrity. See
`docs/model-memory-integrity.md` for bootstrap, observer trust and integration.

**Fixed (#237).** Reject non-string dictionary keys with `TypeError` rather
than leaking an `AttributeError` outside callers' validation-error handling.
Reject lone UTF-16 surrogates explicitly with `ValueError`; such inputs were
already refused during encoding, so this clarifies the diagnostic.

**Changed (behaviour, breaking for large-integer callers, #237).** Python
integers outside `-(2**53 - 1)..(2**53 - 1)` now raise `ValueError`, including
through `TransparencyLog.append` and `make_leaf_preimage`. Previously accepted
uint64 bitmasks and nanosecond timestamps can therefore fail. This is the SDK's
exact-integer interoperability policy (RFC 7493 section 2.2 and RFC 8785
Appendix B note 1), not a blanket RFC prohibition on larger floating values.
Finite-float acceptance and formatting are unchanged; casting integers to
float can silently lose precision and is not a migration strategy.

For new statements, agree an exact string encoding with all consumers and the
applicable schema. A string has a different signed preimage from a number:
do not rewrite existing log entries or assume prior signatures/proofs survive
conversion. There is no automatic migration of historical large-integer
statements. This change does not establish full floating-point JCS conformance.

**Fixed, security (#227).** `SignedTreeHead.root_bytes`, `verify_sth`,
`seal_to_public_key`, `KeyBrokerService._check_channel_binding`, and
`provisioning_binding` now require canonical lowercase hex (`^sha256:[0-9a-f]{64}$`
for STH roots and `^[0-9a-f]{64}$` for 32-byte X25519 transport public keys),
refusing uppercase or whitespace-padded hex strings at the gate rather than
later at key sealing or with unhandled `TypeError`/`ValueError`.

**Fixed (#252).** GPU revocation chain extraction rejects duplicate JSON members,
non-object containers, invalid PEM field types and non-base64 input characters.
When GPU report verification fails or raises, the KBS refuses the configured
GPU revocation check before querying it, rather than deriving revocation state
from evidence the verifier rejected. Explicit verification waivers retain their
structural-only behavior for valid input. This is a software input/admission
boundary repair, not new hardware or vendor-status assurance; verifier parsing
changes in #224 remain separate.

**Fixed (#252).** `JsonQuoteParser.parse` and `NvidiaGpuVerifier.verify` decode
every base64 layer with `validate=True`: the outer quote or evidence string, and
the inner `report_b64` and `signature_b64`. A character outside the base64
alphabet, whitespace and line breaks included, is now a `QuoteFormatError` (a
denial through `QuoteVerifier`, `NvidiaGpuVerifier` and the KBS) instead of being
skipped. This rejects non-alphabet characters only; it does not make the encoding
canonical, because `b64decode(validate=True)` does not check unused pad bits
(`YQ==` and `YR==` still decode to the same bytes). Behaviour change: quotes or
GPU evidence that were line-wrapped or carried a trailing newline were accepted
before and are refused now; re-encode them without whitespace. `SnpQuoteParser`
and the CLI bundle readers are unchanged.

**Fixed (#223).** `azure_vtpm._b64url_uint` now enforces canonical unpadded base64url and RFC 7518 section 2 minimal big-endian `Base64urlUInt` encoding (rejecting leading `0x00` bytes and non-zero trailing base64url bits), and `AzureSnpVtpmVerifier.verify` rejects `HCLAkPub` JWKs carrying RFC 7517/7518 private or symmetric key parameters (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`). `JsonQuoteParser.parse`, `AzureSnpVtpmVerifier.verify`, and `NvidiaGpuVerifier.verify` reject duplicate JSON object keys via `object_pairs_hook`, and `QuoteVerifier.verify`, `verify_tdx_quote`, `AzureSnpVtpmVerifier.verify`, and `NvidiaGpuVerifier.verify` validate `expected_nonce` as 64 lowercase hexadecimal characters before decoding instead of accepting whitespace or raising `ValueError`.

**Fixed, security (#225).** `_b64url_decode` in `wcm._signing` and base64url
verification in `runtime_records`, `renewal`, and `memory_sweep` now enforce
canonical unpadded RFC 4648 section 5 encoding (`^[A-Za-z0-9\-_]*$`,
`len(s) % 4 != 1`, and round-trip equality with `_b64url_encode(raw)`),
refusing trailing newlines and non-zero padding bits that previously forged
distinct signature/key strings decoding to identical bytes.

**Fixed, security (#239).** Reject RNG results of incorrect type or length in
threshold splitting. A short RNG result previously reduced the polynomial
degree, allowing reconstruction below the declared quorum. Preserve support
for `bytes`, `bytearray`, and `memoryview` secrets/share values, and lists or
tuples of shares, while rejecting empty or malformed values. Buffer inputs
are copied internally; this does not provide zeroizable temporary storage.

**Changed (behaviour, #239).** `ChallengeStore` now requires an exact positive
integer TTL; previously accepted fractional TTLs now raise `ValueError`.
Zero/negative TTLs are rejected at construction instead of issuing unusable
challenges. Invalid nonce types are refused defensively. Threshold/share
counts require exact integers; RNG callbacks must return the requested
number of bytes. The RNG-length check does not establish RNG entropy.

**Fixed, security (#228).** `wcm.cli` (`_load_manifest`, `_read_json`),
`wcm.server` (`build_kbs_from_env`), and `wcm.provisioning_wire`
(`loads_strict`, `json_object`) now share a strict JSON loader that refuses
duplicate object keys, `NaN`/`Infinity`/`-Infinity`, and overflow float
literals (`1e400`), and `build_kbs_from_env` validates the shape of
`WCM_KEYSTORE_FILE` (strict base64 via `validate=True`, so line-wrapped or whitespace-padded key strings are no longer accepted and raise a `ValueError` naming `WCM_KEYSTORE_FILE` and the offending `weights_hash` entry) and `WCM_TRUSTED_MANIFEST_IDENTITIES_FILE`
(string array).

**Fixed.** A certificate that loaded but did not parse further made quote
verification raise instead of deny. cryptography parses names, extensions and
keys lazily. `verify_cert_chain`, which `verify_tdx_quote`,
`AzureSnpVtpmVerifier`, `QuoteVerifier` and `NvidiaGpuVerifier` share, raised
on a CA whose extensions did not parse (`ValueError`, `DuplicateExtension`,
`UnsupportedGeneralNameType`), `verify_tdx_quote` raised on a PCK leaf key
that did not parse (`ValueError`, `UnsupportedAlgorithm`), and
`NvidiaGpuVerifier` raised on a device leaf key that did not parse once the
chain had verified. Where `AzureSnpVtpmVerifier`, `QuoteVerifier` or
`NvidiaGpuVerifier` was configured in `KeyBrokerService`, the exception left
`verify_and_release` after the challenge nonce had been consumed; no key was
released. Each is now a denial whose reason names the exception type.

**Changed (#226).** `KeyBrokerService.__init__` now requires exact `int` values (rejecting `bool` and `float`) and enforces positivity/non-negativity for `challenge_ttl_seconds`, `max_attestation_cache_age_seconds`, and `renewal_decision_ttl_seconds`, and `_normalize_platform_instances` raises a specific error when given a bare `str` or `bytes` instead of a collection.

**Fixed, security (#238).** Reject malformed consistency roots rather than
accepting equal short or empty roots as a consistent log. Bind tree-local
inclusion proofs to the actual tree size. Validate inclusion proof hashes and
paths in the shared reconstruction helper so the exported monitor verifier
refuses malformed nodes instead of raising a concatenation error. Reject
empty claimed roots and failed reconstruction explicitly; the failure sentinel
must never compare equal to an empty claimed root. Inclusion checking still
requires a trusted tree head; it does not authenticate the head's signature.

Preserve bytes, bytearray, and memoryview hash/leaf inputs, list/tuple proof
paths, and non-Boolean integer subclasses for indices and sizes. Normalize
hash material before combining it. Boolean indices/sizes, invalid hash lengths,
and truncated or excessive proof paths remain rejected. These rules cover
leaf insertion, proof generation, shared reconstruction, and both inclusion
and consistency verification.

**Fixed.** `KeyBrokerService.verify_and_release` turns an exception raised by
its configured CPU quote verifier, GPU report verifier or GPU revocation check,
or by reading a verifier's result, into a failed check (`cpu_quote_verified`,
`gpu_report_verified` or `attestation_revocation`) whose detail names the
exception type, instead of raising after the challenge nonce has been
consumed. The GPU revocation check reads issuer keys from the chain the GPU
evidence carries and raised `UnsupportedAlgorithm` on one whose curve
cryptography does not support.
No key was released in any of these cases.

**Fixed, security (#240).** `EnclaveSession` now refuses an integer, empty or
non-bytes-like `key`. `bytearray(key)` read an integer as a length, so
`EnclaveSession(32, ...)` silently held an all-zero 32-byte key, and a list of
integers was accepted as key material. Non-string `parse_cadence` errors report
only the input type, without echoing potentially sensitive values.

**Changed (behaviour, #240).** `cadence_seconds` and `max_operations` now require
exact positive integers; fractional values that worked before now raise.
`parse_cadence` matches ASCII digits and ASCII whitespace only: Unicode digits
(hardening, since both spellings parsed to the same number) and non-ASCII
whitespace such as a no-break space, which previously parsed, now raise, so a
manifest carrying such a cadence string is no longer accepted. Boolean polling
intervals are rejected. `bytes`, `bytearray` and `memoryview` keys are all
accepted; the session copies the key into its own buffer, which creates an
additional copy of key material.

- Validate challenge nonce/timestamp intervals in `wcm.broker_receiver.BrokerReceiver.provisioning_report_data` and enforce strict `namespace`, `epoch`, `context`, and `admit` validation in `wcm.provisioning_state.OwnerEpochStore` (#241). Passing `bytearray` or `memoryview` as `context`, or numeric `0`/`1` as `admit`, now raises `ValueError`.

**Fixed.** The evidence JSON parses in `AzureSnpVtpmVerifier` (the bundle and
the HCL runtime claims), `JsonQuoteParser` and `NvidiaGpuVerifier` raised
`RecursionError` on deeply nested JSON instead of denying. Where
`AzureSnpVtpmVerifier`, `NvidiaGpuVerifier` or a `QuoteVerifier` using
`JsonQuoteParser` was configured in `KeyBrokerService`, the exception left
`verify_and_release` after the challenge nonce had been consumed; no key was
released. Each is now a denial whose reason names the exception type
(`JsonQuoteParser` raises `QuoteFormatError`, which `QuoteVerifier` turns into
one).

**Fixed (#257).** Runtime-record signing and verification reject boolean and
other non-integer sequence values. Chain verification no longer treats `true`
as index 1, and signing refuses a malformed previous sequence. Valid integer
records retain their existing signed bytes and verification behavior.
Construction and deserialization also validate sequences: Boolean/non-integer
values raise `TypeError`, and negative values raise `ValueError`, before a
caller can invoke verification.

**Validation and maintenance.** Add bounded custody lifecycle sequences (#248)
and composed platform-gate tests through sealed key release (#219). Validate
universal dependency-lock changes in CI (#249), preserve supported-platform
coverage when updating locks (#267, #265, #266), update tooling dependencies
(#220), and refresh pinned workflow actions (#250, #261, #268). These are
software regression and build checks, not additional live hardware validation.

**Build dependencies.** Regenerate the reference KBS runtime and build locks
with `python/tools/gen_kbs_lock.py` for this release. All artifacts retain
SHA-256 pins, the declared dependency bounds and the Linux/Python 3.12 image
target. The runtime update includes FastAPI, Starlette, Pydantic, cryptography
50.x and Uvicorn; FastAPI also adds `opentelemetry-api`. Rebuild and reapprove
image/launch measurements when adopting these dependency versions.

**Thanks.** Thanks to @noah-ing, @drk-ram, @dinakarjs, @patschmittdev,
@rajnisht7 and @imran-siddique for code, tests and review included in this release.

## 0.33.1 - 2026-10-19

**Fixed, security (GHSA-99p4-597j-8m5m).** The canonicalizer NFC-normalized
every string before signing, so the NFC and NFD spellings of a value, or two
keys that normalize alike, produced one pre-image. On a `byom-symmetric`
manifest whose builder identity spelled an accented character precomposed
(U+00E9) and whose custodian spelled it decomposed (U+0065 U+0301), flipping
only the custodian's spelling moved `verify_manifest()` from rejection to
acceptance on unchanged signatures. `canonicalize` now refuses any string or key
that is not already NFC instead of normalizing it. NFC input canonicalizes
exactly as RFC 8785 does, so existing signatures over NFC text keep verifying;
none of the 183 JSON and YAML files in this repository contain non-NFC text. A
signature block over non-NFC text now fails with the refusal as its reason.
Reported privately by @solloek369-arch.

**Fixed, security (GHSA-5mg4-8gw3-3xmm).** With a GPU report verifier
configured, the key broker matched `required_gpu_measurement.rim_pin` against
`GpuReport.measurement`, a field the requester writes and no signature covers.
The verifier checked the report's chain, signature and nonce but read no
measurement from it, so one genuine signed report satisfied any pin: changing
only that string moved the decision from refusal to release. The verifier now
reads the driver version and VBIOS version from the SPDM opaque data inside the
signed report, takes the architecture from the verified device certificate, and
returns `nvidia-rim:arch=<A>;driver=<D>;vbios=<V>`, the identity
`tools/nvat_adapter.py` already emits. The broker compares the pin against that
value and ignores the structured claim. A verified report whose identity cannot
be read (no SPDM response, a missing or repeated field, an unknown chip) is
refused when a pin is set. Manifests pinned from `nvat_adapter.py` output need
no change; a pin in any other form no longer matches a verified report. The
path without a GPU verifier, reachable only when the manifest waives evidence
verification and confidential-compute mode, still compares the structured field.
This binds the pin to what the signed report states; it is not a RIM
golden-value appraisal. Reported privately by @solloek369-arch.

## 0.33.0 - 2026-10-18

**Fixed, security (GHSA-x3w3-7mvg-hxw5), breaking.** `KeyBrokerService` now
defaults to `require_channel_binding=True`. A caller that constructed it without
the flag got the model key back in the clear, so a relay that forwarded a live,
valid quote could collect it. The shipped server and broker receiver already set
the flag and are unaffected. Evidence must now carry an attested
`transport_public_key`, and a release returns only `sealed_key`.
`EnclaveSession.from_release` takes a new `transport_private_key` argument and
opens the sealed key itself; before this it could not start custody from a
sealed release at all. Pass `require_channel_binding=False` to restore the
unsealed shape; the conformance runner keeps its per-vector setting. Reported by
Muhammad Usama Sardar.

**Added, security (GHSA-jr5r-w684-fg5m).** Opt-in hardware-instance pinning.
`KeyBrokerService(allowed_platform_instances=...)` and the server's
`WCM_ALLOWED_PLATFORM_INSTANCES_FILE` take a list of SEV-SNP CHIP_IDs. When set,
release requires the CHIP_ID in the report the CPU quote verifier authenticated
to be listed, and fails closed on a non-SNP platform, an unverified report or a
masked CHIP_ID. Without it the gate accepts genuine evidence from any unrevoked
chip with approved measurements, so an attestation or transport key extracted
from a machine the operator does not control can still obtain the model key.
Reported by Muhammad Usama Sardar. The new check reports `not required` when
unset. Intel TDX has no comparable per-chip field in the quote and is not yet
covered.

**Added.** Repository-wide OIDC permission regression coverage preserves the
existing publishing and Scorecard grants and rejects new job grants, broad
workflow defaults and allowance drift across `.yml` and `.yaml` workflows.

**Fixed.** Hardware-required provider selection now reports missing Azure vTPM
device/tool prerequisites, including the `tpm2-tools` install hint when
`tpm2_nvread` is absent. Prerequisites present without a usable provider are
reported separately. Provider selection and software fallback are unchanged.

**Added.** Opt-in `VerificationContext.bind_key` authorization of trusted keys
for required signer roles and manifest identities. Any binding enables strict
checks for all required roles; missing bindings refuse without flat-trust fallback.
Unbound contexts retain existing behavior; schema, signed fields, and Layer 2
release checks are unchanged.

**Fixed.** Challenge-store expiry pruning uses constant-time front removal
instead of repeatedly scanning a deleted dictionary prefix while holding the
store lock. Single-use and expiry acceptance rules are unchanged. This does not
add a request-rate or absolute storage cap.

**Added.** A committed Intel TDX vendor conformance vector reusing the dated
external GCP C3 SEAM SVN 15 capture, with a separately staged public Intel root,
nonce-digest binding, pinned clock and all six refusal controls. The corpus now
has 104 vectors (44 at L2). This is offline replay, not fresh hardware acceptance,
transport-key binding or complete TCB/revocation appraisal.

## 0.32.0 - 2026-10-15

**Fixed, security (GHSA-vwq2-c539-xpr6), breaking.** `AzureSnpVtpmVerifier`
never checked that the SNP report came from Azure's paravisor. It checked that
`REPORT_DATA` hashes the HCL runtime JSON, but any SNP guest that controls
`REPORT_DATA` can produce a genuine, correctly chained report over runtime JSON
naming its own attestation key, then sign a TPM quote under that key for any
nonce, transport key and PCR 23 value. The key broker would seal the model key
to that guest's transport key although the approved serving image never ran.
Reported privately by Patrick Schmitt (@patschmittdev).

The constructor now takes a required keyword argument,
`paravisor_measurements`: the SNP launch measurements (48 bytes, as raw bytes
or lowercase hex) of the Azure paravisor builds the operator trusts. A report
whose `MEASUREMENT` is not in that set is denied with "SNP launch measurement
is not an allowed Azure paravisor measurement". There is no default and an
empty set is refused at construction, because Azure updates the paravisor and
only the operator can say which builds it accepts. A report whose guest policy
allows debugging (policy bit 19) is denied as well, and an HCL blob shorter
than its header plus the SNP report is refused before any slicing. The live
tools `azure_attestation_controls.py`, `azure_measured_launch_receipt.py` and
`paired_hardware_release.py` take a repeatable `--paravisor-measurement`, and
the controls diagnostic gains an `unlisted-paravisor-measurement` case.

**Fixed, security (GHSA-vwq2-c539-xpr6, second defect).** The
`platform_integrity` release check read PLATFORM_INFO by base64-decoding
`evidence.cpu.quote_b64` and parsing it as an SNP report. On the Azure path that
field is a JSON bundle, and on the reference server a JSON container, so the
eight bytes at the PLATFORM_INFO offset were text the sender wrote. Padding the
JSON could make a report with both integrity bits clear pass, and a genuine
report with both set could be denied. Also reported by Patrick Schmitt.

`QuoteVerification` now carries `snp_report`, the full report whose signature
the verifier checked, set only on success. `QuoteVerifier` (through
`SnpQuoteParser`) and `AzureSnpVtpmVerifier` fill it. The KBS runs the CPU quote
check before `platform_integrity`, still reporting both in their usual order,
and `platform_integrity` reads PLATFORM_INFO only from that authenticated
report. **Behaviour change:** a manifest that requires either integrity bit is
now denied when no CPU quote verifier is configured or verification fails,
with "required but no cryptographically verified SNP report". Requiring a
hardware bit without verifying the hardware report never meant anything.

**Migration.** Read the `MEASUREMENT` field from an SNP report captured on a
confidential VM you deployed and trust (`parse_snp_report(...).measurement`),
and pass every such value: `AzureSnpVtpmVerifier(trust,
paravisor_measurements=[...])`. The Azure capture in this repository,
`python/tests/fixtures/snp_quote_azure.json`, reports
`5b0ce64ad1c1f6375dbda5f760b98526ca1bcf91b8195091afc28e7b024251d68fe32e05af34048d6607678cd23283ff`.
That is one paravisor build on one VM size, not a list to copy. The
reference server wires the generic `QuoteVerifier`, not this class, and is
unchanged.

**Fixed, security.** `AzureSnpVtpmVerifier` now requires the SNP report to be
at VMPL 0 and denies any other with "SNP report is from VMPL <n>, not VMPL 0".
The paravisor runs at VMPL 0 and requests the report itself, so a report from
VMPL 1 to 3 came from less privileged guest software. `broker_receiver` and
provisioning already required VMPL 0. The Azure capture in this repository is
VMPL 0. Raised by @rajnisht7 in review (#204).

**Fixed.** `parse_tdx_quote`, and through it `verify_tdx_quote` and `wcm
verify-quote --kind tdx`, ignored the signature section's certification-data
type, did not tie the certification-data size to the signature-section length,
could read past the declared signature section, and accepted any bytes after
it. These framing fields outside the signed data are now checked: the
certification-data type must be 6 (QE report certification data); its size
must be exactly the rest of the signature section; it must hold exactly the QE
report, its signature, the authentication data and one PCK entry of type 5
(PEM cert chain, already required); and bytes after the signature section must
be zero. The captured quote buffers in this repo hold zero-filled bytes after the
declared quote (70 on the Azure capture, 3061 and 3065 on the GCP captures);
those are outside the declared signature section and are still accepted, for
compatibility with how quotes are captured. Each refusal is a
`QuoteFormatError`, which `verify_tdx_quote` reports as a denial. No trusted
value could be changed through these fields: the attestation key signs the
header and TD report, the QE report binds that key, and the PCK chain signs the
QE report.

**Changed.** The docs name `tpm2-tools` as a prerequisite for both Azure vTPM
providers (getting started, README, measured launch). Both gate `is_available()`
on `tpm2_nvread`; without it, on an Azure CVM with no other CPU provider,
`select_provider()` falls back to `SoftwareProvider`. The Canonical
`ubuntu-24_04-lts:cvm` image `24.04.202608260` (observed 2026-09-10) shipped
without the package. No runtime behavior changes.

## 0.31.0 - 2026-10-08

**Added.** Vendor-neutral spellings for two manifest enum values (spec v0.16,
section 3.1): `builder-and-custodian-joint` for `revocation_authority` (in
`release_policy` and `sovereign_profile`) and `custodian-hosted` for
`custody.custodian_type`. The frozen v1 schema gains them in place, as its
additive-only rule allows, so its `$id` does not change. `RevocationAuthority`
and `CustodianType` gain a `canonical` property that maps an alias to its
replacement; the model's cross-field rules compare through it, so both
spellings get the same verdict. `wcm sign` writes an omitted
`revocation_authority` as `builder-and-custodian-joint` when it adds the first
signature, and the example manifest uses the new values. Six conformance
vectors (L1 now 38, 103 in total): alias acceptance, the new values, a
new-spelling twin for each of the three cross-field reject vectors that use the
old ones, and a signature vector signed over the new values.

**Deprecated.** `builder-and-opaque-joint` and `opaque-hosted`. Both still
validate against the schema and the model and mean exactly what their
replacements mean; the model emits a `DeprecationWarning` when a manifest spells
one out. They will be removed only in a v2 schema. The
`revocation_authority` default stays `builder-and-opaque-joint` for v1, because
verifiers materialize defaults into the signing pre-image and moving it would
break the signatures on every manifest that omits the field. Existing signed
manifests and conformance vectors that carry the old spellings are unchanged.

**Migration.** Nothing breaks. New manifests should use
`builder-and-custodian-joint` and `custodian-hosted` and write
`revocation_authority` out explicitly. Do not edit a signed manifest to change
the spelling: re-issue and re-sign it. Code that compared a field against
`RevocationAuthority.builder_and_custodian_joint` or `CustodianType.hosted`
should compare `value.canonical` instead, since those members now carry the new
strings and the old strings parse to `builder_and_opaque_joint` and
`opaque_hosted`.


**Fixed.** `wcm verify-quote` printed a traceback for an input it could not
use. A `--kind tdx` quote that does not parse (`QuoteFormatError` is not a
`ValueError`) is now a denial with the parser's reason; an input file that is
missing or is not JSON, or a `--root` file that is missing, is now reported as
`error: <path>: <reason>` with exit 1, like the manifest and key files since
0.30.0.

**Changed.** SPEC.md, THREAT-MODEL.md and LIMITATIONS.md describe the custodian
by role (operator-hosted or customer self-custody) instead of naming a vendor,
and threat ADV-3 is now a malicious custodian insider. The spec example and
`python/examples/manifest.example.json` use `example-attested-enclave`,
`example-custodian` and `did:example:enclave-04`. The `opaque-hosted` and
`builder-and-opaque-joint` enum values are unchanged, because the v1 schema is
frozen and signed conformance vectors carry them.

## 0.30.0 - 2026-10-01

**Fixed.** The CLI reports missing manifest or key files and malformed manifest
JSON as a single `error: <path>: <reason>` line on stderr and exits 1, instead
of printing a Python traceback. Verification outcomes and exit codes are
unchanged.

**Fixed, security.** `AzureSnpVtpmVerifier` verified the TPM quote with the key
parsed from `ak_pem`, which the bundle's sender writes, and compared only its
modulus with `HCLAkPub` from the SNP-authenticated HCL runtime JSON. The
exponent was never checked. With cryptography 48.0.1, a public key of
(HCL modulus, e=1) loads, and under e=1 a PKCS#1 v1.5 signature is just the
padded digest, so anyone holding a genuine report could sign a quote for any
nonce, any transport key and any PCR 23 measurement. The pinned cryptography
50.x refuses to load e=1; the verifier itself checked nothing about the
exponent.

The quote is now verified under the key built from `HCLAkPub` itself: `kty`
must be `RSA`, `n` and `e` must both be present as unpadded base64url, `e`
must be 65537, and the modulus must be at least 2048 bits. `ak_pem` must name
exactly that key, modulus and exponent, or the evidence is denied with the
existing "TPM quote key does not match HCL-authenticated AK" reason. Every
Azure capture on hand (two Genoa, one Milan, September 29 and 30 2026) carries
`"kty": "RSA", "e": "AQAB"` and a 2048-bit modulus, and still verifies.

**Fixed.** The reference server (`wcm.server.build_kbs_from_env`) now takes the
workload measurement for the serving-image check from the signed report, as the
library verifier has since 0.29.0. A quote with no signed launch measurement is
refused.

**Changed, operator-facing (breaking).** With `WCM_CPU_TRUST_ROOT_FILE` set,
the server requires `WCM_CPU_LAUNCH_MEASUREMENT_OFFSET`: the byte offset of the
48-byte launch measurement in the report body, decimal or `0x` hex (`0x90` for
an AMD SEV-SNP report). Without it the server refuses to start. Deployments
without a CPU trust root are unchanged.

**Added.** `QuoteVerifier(..., require_launch_measurement=True)` refuses a quote
whose parser yields no launch measurement when an expected workload measurement
is passed. The default is unchanged.

## 0.29.0 - 2026-09-30

**Fixed.** `QuoteVerifier.verify` discarded `expected_workload_measurement`, so
the key broker's serving-image check rested on `serving_image_measurement`, a
structured field whoever builds the evidence controls. A genuine SEV-SNP report
from an unapproved image could name an approved measurement there and receive
the key. The verifier now compares `sha256(launch measurement)` from the signed
report with the value the broker is about to approve, which is what
`broker_receiver` already did. `SnpQuoteParser` supplies the launch measurement;
`JsonQuoteParser` supplies one when constructed with `launch_measurement_offset`.
A format that carries no launch measurement is not checked here, as before.

**Changed, breaking.** `EnclaveSession.apply_renewal()` takes a required
`evidence=` keyword: the evidence this session submitted for the renewal. The
decision signs a hash of that evidence and of its challenge nonce, and neither
was compared, so a decision issued to another enclave on the same model and
policy renewed this one. Both are now checked before any verdict is acted on.

**Added.** Live, nonce-bound OCSP for the NVIDIA GPU attestation chain, in
`wcm.gpu_revocation`. `attestation_revocation_check` is specified as
live-per-release with a short cache window, but the gate behind it compared a
configured revoked-key set against a self-reported cache age. Nothing fills
that set unless an operator does, and every provider reports its own age, so
the check could not fail. `KeyBrokerService` takes an optional
`gpu_revocation_client`; with one configured the check asks NVIDIA per release,
with a fresh nonce per request, and fails closed when it cannot get an answer.
Without one it still passes, but now says what it rested on.

Answers are matched on the full CertID, serial plus issuer name hash plus
issuer key hash, since a nonce ties an answer to a request and not to a
certificate. A held answer lets a running deployment ride out an outage; a
first release may not use one. It is bounded by both its own `nextUpdate` and
the short window measured from when it was obtained, and is keyed on the same
CertID so one issuer's answer is never served for another issuer's certificate
carrying the same serial.

The check never establishes the signing leaf's own revocation status: the GPU
issues that certificate to itself and NVIDIA is not authoritative for it. That
limit is in the detail string a caller sees and is pinned by a test.

**Changed (signed payload).** `RenewalDecision` gains `evidence_expires_at`, so
a permission window cannot outlive the evidence it rests on. Clamping the
decision alone was not enough: `CustodySession.apply_renewal` set its deadline
from the cadence and used the decision's expiry only as a validity gate, so a
decision valid for one minute produced a custody deadline a day out. The field
is optional and defaults to None, so a decision without one behaves as before,
but it does change the signed bytes for decisions that carry it.

Captured responder answers, both reachability datasets and
`tools/capture_gpu_ocsp.py` are under `python/tests/fixtures/nvidia`.

## 0.28.5 - 2026-09-26

Add the first real-silicon vendor conformance vector: a genuine Azure SEV-SNP
report verified against an independently staged AMD ARK-Milan root. The scored
case declares the paravisor's vTPM-attestation-key binding and derives all six
mandatory refusal mutations, so passing L2 now exercises real AMD report bytes
rather than only the synthetic quote container. Intel TDX and GPU vendor vectors
remain explicitly uncovered. The legacy SDK fixture no longer carries its own
trust anchor; callers stage the same named root independently.

**Changed (behaviour).** `tools/nvat_adapter.py` no longer asserts
confidential-compute mode. It emitted `cc_mode: True` unconditionally, so the
gate added in GHSA-j665-99rh-w85h read a constant from the adapter rather than
evidence from the device and could not deny along that path. It now emits
unknown, which the gate denies (`WCM-L2-0018`).

A release through this adapter therefore fails closed. A deployment that
accepts the risk can waive the check with
`required_gpu_measurement.require_cc_mode: false`, which is the existing,
explicit waiver and belongs to whoever signs the manifest. The adapter does not
set it and nothing enables it automatically.

Captures from an H100 with the mode on and off, the attestation certificate
chain, and the capture tool are under `python/tests/fixtures/nvidia/cc-mode`
and `tools/capture_gpu_cc_mode.py`. They establish that this adapter cannot
read the mode from what it receives. They do not establish what every device,
driver or host configuration reports.

**Fixed (verification).** A sweep of the verifiers and the release path:

- `verify_manifest` no longer lets one key satisfy two required roles. `role`
  and `signer` sit outside the signed pre-image, so a builder's signature
  relabelled as `custodian` (or `sovereign`) passed as a joint signature. Each
  required role now needs its own trusted key; `byom-symmetric` with one
  identity for builder and custodian keeps the single-key case SPEC 3.1 allows.
- `verify_tdx_quote` checks that the QE report is Intel's TD Quoting Enclave
  (Intel PCS QE identity: MRSIGNER, ISVPRODID 2, masked attributes and
  MISCSELECT) and that the QE REPORT_DATA tail is zero. Before, any enclave the
  PCK certified could vouch for an attestation key.
- Certificate chains require every issuer to be a CA (`basicConstraints`,
  `pathLenConstraint`, `keyCertSign`), so a leaf under a trusted root can no
  longer issue.
- `wcm verify-quote --kind snp` no longer trusts the AMD root carried in the
  bundle unless it is a pinned ARK (Milan, Genoa) or passed with `--root`, and
  `--kind tdx` no longer takes the Intel root pin from the bundle.
- `EnclaveSession.from_release` refuses a manifest other than the one the key
  was released against, since cadence and time floor are read from it.
- `ChallengeStore` is thread-safe (two concurrent presentations of one nonce
  both passed) and drops expired challenges instead of keeping every nonce ever
  issued.
- Malformed attacker bytes return a denial instead of raising from
  `AzureSnpVtpmVerifier`, `parse_tdx_quote`, `JsonQuoteParser` and
  `NvidiaGpuVerifier`.
- `HashValue` rejects a trailing newline, Merkle inclusion rejects a leaf index
  outside the tree, and `combine_shares` rejects share x outside 1..255.
- `JsonQuoteParser` takes `report_data_offset` from its own configuration
  (new keyword, default 0). A container may still carry the field but must
  match; before, the evidence chose which signed 32 bytes the nonce check read.
- `verify_and_release` refuses input that does not canonicalize (a lone
  surrogate) before consuming the nonce, instead of raising after it.
  `verify_for_renewal` raises `ValueError` for that input.
- `seal_to_public_key` raises `SealError` for a low-order X25519 key, and the
  KBS turns that into a denial (`key_sealed`).
- `artifact_digest` takes each file's size and bytes from one open handle and
  raises if they disagree, and opens with `O_NOFOLLOW` where available.
- `verify_log_consistency` takes an optional `log_public_key` and then requires
  both heads to verify; a malformed root returns False.
- Docs: the Azure TDX provider takes no nonce-bound vTPM quote, so its evidence
  has no freshness binding; the docstrings that said it did are corrected, and
  `LIMITATIONS.md` says so.

**Changed (behaviour, breaking for unverified deployments).** A manifest now
requires cryptographic evidence verification unless it says otherwise (#159).
New optional field `release_policy.require_evidence_verification`: absent or
`true` means the KBS must verify the CPU quote and, when one is presented, the
GPU report; only an explicit `false` waives it. A KBS with no verifier for
evidence the manifest requires now refuses (`WCM-L2-0019`) where it used to
pass with "structural trust only". The operator flags
`require_cpu_quote_verification` and `require_gpu_report_verification` still
exist and can only add to what the manifest requires. The field is `Optional`,
so an existing signed manifest's pre-image and identity do not change, but its
meaning does: a manifest signed before this release that is silent on the
field now requires verification.

`required_gpu_measurement.require_cc_mode` is now met only by a GPU report the
KBS verified cryptographically. No signed NVIDIA evidence states the mode, so
WCM treats a verified report as establishing it, an assumption SPEC 3.2 states
together with the two-device evidence it rests on and what was not tested. With
a GPU verifier configured, a release through `tools/nvat_adapter.py` no longer
needs the `require_cc_mode: false` waiver described above.

**Deprecated.** `GpuReport.cc_mode`. It is still accepted, and an explicit
`False` still denies, but `True` and `None` are ignored. It will be removed in
a later release.

To keep a deployment that runs on mock or unverified evidence releasing, set
both waivers in the manifest and re-sign it:
`release_policy.require_evidence_verification: false` and, if a GPU is
required, `required_gpu_measurement.require_cc_mode: false`. `wcm gate` now
reports the checks mock evidence cannot satisfy as `SKIP` rather than `FAIL`.
Ten gate vectors gained these explicit waivers, and two were added:
`deny-evidence-verification-required-without-verifier` and
`deny-gpu-cc-mode-asserted-but-unverified`.

**Build.** CI and the fuzz build install third-party dependencies from
hash-locked files under `requirements/` (#164), and the contributor install
instructions match. Workflow write permissions are scoped to the jobs that use
them (#165). No change to the published package's dependencies.

## 0.28.4 - 2026-09-24

The v0.28.3 tag points at a commit before the version bump and was never
published; 0.28.4 is the first release carrying this section.

**Security (GHSA-j665-99rh-w85h).** Key release now requires the GPU report to
state confidential-compute mode on. Before this, no gate read `cc_mode`, so a
CC-capable GPU with the mode off passed all 13 checks and received the key. A
missing or non-boolean `cc_mode` is now unknown, not on, and is denied
(`WCM-L2-0018`). `required_gpu_measurement.require_cc_mode: false` waives the
check; the field is optional, so existing signed manifests keep their pre-image.
SPEC 3.2 gains the matching failure row. Reported by Zoheb Shaik.

Package the composed research harness with a standalone launcher, immutable
source revisions and evaluated dependency versions. CI repeats all 36 cases
from the extracted ZIP in a fresh environment. This remains a source-based
software evaluation while the required protocol package releases are pending.

Reject overflowing host-supplied chunk-size sums in the restricted firmware's
`QemuKernelFetchBlob` before allocation or payload reads. Compile the actual
upstream and patched C for boundary, failure and mutation controls. This hardens
the provisional source profile; firmware and SNP hardware acceptance stay open.

Add a read-only native-SNP host preflight and partner execution packet. Missing
or unavailable prerequisites require host review; successful observations never
claim hardware acceptance. No VM launch or host configuration change is performed.

Predict the actual built firmware/kernel/broker initramfs in CI, repeat the
baseline and require seven launch-input substitutions to change the digest.
Retain exact artifact identities and candidate launch parameters. This is
software prediction evidence; matching hardware and firmware approval remain open.

Record real GCP native-SNP report controls and owner-side verification. A fresh
report retains its launch measurement after an application probe file changes.
The native provisioning collector binds supplied bytes; protected broker
identity, custom firmware and key custody remain unvalidated by this run.

Add a live Azure SNP/vTPM diagnostic with independently supplied roots and
owner nonces. Real-hardware controls reject six evidence substitutions and
reproduce the caller-supplied PCR23 digest limitation after a probe file changes.
This does not validate the custom firmware or native-SNP broker provisioning.

Add an experimental restricted edk2 build profile: require the complete launch
hash table, reject named and IGVM boot blobs, and stop before generic BDS boot
options if the verified kernel fails or returns. Remove GRUB and shell payloads.
Native C controls, repeated candidate builds and separately instrumented
complete-image TCG controls run in Linux CI. Test firmware injects synthetic
launch state and is explicitly unsuitable for custody. This is not
production firmware approval or SNP hardware validation.

Add a source-pinned composed software harness and CI for provisioning, diagnostic
model computation, mediated tools, authenticated peer responses and exact-output
disclosure. Add native Docker agent egress probes and causal controls for every
named portable scenario. Attestation is synthetic and the host remains trusted.

Document provisioning lifecycle and recovery, with software controls for lost
HTTP acknowledgements, pending installation failures, owner restart, storage
rollback assumptions and retirement followed by local worker shutdown. Reuse
the existing custody monitor and stop adapter; no hardware claim is added.

Add a source-pinned offline SNP prediction tool with complete kernel/initrd/
command-line hash-table comparison, explicit vCPU/features and substitution
tests. Record the OVMF/QEMU source review and hardware acceptance procedure.
Prediction and firmware metadata do not establish firmware enforcement or
agreement with a genuine report; both remain provisional.

Add checksum-pinned kernel construction and QEMU TCG boot validation for the
provisional loader. The unchanged production image must refuse a non-SNP VM;
separately identified test-device images exercise kernel-to-broker startup,
read-only enforcement, configuration failures and fresh unprovisioned starts.
No attestation is fabricated, and no new hardware assurance is established.

Add a provisional x86-64 initramfs builder and fixed native broker loader.
Packaging checks reject ambiguous paths, links, device entries and privilege
bits; owners can independently rebuild and compare runtime containment. The
loader uses read-only mounts, a restricted device set, cleared capabilities,
UID 10001 and a fixed isolated Python entry point. Inline configuration is data
and must match the effective receiver digest. Dedicated Linux tests exercise
the handoff and deliberate weakening. Full kernel/firmware boot coverage and
SNP hardware validation remain outstanding; assurance receipts stay unchanged.

**[security]** Require cryptographic GPU report verification in the environment-built
key-release server. Add an owner-side SNP key-provisioning reference with explicit
image, configuration, epoch, guest-policy and TCB checks. Require independently
pinned roots and manifest bytes in the paired-hardware test runner. Add a
provision-once broker receiver that hashes its actual immutable verifier inputs,
generates a fresh boot key, installs an owner-authenticated envelope and permits
only strict attested release until retirement. Add an optional SQLite owner
epoch guard that rejects policy rollback and stale concurrent owner processes.
Add a runnable native-SNP receiver HTTP service without plaintext model-key
configuration, plus an owner client that independently verifies the returned
report before sending a signed sealed envelope. The client requires HTTPS by
default and a persistent owner epoch store; an explicit loopback-only HTTP
option supports development. Synthetic-signed evidence tests include a real
loopback HTTP exchange. Measured-image packaging, protected memory,
trusted nonsnapshot owner storage, GPU firmware appraisal and protected CPU/GPU
inference remain deployment requirements, without new live hardware validation.

Add an explicit `provisioned` container target while preserving the default
mounted-key entry point. CI exercises the installed provisioned image without
hardware under read-only/non-root/capability restrictions. Image comparison now
fails on export errors and includes ownership, link targets, extended metadata
and runtime configuration; its versioned digest is build evidence, not a hardware
launch measurement. Both target snapshots are retained by CI.

Add a deterministic owner-side deployment approval record and predeployment
artifact checks. Optional pinned approvals constrain provisioning to the exact
launch/configuration/policy tuple and reject mismatches before broker contact.
The platform-neutral contract and provisional SNP direct-boot adapter specify
the remaining measured-loader and live validation work. Approval consistency is
not execution evidence; receipts explicitly report application identity as not
established in this software slice.

**[docs]** Clarify the release-authority trust boundary: a customer who can read
broker keys or replace verification and policy can bypass workload attestation.
Distinguish the attested self-custody design from the reference server's mounted
keys and configuration, correct the implementation audit's insider-protection
claim, and add a deployment checklist and protected-provisioning acceptance
criteria. Update the image guide for sealed responses and required trust inputs.
No runtime behavior or manifest format changes.

## 0.28.2 - 2026-09-14

**[conformance]** `validity.not_after` on a vendor vector is derived from the
certificate chain and a mismatch is refused (issue #127). The field was required
and never checked, so it recorded a date rather than constraining one, and
`expired-at-now` is the case that depends on it: a value rounded to the nearest
day steps the clock past a date no certificate expires on, the capture still
verifies, and the refusal passes having established nothing.

The binding expiry is the earliest in the chain rather than the leaf's, because
a path is valid only while every certificate on it is. The committed GCP TDX
capture settles that: its PCK intermediate expires 2033-05-21 and its leaf
2033-05-27.



**[sdk]** Expose the TDX platform floor (issue #117). `snp.py` parsed the fields
a firmware-floor appraisal needs and `tdx.py` stopped at `report_data` and
`mrtd`, so a caller wanting the same floor on Intel had to index into `raw` or
skip the appraisal. `TdxReport` now carries `TEE_TCB_SVN` and `TDATTRIBUTES`,
parsed once alongside `mrtd`, with offsets validated against a real GCP c3 TDX
quote and cross-checked against this parser's own output on those bytes.

Only byte 0 of `TEE_TCB_SVN`, the SEAM module SVN, is appraised, and only bit 0
of `TDATTRIBUTES`. The rest of both fields is carried and not judged: this
repository holds two captures reporting `0d 01 08` and `0d 01 04`, the same SEAM
SVN 13 with a different byte 2, so anything comparing the array whole would order
them on a byte nobody can name. A test edits each carried byte and asserts the
verdict does not move.

A new `PlatformFloor` is caller-supplied, as SEV-SNP's already is, with
`forbid_debug` shared across vendors because it is one operator intent expressed
twice. Construction rejects invalid configuration with `ValueError`: `seam_svn`
accepts `None` or a non-boolean integer from 0 through 255, and `forbid_debug`
requires a boolean. Results have three states, and `not_evaluated` always names
its reason, so an unappraisable platform cannot read as green to anyone aggregating. There is no
VMPL analogue on TDX and none is invented. Floor staleness is reported beside the
verdict and never inside it, as a stateless per-appraisal observation
(`{"floor", "reported", "floor_behind"}`) with no watermark kept, because a
stored high-water mark needs somewhere to live and gives an attacker something to
move.

**[fixtures]** A third Intel TDX capture (issue #117), contributed externally
and labelled as such. `tdx_quote_gcp_seam15.json` is a genuine DCAP v4 quote from
a GCP c3-standard-4 confidential VM, taken through configfs TSM directly rather
than through a provider, with its kernel, instance type, zone, date and method
recorded in the fixture and the run log beside it.

It reports `TEE_TCB_SVN` `0f 01 0a`: SEAM SVN 15 against 13 on both existing
captures, with byte 1 unchanged at 1 and byte 2 at 10 against their 8 and 4.
The existing captures share byte 0 while differing in byte 2; the third capture
changes both values, so these observations do not establish independent movement
of byte 0. No appraisal threshold is taken from this capture, and a test asserts
nothing else in the suite references it.

**[conformance]** A fifth vendor-vector binding kind, `nonce-echo` (issue #128).
`nonce-digest` is defined as `REPORT_DATA == sha256(nonce)`; NVIDIA device
reports carry no `REPORT_DATA` and echo the raw nonce at offset 4. Declaring
that as `nonce-digest` verified correctly, which is the problem: the label named
a mechanism not in those bytes, and a closed vocabulary exists to stop that.

Named for what the bytes do rather than for the vendor, since any platform
echoing a nonce verbatim belongs in it, with the offset declared per capture so
a second such platform needs a value and not a branch. The runner checks the
declared offset against the report format, and refuses `nonce_offset` on any
kind that binds a digest, because a digest has no offset to declare.

The offset is mandatory and must be a non-negative integer, without coercion.
Both the schema and runner enforce report-format compatibility: NVIDIA requires
`nonce-echo`; SEV-SNP and TDX reject it. A mislabelled capture cannot pass by
relying on the verifier's implicit binding behavior.


**[conformance]** A vector format for captures taken from real vendor silicon
(`kind: vendor`, issue #116). The existing quote vectors use a synthetic PKI, so
an implementation can satisfy `accept-cryptographically-verified-quote` without
ever having seen an AMD, Intel or NVIDIA quote. A vendor vector names its root
by the SHA-256 of the root's DER and carries leaf and intermediates inline; the
runner resolves the root from a store (`conformance/roots`, plus
`WCM_CONFORMANCE_ROOTS`) and fails with `root not staged` rather than fetching.
Each capture declares which of four bindings its `REPORT_DATA` asserts, and an
unrecognised kind is a hard failure rather than a skip. The scored tier
evaluates at the vector's own clock so a score does not drift as certificates
age; a live tier evaluates at wall time and is reported without being scored.
Six refusal mutations are derived by the runner from every accepting capture, so
a capture cannot be contributed with only a happy path, and the untrusted anchor
is one certificate shipped with the suite rather than invented per vector. A
vector may not pin a digest of the report nor the full report bytes, which the
format guarantees by leaving nowhere to put one. The conformance runner is the
reference validator, `schema/wcm-vendor-vector-v1.schema.json` is the same rules
published for implementations in other languages, and a test asserts the two
accept and reject the same vectors. The format landed before the first capture,
which is recorded separately above.


**[spec/sdk]** Read and gate hardware-reported platform state. SEV-SNP
attestation reports carry two bits that are the only statements about *physical*
platform state any production attestation report makes, and the SDK read
neither. `snp.py` now parses `PLATFORM_INFO` (offset 0x40), version-gated so
`ALIAS_CHECK_COMPLETE` (report v3+) and SEV-TIO (v5+) report `None` rather than
`False` on a report that predates them. A new optional
`release_policy.platform_integrity` lets a manifest require
`alias_check_complete` (bit 5, AMD's BadRAM mitigation per AMD-SB-3015) and
`ciphertext_hiding` (bit 4), and the KBS denies with a reason naming the bit,
including when a required bit is indeterminate. The field is optional and absent
by default so the signing pre-image of existing manifests is byte-identical; a
regression test pins that.

**[docs/correction]** Three claims in `SPEC.md` §3.6 were wrong or overstated,
corrected against measurement rather than against the literature:

- The live Azure SEV-SNP CVM this SDK validates against reports
  `PLATFORM_INFO = 0x25`: `ALIAS_CHECK_COMPLETE` set, `CIPHERTEXT_HIDING_EN`
  **clear**. §3.6 conditions the semi-trusted-operator custody claim on
  ciphertext hiding being enabled, so that platform does not meet WCM's own
  stated precondition. Recorded in `LIMITATIONS.md` and TCB item 1.
- The GPU residual was priced at decapsulation or on-package probing. The
  cheaper path does not touch the GPU: NVIDIA attestation does not identify the
  guest it serves, so a broken CPU TEE can relay to a genuine confidential GPU
  elsewhere (TEE.fail, local RTX 3060 forwarding to an external H100). WCM's
  composite nonce binding already defends that shape, which the spec now says
  explicitly; it does not survive T1.7.
- `attestation_revocation_check` was described as though revocation worked
  per-device. Verified 2026-09-11: every certificate in our own captured H100
  chain carries `notAfter = 9999-12-31`, both NVIDIA CRLs are empty with a
  two-year next-update, AMD VCEKs carry serial number zero so a CRL entry cannot
  name a chip, and on no vendor can the operator invoke revocation.

New threat `T1.9` records the alias-check control and its time-of-check limit
(Battering RAM defeats the boot scan by enabling aliasing after POST).

**[security/packaging]** Package publication waits for validation and checks the
release tag, SDK version and main-branch ancestry. Source and distribution scans
block configured disclosure patterns, withhold matched values from logs and fail
on unreadable inputs. Internal-label output is removed from the paired hardware
tool. Public release instructions describe the enforced approval requirements.

**[security]** Add Python and GitHub Actions CodeQL analysis. Security reporting
explicitly covers dependency, build and publication vulnerabilities affecting WCM.

**[feature]** `apply_renewal` distinguishes an authenticated denial from a
malformed decision. A decision that verifies and reports `renewed: false` now
raises `RenewalDenied` carrying the signed failed gates, instead of collapsing
into the same `ValueError` a truncated or unverifiable decision produces; the
distinction was already on the wire and was being discarded. `RenewalDenied`
subclasses `ValueError`, so existing handlers are unaffected. A denial still
cannot move the deadline, so exposure remains one cadence window, and mapping a
denial to immediate termination stays deployment policy until the decision
carries a signed disposition field.

**[feature]** `EnclaveSession` accepts an `on_stop` hook so a lapsed lease can stop
serving from an already-decrypted model, and `ServingShutdown` sequences the
measured runtime's admission stop, in-flight cancellation, weight cleanup and
worker termination. Termination is attempted even when earlier steps fail, buffer
cleanup is skipped when in-flight work cannot be quiesced, teardown runs once, and
a failed hook cannot restore custody. `session.monitor()` checks the deadline while
idle; cancellation and clock failure also stop serving. A denied, invalid or
unreachable renewal still never extends the lease. These are integration hooks, not
a trusted watchdog or proof of memory erasure: hardware teardown primitives, stop
latency and receipt capture remain the protected-runtime evidence in issue #78.
A session given no adapter reports `stop_floor` as `none`, so an absent teardown
path is disclosed rather than silent, as `none-best-effort` is for trusted time.

**[change]** The lease deadline is now inclusive: custody ends at `now >= deadline`
rather than strictly after it. This fails closed at the exact boundary instant and
lets an idle monitor settle on the deadline instead of spinning. The frozen L3
vectors are unaffected, as each lapse case advances past the deadline.

**[docs]** The NVIDIA GPU path is recorded as validated rather than pending.
`NvidiaGpuVerifier` has verified a live H100 capture since it shipped, and
`NvidiaCcProvider` has now been exercised end to end on a live H200 in CC mode
inside an Intel TDX guest, with a wrong nonce, a tampered body and a stripped
chain each refused. `LIMITATIONS.md`, `docs/limitations.md` and the provider
docstrings said the path was unimplemented or unvalidated; they now say what is
true, and `NvidiaCcProvider` stays PROVISIONAL because its integration surface is
a contract with an external attestation command. The bare-metal SNP and TDX
validation records in `LIMITATIONS.md` are brought in line with the provider
module for the same reason.

**[docs]** `nvidia.py` documents the report-stability trap: three ranges of an
H200 attestation report move between calls, one of them invisible unless two
reports are fetched under an identical nonce. WCM verifies chain, signature and
nonce rather than a report digest, so nothing here changes; an implementer
pinning a measurement needs to know.

Thanks to **Zoheb Shaik** for the H200 session and the report-stability
measurements.
## 0.28.1 - 2026-09-08

**[fix]** SNP report verification now uses the report format's ECDSA P-384 /
SHA-384 parameters independently of the VCEK certificate's issuer signature.
RSA-PSS-signed VCEKs no longer pass RSA parameters to an elliptic-curve report
key. Unsupported signature combinations return a failed verification result.
Certificate-chain checks remain separate, including RSA-PSS support.

The reference JSON parser defaults to ECDSA/SHA-256; other report profiles must
be selected in parser configuration rather than inferred from certificate issuer
metadata. Synthetic regressions cover mixed issuer/report algorithms, altered
reports and signatures, untrusted roots, nonce and transport-key mismatches.

Thanks to **Zoheb Shaik** for reporting the defect and supplying the SEV-SNP
hardware reproduction used to confirm it.

**[docs/packaging]** Restore public source, issues and changelog links in package
metadata. Documentation publishing uses the `gh-pages` branch and preserves the
custom domain on each build. Release verification and hardware validation guides
now describe reproducible checks without internal coordination details.

**[privacy]** Remove the device-identifying paired hardware receipt from the
current repository tree and remove its scanner exception. The original remains
outside the public distribution; its pinned test skips when it is unavailable.
The fixture is also excluded if restored locally before a package build. Earlier
Git history is unchanged.

## 0.28.0 - 2026-09-01

**[security/packaging]** Removed internal infrastructure identifiers from two
test-fixture documents under `python/tests/fixtures/live-validation/`, and added
`tools/leak_scan.py` plus a `leak-scan` workflow that runs on every push, pull
request and published release.

The scan matches identifier *shapes* rather than a list of known-bad strings:
bare GUIDs, cloud resource names, X.509 `serialNumber` attributes, private-key
blocks and cloud access-key IDs. The control it replaces was a manual denylist of
named entities, which by construction could not match an identifier it had never
been told about, and which only ran when someone remembered to run it. Running in
CI also closes the gap that every previous control guarded the repository's
visibility, while a package index is reached by `twine upload` regardless of what
that visibility says.

`paired-2026-08-20/paired-release.json` is the one fixture still carrying a
hardware identifier, an Azure SNP/vTPM device serial alongside the H100 model,
driver, VBIOS and PCI address. It is SHA-256 pinned by
`tests/test_paired_hardware_receipt.py`, so editing it would break the integrity
pin that shows the receipt is the one the hardware produced. Rather than trade
the pin against publishability, it is now excluded from the sdist: the pin keeps
working in this repository, where the test runs, and the identifier is not
published. The test skips when the file is absent, which is the honest behaviour
for a source distribution that does not ship internal evidence, and
`test_leak_scan.py` asserts that every allowlist entry still marked open is in
that exclude list, so the two cannot drift apart.

This is the same boundary the incident turned on. An allowlist records what is
accepted *in the repository* and says nothing about what is published; treating
those as one thing is what let a private repo ship identifiers to a public index.

**[ci]** The public demos now run against the wheel the branch would actually
ship rather than an editable checkout, so a packaging regression fails before a
release instead of after one.

**[ci]** The leak scan matched its `ALLOWLIST` keys against native path strings,
so on Windows every exemption missed and a clean tree failed with eleven false
findings. CI is Linux and stayed green throughout. It now compares POSIX paths,
and `tests/test_leak_scan.py` pins the separator contract, the exemption
behaviour, and that no allowlist key has gone stale against the tree.


**[evidence/hardware]** Captured protected-runtime evidence on a real Azure
SEV-SNP confidential VM (`Standard_DC2ads_v5`, AMD EPYC 7763), closing the two
things issues #78 and #79 said a unit test could not settle.

The memory-fingerprint sweep ran over 256 MB of SEV-SNP-encrypted guest DRAM,
mlock'd so the region could not page out under the write pressure the sweep
creates, at 65536 pages rather than the 64 a unit test uses. The challenge nonce
was derived from a live vTPM attestation report read from NV index
`0x01400001`, so the sweep is bound to that guest rather than to an invented
string. Both negatives were exercised on the same hardware: a tampered readback
and a wrong verifying key are rejected.

The custody lease lapsed because time passed, not because a test called
`zeroize`, and the runtime then refused the next operation with `KeyWipedError`
on its own. The result is a five-record signed chain that verifies as terminal.

`tests/test_protected_runtime_receipt.py` re-runs the signature and chain
verification offline from the committed records rather than reading a boolean
the capture wrote, and re-checks the truncated, gapped and wrong-key negatives
here. The raw attestation report is deliberately not committed: it carries
platform identifiers, and only its digest is needed to show the binding.

None of this touches the guarantee scope. A sweep running inside the guest
cannot observe a DDR interposer outside it; TEE.fail and BadRAM are unaffected
and `SPEC.md` section 3.6 is unchanged. The receipt carries that caveat in its
own text.

## 0.27.0 - 2026-08-27

**[sdk]** Added `wcm.artifact_digest`, the deterministic content digest for a
model artifact on disk, named `wcm-artifact-digest/v1`. `SPEC.md` takes
`weights_hash` as given and says nothing about how a directory of shards,
indexes and tokenizer assets collapses into one value, so every consumer
invented it: the same construction already existed in three places outside this
repository with nothing keeping them in step. A recipe that exists several times
does not stay one recipe, and when the copies drift the mismatch presents as
`weights_hash` not matching, which reads as tampered weights.

This is a convention rather than specification, and `RECIPE_ID` says so: a
deployment computing `weights_hash` another way is not non-conforming, it simply
must not expect this function to agree. Symlinks are refused by default, which
the prior copies did not do, because following one lets a digest cover bytes
outside the artifact and lets those bytes change without anything in the
artifact changing.


**[hardware/azure]** Corrected Azure vTPM measured-launch verification against
real `Standard_DC2as_v5` hardware. TPM quote `pcrDigest` is the SHA-256 of the
selected PCR values, so the single-PCR policy requires a second hash over PCR
23's reset-and-extend value. Added a sanitized, reproducible capture tool.

**[compatibility/azure]** Kept the positive-serial certificate policy as the
default while allowing Azure's THIM-provided AMD VCEK leaf through an explicit,
provider-local compatibility path. Other provider certificates still fail
closed on non-positive serial numbers.

**[security/kbs]** Key release now requires the complete authority-layer manifest
identity to be pinned out of band. Without it a caller could present an
attacker-authored policy that reused a weights hash the broker already held, and
be released against terms nobody agreed. Servers built from the environment must
load explicit trusted manifest identities, and the gate is carried into signed
renewal decisions rather than being a release-time check a renewal could route
around. (#98)

**[sdk/runtime]** Added `wcm.runtime_records`: Ed25519-signed, hash-chained
custody records with contiguous sequence enforcement, so a protected runtime can
produce a portable receipt for its own lease lifecycle rather than a log line
anybody could write. `RuntimeEvent` covers lease start, renewal, lapse,
revocation, wipe request, wipe completion and process termination. (#94)

**[sdk/runtime]** Added `wcm.memory_sweep`: a signed protected-memory sweep that
writes unpredictable nonce-derived data across every page of a declared range and
reads them back in a distinct nonce-derived order, so a controlled alias mapping
of the kind a BadRAM-class attack produces is detectable. The algorithm is
implemented and tested; protected-boundary hardware evidence remains open
(issue #79), and `LIMITATIONS.md` is unchanged on that point. (#95)

**[hardware/azure]** The Azure provider now resets application-owned PCR 23 and
extends it exactly once with the canonical manifest-approved SHA-256
serving-image digest before each release attempt, closing the repository-side
half of measured launch. (#93)

**[security/attestation]** Bound the Azure vTPM SHA-256 PCR 23 value to the
manifest-approved workload measurement, with coverage for wrong state, wrong
measurement, malformed digest and absent policy. Defined a deterministic
fail-closed RFC 5280 policy for non-positive certificate serial numbers; CI
exercises both cryptography 50's real warning path and a simulated cryptography
51 load-time exception, and the runtime dependency stays capped below the
unreleased 51. (#92)

**[packaging]** Every project URL on PyPI now resolves for an anonymous reader.
0.26.0 shipped four links that 404 while this repository is private, which PyPI
renders as live regardless. (#100)

**[tests]** TDX missing-device coverage no longer depends on the host running the
suite, so the fail-closed assertion still holds on a machine with real Intel TDX
hardware. (#102)

## 0.26.0 - 2026-08-21

**[security/sdk]** Added `EnclaveSession.authorize_operation()` for long-lived
confidential runtimes to enforce the existing lease and operation budget without
exporting another key copy on every inference. `use_key()` now delegates to the
same authorization path, preserving its existing operation-count semantics.

**[security/renewal]** Added short-lived signed KBS renewal decisions. The
initial release pins the renewal signer; a fresh decision binds the model,
signed manifest, consumed challenge, complete evidence, gate results, and
validity window without returning a model key. `EnclaveSession.apply_renewal()`
verifies and consumes the decision once before resetting cadence and operation
budgets.

**[hardware/validation]** Added a sanitized paired CPU/GPU validation record and
reproducible release runner covering Azure SEV-SNP/vTPM and NVIDIA H100 evidence.
The record is portable and offline-verifiable; it does not include provider
tokens or raw attestation secrets.

**[security/verification]** Bound Azure vTPM provider selection and paired
hardware receipts to the validated evidence path, with negative coverage for
changed workload state, substituted transport, and missing GPU evidence.

**[release]** Added the guarded public-release preflight, public launch checklist,
reproducible release BOM tooling, current package metadata, and refreshed KBS
dependency locks.

## 0.25.0 - 2026-08-12

**[security/kbs]** The environment-built network KBS now fails closed when a
cryptographic CPU quote verifier/trust root is not configured. Health and
challenge issuance remain available, but release cannot silently downgrade to
structural CPU evidence. A private GCP boundary validation caught the gap and
confirmed replay, transport-key substitution, and unapproved-image refusal after
the fix.

**[hardware/sdk]** Added live-derived Linux SEV-SNP and TDX provider fixes,
fail-closed NVIDIA NVAT evidence adaptation, and Azure SNP→HCL runtime→HCL
attestation-key→fresh vTPM quote verification with nonce/transport binding.

**[operations]** Added read-only partner-node preflight, unified happy/negative
readiness receipts, and a single fail-closed final-launch command with evidence
redaction, JSON validation, deterministic inventory hashing, and explicit
hardware-claim boundaries.

**[security/sdk]** Raised the runtime `cryptography` floor to `50.0`, excluding
the vulnerable 49.x releases reported by `pip-audit` while retaining the
existing upper bound for the current major-version compatibility contract.

**[security/ci]** Pinned every GitHub Actions dependency, including the PyPI
trusted-publishing action, to an immutable commit. This prevents a mutable tag
from changing the code executed by the release or documentation deployment
workflow without a reviewable repository change.

**[spec/sdk]** Normative manifest **JSON Schema, frozen at v1**
(`schema/wcm-manifest-v1.schema.json`, `$id`
`https://wcm.agentrust-io.com/schema/manifest/v1.json`). Until now the manifest
existed only as prose in SPEC.md §3.1 plus the Pydantic reference model, so a
third-party implementer had nothing machine-readable to validate against. The
structural half is generated from the model (`python/tools/gen_schema.py`, with a
`--check` mode CI runs, so the committed file cannot drift); the four cross-field
rules the model enforces in validators are hand-carried as `if`/`then` blocks.
Ships inside the wheel, so `wcm.schema.manifest_schema()` works from an installed
package. Adds a shared vector corpus at `conformance/vectors/manifest/` (24
language-neutral accept/reject cases) that `tests/test_schema.py` runs against
both the schema and the model, asserting they agree.

Frozen means additive-only: fields and enum values may be added, but nothing is
removed, renamed, made required, narrowed, or repurposed inside v1, and a
breaking change would publish `.../manifest/v2.json` alongside rather than edit
v1. That is a deliberate trade, since the spec itself is still pre-1.0: an
implementer gets a stable target now, and anything the spec grows into arrives as
an addition. `manifest_version` stays unconstrained; it versions the manifest
instance under the issuing builder's scheme, not the schema.

**Honest gap, documented not papered over:** one model constraint,
`derived_from != weights_hash`, is not expressible in standard JSON Schema, which
cannot compare the values at two instance locations. It stays a verifier-side
check. It is recorded in `schema/README.md`, carried as a negative vector marked
`schema_expressible: false`, and asserted directly in the tests, so a
schema-only implementation cannot pass by delegating everything to the schema and
removing the model validator cannot make the parity test go quietly green. No new
runtime dependency: `wcm.schema` returns the schema document and leaves
validation to the caller (`jsonschema` is a dev-only test dependency).

**[build]** The reference KBS image is now **bit-for-bit reproducible, and CI
tests it** rather than documenting it as an operator step. `kbs_image.measurement`
is only worth pinning in a manifest if an independent party can arrive at the same
value, and until now the Dockerfile took the base image by tag and pinned only
direct dependencies, so it could not.

- **Base image pinned by digest** (`BASE_DIGEST`), with a new Dependabot `docker`
  ecosystem entry to move it, since a digest pin does not pick up security updates
  on its own.
- **Fully hash-locked dependencies.** `docker/constraints.txt` (3 direct pins) is
  replaced by `docker/requirements.lock` (22 pins, the full transitive closure)
  and `docker/requirements-build.lock`, both installed with
  `pip --require-hashes`. Each pin lists *every* artifact PyPI publishes for that
  version, so the lock is not tied to one wheel tag. Regenerate with
  `python tools/gen_kbs_lock.py` (`--check` for staleness), which resolves for the
  image's platform rather than the host's, and from `pyproject.toml`'s own declared
  requirements, so a pin cannot violate what the package says it supports.
- **No unpinned fetch anywhere in the build.** The wheel is built in a discarded
  builder stage with `--no-build-isolation` against the locked build set, then
  installed `--no-deps --no-index`. CI asserts `import hatchling` fails in the
  runtime image.
- **mtimes normalized to `SOURCE_DATE_EPOCH`** inside each layer that writes
  files, because pip and hatchling stamp build time into what they write. Scoped
  to the paths the build touches; a blanket `find /` would copy every base-image
  file up into the final layer.
- **`pip --no-compile`.** pip byte-compiles by default and a `.pyc` embeds the
  source mtime, so normalizing mtimes afterwards leaves bytecode holding the old
  value: reproducible-looking sources over irreproducible bytecode.
  `PYTHONDONTWRITEBYTECODE` does not cover it, since it governs the interpreter
  rather than pip's compile pass.
- **`docker/verify-reproducible.sh`**, run by CI and runnable locally: builds
  twice (the second with `--no-cache`) and compares the two images' **exported
  filesystem content**, every entry's type, permissions and path plus a sha256 of
  every regular file, then prints a stable content digest. Content rather than
  layer digests, because BuildKit stamps a build-time mtime onto the destination
  directory entry a `COPY` creates, which no in-image normalization can reach, so
  layer comparison fails on metadata noise that says nothing about what the image
  contains. Verified: two independent builds produce byte-identical content across
  5,948 files.

**Scope stated precisely** in `python/docs/reproducible-kbs-image.md`: this proves
the build does not depend on when it ran, on cached layers, or on what a resolver
would have picked that day. All three of those actually broke the check while it
was being written, which is the argument for having it. It does **not** prove
cross-machine reproducibility, since both builds share one runner, one Docker
version, and one checkout. The honest claim is reproducible under a fixed builder
with every content input pinned; verifying across independent builders belongs to
whoever certifies a deployment.

**[spec/sdk]** **Conformance suite** (`conformance/`) so an independent
implementation can be checked against the same inputs the reference is, in any
language. Four levels matching the four layers, `WCM-*` error codes
(`conformance/codes.md`), 91 language-neutral JSON vectors, and a runner exposed
as `wcm conformance` that both self-tests this SDK and scores another
implementation's results file. Ships in the wheel, so it works from
`pip install weight-custody-manifest`.

Three rules make a pass mean something: every valid input must be accepted (an
over-strict implementation fails too), every invalid one must be rejected **for
the declared code** (so "reject everything" cannot pass), and a vector with no
reported result counts as a failure (so a partial submission cannot claim a
level). All three are tested directly, with deliberate cheating attempts.

**All four levels are vectored, 91 vectors.** L1 (manifest and joint signature,
32) and L4 (derivative lineage, 10) ask questions about documents. L2
(attestation-gated release, 37) and L3 (runtime custody, 12) ask what a system does
over *time*, so their vectors are ordered **scenarios**: the clock is supplied by
the vector and moves only on an explicit `advance_clock` step, and nonces are
generated by the implementation and bound to names that later steps reference, since
a nonce must be unpredictable and cannot be hardcoded. That keeps a scenario
meaning the same thing in any language, and keeps "the lease lapsed" a fact about
the vector rather than about how long the test took to run.

L2 covers the policy gate in full: nonce freshness and single use (including that a
*failed* attempt still spends its nonce, or one challenge buys unlimited tries),
platform, assurance tier, serving-image status with prefer-current and
past-`retire_after`, composite CPU-to-GPU nonce binding and RIM match,
memory-fingerprint presence and binding and aliasing detection, attestation-key
revocation and cache freshness, channel binding including that a channel-bound
release returns the key **sealed**, and key availability. L3 covers the wipe-on-lapse
floor, and specifically the distinction implementations get wrong: an exhausted
operation budget requires re-attestation and the key **survives**, while a lapsed
wall-clock lease **zeroizes** it. Wiping on the former is needlessly destructive;
suspending on the latter is not a wipe at all.

L2 also covers **cryptographic quote verification**: the certificate chain reaching
a pinned trusted root, the report signature under the leaf key, an expired leaf
refused, `REPORT_DATA` binding the presented nonce, and, under channel binding,
binding `sha256(nonce || transport_key)` so a **relay substituting its own transport
key is detected** (CVE-2026-33697). A configured verifier is also shown not to fall
back to structural trust when the evidence carries no raw quote, which would turn it
into a no-op.

Those vectors carry a **recipe** rather than a finished quote, because `REPORT_DATA`
must bind a nonce that is generated at scenario time (it has to be unpredictable), so
a pre-baked quote could only ever demonstrate a mismatch. The vector supplies the
chain, a committed test signing key, and a description of what `REPORT_DATA` should
bind; the implementation assembles and signs the report. The container is the
documented `JsonQuoteParser` shape, so nothing about it is Python-specific.

**Every reportable error code is now exercised by at least one vector**, enforced by
a test, and `NOT_YET_VECTORED_CODES` is empty. That is exactly when a green run gets
over-read, so two limits are stated in `COVERAGE_NOTES` and printed by
`wcm conformance` on every full run: the quote vectors use a **synthetic PKI rather
than vendor roots**, so they do not establish that an implementation can parse a real
AMD, Intel or NVIDIA quote (the SDK covers that with committed real-silicon
fixtures); and **GPU-side cryptographic verification is not vectored**, the NVIDIA
device chain being covered by the SDK's H100 fixture instead. `WCM-L3-0003` and
`WCM-L3-0004` stay marked diagnostic-only, since nothing raises them; the suite
concludes them when a step that should have succeeded did not. A test asserts that
marker list does not grow, so "add it to the exempt set" cannot become the way a
failing code disappears.

**[fix]** `retire_after` without a timezone offset crashed the release gate.
`_check_serving_image` parsed the value with `datetime.fromisoformat` and compared
it against a timezone-aware clock, so a naive timestamp raised `TypeError` out of
`verify_and_release` and aborted the whole release path. The value arrives in a
manifest, so it cannot be assumed well formed. A naive value is now read as UTC, an
explicit offset is honoured rather than overwritten, and an unparseable one fails
closed with a clear reason: a deadline you cannot read is not a deadline that has
not passed. Found by the new L2 vectors, and covered by both a vector pair and
direct unit tests.

Three interop details surfaced while building the vectors, all now stated as
requirements rather than left as traps: an implementation must **materialize
schema defaults before computing the signing pre-image** (the verifier
canonicalizes the parsed manifest, so canonicalizing the raw document as received
yields a different pre-image and rejects valid signatures), and the
self-derivation check must live **outside** the JSON Schema, so an implementation
that delegates all structural validation to the schema fails
`reject-self-derivation`. The third is the `retire_after` parsing above: a manifest
field that reaches a comparison must be parsed defensively, because a crash in the
release path is worse than a denial.

Also: `python/docker/Dockerfile` now copies the repo-root `schema/` and
`conformance/` into the build context, which the wheel build force-includes, and
the KBS image should carry the schema it validates against anyway. `docs/` gains a
schema-and-conformance page, and `docs/spec-overview.md` was corrected from v0.13
to the current v0.15.

**[docs]** Synced the README `Status` section to the v0.12 publication posture. It
still said publication was gated on the key-extraction half of open question 8.8,
which v0.12 explicitly reversed and which `SPEC.md` §3.6, `ROADMAP.md`, `CHARTER.md`,
`CONTRIBUTING.md`, `SECURITY.md`, `ADOPTERS.md` and the `docs/` site had all already
corrected. The README was the only file left claiming the document was being withheld.
No change to the spec or to any security claim.

**[repo]** Moved the runnable examples and demos out of this repo into the public
[agentrust-io/examples](https://github.com/agentrust-io/integrations/tree/main/examples/weight-custody-manifest)
(per-product catalog) and [agentrust-io/demos](https://github.com/agentrust-io/integrations/tree/main/demos)
(talk track), where they depend on the published `weight-custody-manifest` PyPI
package rather than an in-repo checkout. The SDK keeps `examples/manifest.example.json`
as a CLI docs fixture. The demo notes below describe those examples as originally
added here.

**[demo]** Run WCM on a real open model, locally (`examples/real_open_model.py`):
downloads a real open-weight model (default SmolLM2-135M), hashes its ACTUAL
safetensors into the manifest, and runs the whole flow (sign, gate, wipe-on-lapse,
license, derivative + lineage) with the software attestation mock. Includes a
tamper demo (a one-byte-flipped fork no longer matches the manifest) and an
optional `--infer` that loads the model and generates so the certified serving
stack is a real running model. Adds a "Test on your machine" tutorial. No library
change; download/inference deps are imported lazily and CI does not download.

**[demo/tools]** Offline SEV-SNP quote replay: `examples/snp_replay.py` runs the
KBS's Layer 2 CPU gate (parse, VCEK->ASK->ARK chain, report signature, nonce
binding) against a recorded quote, with a committed synthetic bundle so it runs
anywhere. `tools/capture_snp_quote.py` captures a genuine bundle on an Azure
SEV-SNP CVM; the replay handles both the guest-nonce (bare-metal) and the Azure
vTPM freshness topologies honestly (on Azure, REPORT_DATA binds the vTPM AK, not
our nonce). Ships a **genuine** quote captured from a live Azure SEV-SNP CVM
(`tests/fixtures/snp_quote_azure.json`, real VCEK->ASK->ARK) that the replay
verifies offline, alongside the synthetic one. Adds a "Replaying a real SEV-SNP
quote" tutorial and wires the tutorials into the docs nav. No library API change.

**[demo]** Sovereign self-custody with threshold release
(`examples/sovereign_self_custody.py`, SPEC 3.5 / decision 15): a 2-of-3 split
across builder, sovereign, and custodian, gated by an attested KBS, showing that
no single party (and no single forged KBS quote) can assemble the key, so
threshold is a prerequisite for sovereign self-custody, not optional hardening.
Composes the shipped `split_secret`/`combine_shares` with `KeyBrokerService`; no
new library API. Adds a "Sovereign self-custody (threshold)" tutorial.

## SDK

### 0.24.1
- **Packaging fix; 0.24.0 was never published.** `python -m build` builds the sdist,
  unpacks it, and builds the wheel from that, and in an unpacked sdist
  `pyproject.toml` sits at the sdist root (PEP 517 requires it there), so the static
  `../schema` and `../conformance/vectors` force-includes pointed outside it and the
  build raised `FileNotFoundError`. `pip install <sdist>` would have failed for
  anyone, not only the release job. Resolved by a build hook
  (`python/hatch_build.py`) that finds the artifacts at build time: at the repo root
  from a source tree, beside `pyproject.toml` from an unpacked sdist.
- **The regression test that should have existed.** Nothing before a Release ran
  `python -m build`: `publish.yml` only fires on a Release, and every other job
  installs editable or invokes hatchling directly, neither of which goes through the
  sdist round-trip. The `python` workflow now has a `packaging` job that builds the
  way the release does, runs `twine check`, then installs **from the sdist** into a
  fresh venv and runs the shipped conformance suite, proving the packaged schema and
  vectors are reachable from an installed package.
- No library changes. Everything listed under 0.24.0 ships here.

### 0.24.0

> Tagged but **never published to PyPI**: the release build failed on the packaging
> bug fixed in 0.24.1. Install 0.24.1 for everything below.

- **Normative manifest JSON Schema, frozen at v1** (`schema/`, `$id`
  `https://wcm.agentrust-io.com/schema/manifest/v1.json`). Generated from the
  reference model and augmented with the cross-field rules Pydantic does not
  export; `wcm.schema.manifest_schema()` reads it from the installed wheel.
  Additive-only from here. One constraint (`derived_from` != `weights_hash`) is not
  expressible in JSON Schema and stays verifier-side, documented rather than
  glossed.
- **Conformance suite** (`conformance/`, `wcm conformance`): 91 language-neutral
  vectors across all four levels, a `WCM-*` error-code registry, and a scoring
  contract for other implementations. L1 and L4 over documents; L2 (the release
  gate, policy *and* cryptographic quote verification) and L3 (runtime custody) as
  time-ordered scenarios with an injected clock. Every reportable code is exercised
  by a vector; the two remaining limits are printed on every run.
- **`retire_after` parsing fixed** (`kbs.py`): a value without a timezone offset
  raised `TypeError` out of `verify_and_release` and aborted the release path. Naive
  is now read as UTC, an explicit offset is honoured, and an unparseable value fails
  closed. Found by the new L2 vectors.
- **Bit-for-bit reproducible KBS image**: base pinned by digest, 22 hash-locked
  dependencies replacing 3 direct pins, no unpinned network fetch in the build,
  normalized mtimes, `pip --no-compile`, and `docker/verify-reproducible.sh` which
  CI runs to compare two builds' filesystem content.
- No breaking API changes. New modules `wcm.schema` and `wcm.conformance`; new CLI
  verb `wcm conformance`; new dev-only dependency `jsonschema`.

### 0.23.0
- **CLI reaches the whole protocol.** `wcm` gained four verbs beyond
  keygen/sign/verify: `wcm inspect` (summarize a manifest's fields and release
  policy), `wcm gate` (a release-policy diagnostic using a mock software
  attestation, prints every gate check and the release verdict, for authoring
  and debugging a policy), `wcm verify-quote --kind {snp,tdx,gpu}` (verify a
  captured SEV-SNP / TDX / NVIDIA H100 CC quote bundle, pinning the vendor root
  by fingerprint where the root travels in the evidence), and `wcm verify-provenance`
  (cross-verify an OpenSSF model-signing signature against the manifest; needs
  the `[model-signing]` extra). No library changes; the CLI wires up the existing
  `snp`/`tdx`/`nvidia`/`kbs`/`provenance` machinery.

### 0.22.1
- **Packaging:** repoint the PyPI project URLs (Homepage / Documentation) to
  public, live surfaces (the runnable examples catalog) while the spec/SDK repo
  is private and Pages is not served, so the PyPI page has no dead links. No code
  change. Restore to the repo + docs site when it goes public.

### 0.22.0
- **NVIDIA H100 GPU CC verification validated on real silicon.** `wcm.nvidia` is
  rewritten around the real on-wire format, confirmed against a live
  `Standard_NCC40ads_H100_v5` attestation (cross-checked with NVIDIA's own local
  verifier) and committed as a fixture: the report echoes the RAW 32-byte nonce
  at offset 4 (not `sha256(nonce)` like the CPU SEV-SNP / TDX path), the signature
  is the last 96 bytes (ECDSA P-384 raw `r||s` over `report[:-96]`, SHA-384) by
  the leaf key, and the device cert chain roots in the self-signed NVIDIA Device
  Identity CA. New `NvidiaGpuVerifier` / `build_gpu_verifier` verify the cert
  chain to the pinned NVIDIA root, the report signature, and the raw-nonce
  binding; `parse_gpu_report` + `verify_gpu_report_signature` are the primitives.
  `KeyBrokerService`'s `gpu_report_verifier` now takes this verifier, with the GPU
  evidence bundling the report plus its device cert chain in `GpuReport.quote_b64`
  (no manifest-schema change). This replaces the 0.20.0 PROVISIONAL placeholder
  (which reused the generic `QuoteVerifier` and the CPU sha256-nonce / DER-signature
  conventions that do not fit NVIDIA). WCM ships only the public NVIDIA device
  root. Completes the real-silicon matrix: SEV-SNP + TDX + H100 CC.

### 0.21.0
- **OpenSSF model-signing provenance interop** (SPEC 3.9): a manifest can carry an
  optional, signed `provenance.model_signing` reference to an OpenSSF model-signing
  signature over the base weights (`Provenance` / `ModelSigningProvenance`, added to
  `WCM_SIGNED_FIELDS`). `verify_manifest` records it as a non-blocking note; new
  `verify_provenance(manifest, model_path, signature_path, public_key)` (module
  `wcm.provenance`) cryptographically verifies the model-signing signature over the
  model files and binds it to the manifest by re-deriving `signed_digest`
  (`model_signing_digest`). Positions WCM as the custody-and-release layer on top of
  model signing, not a competitor. `model-signing` is an optional dependency
  (`pip install "weight-custody-manifest[model-signing]"`). Backward-compatible: the
  field defaults absent, so existing manifests and pre-images are unchanged.

### 0.20.0
- **NVIDIA CC GPU-report verification** (SPEC 3.2 composite attestation): new
  `wcm.nvidia` (`build_gpu_verifier`, `NvidiaCcReportParser`) verifies the H100
  CC GPU report with the same machinery as the CPU quote (cert chain to NVIDIA's
  device root, report signature, nonce binding), reusing `QuoteVerifier`.
  `KeyBrokerService` gains `gpu_report_verifier`: when set, a new
  `gpu_report_verified` gate cryptographically checks the GPU chain; when unset
  it stays structural-only and says so, so default behaviour is unchanged. The
  GPU report is bound to the CPU quote by the shared KBS nonce. Honest scope: it
  ships no NVIDIA root, and the binary SPDM report offsets are PROVISIONAL until
  validated against a real H100 capture (`NCC40ads_H100_v5`); the reused
  verification machinery is tested against a synthetic device PKI.
  Backward-compatible.

### 0.19.0
- **Channel binding for Layer 2 key release** (SPEC 3.2, CVE-2026-33697): closes
  the quote-relay / key-diversion gap that nonce binding alone left open. New
  `wcm._seal` (`generate_transport_keypair`, `seal_to_public_key`, `open_sealed`,
  `SealError`) object-seals a released key to the enclave's attested transport key
  (ephemeral-static X25519 + HKDF-SHA256 + ChaCha20-Poly1305, stdlib crypto, no
  new dependency), mirroring cA2A's sealed-channel scheme. `CpuQuote` gains
  `transport_public_key`; providers fold it into REPORT_DATA under the nonce
  (`sha256(nonce || transport_pubkey)`), so a relay cannot substitute its own key
  without failing verification. `QuoteVerifier.verify` and `verify_tdx_quote` take
  a `channel_binding` kwarg; `KeyBrokerService` takes `require_channel_binding`
  (default False) and adds a `channel_binding` gate check, and `ReleaseDecision`
  gains `sealed_key`. When channel binding is required the raw key is never
  returned, only the sealed blob, so a relayed release yields ciphertext the relay
  cannot open. The reference server (`wcm.server`) now requires channel binding
  and returns `sealed_key_b64` instead of a plaintext key. Backward-compatible:
  `channel_binding` defaults empty (reduces to `sha256(nonce)`) and
  `require_channel_binding` defaults off, so existing evidence and flows are
  unchanged.

### 0.18.0
- **Multi-stage BYOM enforcement in `verify_lineage`** (SPEC 3.8): monotone rights
  (a derivative may narrow but never widen the structured `derivatives` policy or
  `permitted_environments` relative to its parent), plus optional `logged=` (every
  manifest in the chain must be present and in-force in the transparency log) and
  `revoked=` (a revocation anywhere in the chain cascades to invalidate the leaf)
  gates. `verify_lineage` stays pure, no crypto: the caller supplies the
  logged/revoked hash sets from already-verified inclusion proofs. Backward-
  compatible, the gates default off; monotone-rights is always on (structural).

### 0.17.0
- **Azure Intel TDX provider** (`AzureTdxVtpmProvider`): Azure TDX CVMs have no
  `/dev/tdx-guest`; the paravisor exposes a TD report in the same vTPM NV index
  SNP uses (`0x01400001`), and since a TD report is not self-verifiable this
  provider exchanges it for a DCAP quote at the Azure IMDS `/acc/tdquote` service.
  Validated on a live Azure `DCes_v6` host in westeurope; the captured quote
  (`tests/fixtures/tdx_quote_azure.json`) verifies through `tdx.py` and chains to
  Intel's real SGX Root CA. `select_cpu_provider` prefers it over the Azure SNP
  catch-all by reading the HCL's TD-report type byte.
- **`verify_tdx_quote(expected_nonce=...)` is now optional.** Pass `None` on the
  Azure vTPM path, where REPORT_DATA is paravisor-bound to the vTPM AK rather than
  a caller nonce (freshness comes from the enclosing vTPM quote); bare-metal /
  configfs-tsm guests still pass the nonce.

### 0.16.0
- **Intel TDX quote verification** (`tdx.py`): `parse_tdx_quote` and
  `verify_tdx_quote` for the DCAP v4 ECDSA quote. The two-level Intel structure
  (attestation key signs the quote; the QE report binds that key; the PCK leaf
  signs the QE report; PCK chains to the Intel SGX Root CA) plus the nonce
  binding, so TDX reaches SEV-SNP parity on the verify side. Exercised against a
  synthetic DCAP quote AND a genuine GCP c3-standard-4 TDX capture
  (`tests/fixtures/tdx_quote_gcp.json`), which verifies offline and chains to
  Intel's real published SGX Root CA (fingerprint pinned in the test).

### 0.15.0
- **Explicit `base_confidentiality`** (`confidential` | `gated-open` | `open`)
  and **`deployment_model`** (`builder-to-customer` | `byom-symmetric`) on the
  manifest, both under the joint signature (added to `WCM_SIGNED_FIELDS`). A
  manifest that omits them reads as the original confidential, builder-to-customer
  posture, so this is backward-compatible for parsing.
- `verify_manifest` now returns non-blocking `notes`: it discloses that an `open`
  base is not protected for secrecy (the layers still enforce integrity, license,
  derivative custody, and the kill switch), flags secrecy-only controls on an open
  base, and confirms symmetric self-custody. `notes` never change `ok`.
- `byom-symmetric` structurally requires `customer-self-custody`.
- **Spec**: SPEC.md v0.10 documents both fields and reframes BYOM from
  "out of scope" to a named posture (multi-stage pipeline stays out of scope).

### 0.11.x
- **RFC 8785 conformance fix**: canonicalizer sorts object keys by UTF-16 code
  units (not code points), so the interop claim holds for non-BMP keys.
- **AMD SEV-SNP quote verification** (`snp.py`): real v3 report parser, VCEK
  report-signature verification, Azure vTPM HCL extraction, and `SnpQuoteParser`.
  Validated against a live Azure SEV-SNP report and the real AMD Milan chain.
- **RSA-PSS cert-chain fix** (`_quote_verify`): honor each cert's own signature
  parameters - found by validating against real AMD VCEK/ASK/ARK certificates.
- Parser fuzzing and a threat-model → implementation audit.

### 0.10.0
- **Post-quantum profile**: ML-DSA-65 (FIPS 204, via cryptography's native
  support) and an Ed25519 + ML-DSA-65 hybrid; `verify_manifest` dispatches per
  signature by algorithm.

### 0.7.0 – 0.9.0
- **Layer 4 derivative lineage** (`derived_from` / `rights_holder`, structured
  `derivatives` policy); **transparency log** (RFC 9162 Merkle, signed tree
  heads, inclusion/consistency proofs); **threshold split-key** (Shamir/GF(256)).

### 0.2.0 – 0.6.0
- **Layer 2 attestation-gated release gate** (composite CPU+GPU verification,
  single-use nonces); **wipe-on-lapse custody** with trusted-time honesty and
  operation-count renewal; hardware provider scaffolding; quote-verification
  machinery (X.509 chain + report signature + nonce binding).

### 0.1.0
- **Layer 1 reference SDK**: manifest Pydantic model, RFC 8785 canonicalization,
  Ed25519 joint (builder + custodian) signing and verification, `wcm` CLI.

## Specification

- **v0.15** - records that the reference SDK's NVIDIA H100 GPU CC verification is
  now validated against a real confidential-compute attestation captured on live
  silicon (device cert chain to the NVIDIA Device Identity CA, ECDSA-P384/SHA384
  report signature, raw-nonce binding). A maturity/assurance note; no normative
  protocol change.
- **v0.14** - added provenance interop (section 3.9): an optional `provenance`
  field, under the joint signature, references an OpenSSF model-signing signature
  over the base weights, and `verify_provenance` cryptographically checks that
  signature and binds it to the manifest by re-deriving the signed digest. WCM
  composes with model signing (the provenance layer) rather than replacing it, and
  does not re-sign the model files. No change to release, attestation, or custody
  semantics.
- **v0.13** - added channel binding to the Layer 2 release handshake (section
  3.2). The enclave folds a transport public key into the quote's REPORT_DATA
  under the nonce, and the KBS seals the released key to that transport key rather
  than returning it on the channel. Closes the quote-relay / key-diversion gap
  (the intra-handshake binding gap, CVE-2026-33697) that nonce binding alone left
  open: a relayed quote yields only ciphertext the relay cannot open, and
  substituting a transport key breaks quote verification. New threat T4.4 in the
  threat model (v0.5). No new manifest fields.
- **v0.12** - reframed the publication posture: closing the key-extraction half
  of open question 8.8 is no longer a precondition for publishing the open spec
  and SDK. That half is disclosed as a scoped limit against a hardware owner
  outside the operator-trust model (a party a builder self-selects against),
  addressed by physical hardening + accountability today and extraction-resistant
  silicon on the vendor roadmap. Security claims unchanged; only the "therefore
  withhold" logic is dropped, in favour of leading with the limit.
- **v0.11** - specified the KBS enclave image contents and threat model to
  implementable detail (resolving open question 8.2, so self-custody moves from
  described to specified), and added multi-stage BYOM as a sequential re-custody
  protocol over the existing lineage and transparency-log primitives (section
  3.8: chained `derived_from`, release gated on upstream being logged, monotone
  rights, cascading revocation). No new manifest fields; broad multi-party
  co-governance stays the one deliberately-open BYOM piece.
- **v0.10** - `base_confidentiality` (`confidential` | `gated-open` | `open`) and
  `deployment_model` (`builder-to-customer` | `byom-symmetric`) added to the
  manifest, both under the joint signature; the verifier reports non-blocking
  consistency notes rather than blocking.
- **v0.9** - Layer 4 fields (`derived_from`, `rights_holder`, structured
  `derivatives`) synced into the manifest examples.
- **v0.8** - resolved trusted time (`trusted_time_source`, three tiers) and split
  forged attestation into a closed half (measurement forgery →
  `memory_fingerprint_challenge`) and the honestly-open key-extraction half.
- **v0.7** - resolved standards home (SCITT + CoSAI), the profile-list `required_hw_platform`, and sovereign dual-protection framing.
- **v0.6** - external-panel corrections: hypervisor ciphertext side channel,
  trusted-time requirement, transparency log, cryptographic-custody vs
  accountability-grade distinction.
- **v0.1 – v0.5** - initial four-layer design, wipe-on-lapse, sovereign
  revocation profile, attested-KBS self-custody, confidential-GPU and CPU-CVM
  assessments, open-core model.
