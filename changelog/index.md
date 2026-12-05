# Changelog

A short history of how the specification and the SDK got to where they are. For every release in detail, use the full changelog.

The canonical changelog is [`CHANGELOG.md`](https://github.com/agentrust-io/weight-custody-manifest/blob/main/CHANGELOG.md).

## SDK 0.34.0 release preparation

This is the proposed release after 0.33.1, pending maintainer review and publication. The SDK version is 0.34.0; the manifest schema remains v1.

### What changes

- **Experimental hybrid key/share sealing** combines ML-KEM-768 and X25519 with AES-256-GCM. The explicit transport profile binds both recipient keys to verified CPU quote evidence and refuses classical fallback and structural-only evidence waivers. Existing X25519 APIs and defaults are unchanged. See [the integration guide](https://wcm.agentrust-io.com/hybrid-key-sealing/index.md).
- **Experimental loaded-model integrity** compares declared buffers with a separately approved baseline. Signed observations bind the baseline, runtime transport key and single-use challenge. The pre-dispatch guard latches closed and invokes teardown on a mismatch or reader error. See [the observer and integration requirements](https://wcm.agentrust-io.com/model-memory-integrity/index.md).
- **Validation hardening** refuses ambiguous encodings, malformed or deeply nested evidence, invalid key material and limits, and malformed Merkle proofs. Verifier exceptions become denials. Runtime-record sequences and provisioning-state inputs receive stricter validation.
- **Build and regression coverage** adds custody lifecycle and composed release tests, validates universal dependency locks and updates pinned dependencies. KBS and composed-agent image builds remove two affected CA roots and check both system trust-store representations. The reference KBS runtime and build dependency locks are regenerated within the existing declared version bounds; adopt them through a rebuilt, reapproved image.

### Before upgrading

- Integers outside `-(2**53 - 1)..(2**53 - 1)` are now refused by canonicalization. Do not cast to float or rewrite historical signed records. New string encodings must be agreed with consumers and schemas; they change the signed preimage.
- TTLs, custody limits and threshold parameters must satisfy their documented integer constraints. Boolean and fractional values previously accepted in some paths are now refused. Cadence text uses ASCII digits and whitespace.
- Use canonical unpadded base64url where required, canonical lowercase hex, and the specified strict base64 encodings. Duplicate JSON members, non-finite numbers and malformed JWK/nonce inputs are refused. See the full changelog for the affected APIs and accepted input types.
- Runtime-record construction and deserialization reject malformed sequences before verification: Boolean/non-integer values raise `TypeError`, and negative values raise `ValueError`. Handle these input errors at the parsing boundary.
- Rebuild affected KBS and composed-agent images, then repin and approve their image and launch measurements. Installing the SDK alone does not update a deployed image's trust store.

### Scope of the release

Both new modules are opt-in and experimental. The hybrid envelope is not itself a NIST standard or a FIPS-validated module; it does not establish end-to-end post-quantum protection. The loaded-model check depends on its trusted observer and declared buffer scope. It does not establish continuous integrity, DMA prevention or hardware integrity. This release does not establish full floating-point JCS conformance.

The [release verification procedure](https://github.com/agentrust-io/weight-custody-manifest/blob/main/PUBLIC-RELEASE.md) covers source and archive scanning, generated artifacts, the supported Python matrix, package construction and clean-install conformance. The final publication rehearsal requires the reviewed commit on current `main`; the release tag must match the SDK version. No release is published by this preparation PR.

## Earlier milestones

Highlights of the arc so far:

- **Spec v0.1 → v0.13** - four-layer design; resolved trusted time and split the forged-attestation question (measurement-forgery half closed, key-extraction half honestly open); standards path set (SCITT + CoSAI); Layer 4 fields synced.
- **SDK 0.1.0 → 0.11.x** - Layer 1 signing/verification (Ed25519, ML-DSA-65, hybrid); Layer 2 gate; wipe-on-lapse (+ op-count); Layer 4 lineage; transparency log; threshold split-key; quote-verification machinery; and AMD SEV-SNP quote verification validated against real Azure hardware (which found and fixed the RSA-PSS cert-chain bug and an RFC 8785 key-ordering bug).
- **Implemented since the early SDK releases** - Azure vTPM support, offline verification of captured Intel TDX and NVIDIA H100 evidence, the reference KBS server, and CI checks for reproducible KBS images. These remain subject to the [documented deployment limits](https://wcm.agentrust-io.com/limitations/index.md).
