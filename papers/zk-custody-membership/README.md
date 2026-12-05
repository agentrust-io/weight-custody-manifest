# Experimental ZK custody membership verification

This standalone Go experiment implements a real Groth16 proof of membership in an approved release set. It uses gnark 0.16.5 on BLS12-381, with MiMC gadgets from the pinned gnark libraries. Proof generation and verification run locally on a CPU. The verifier also checks two Ed25519 approvals over the exact expected statement.

This is groundwork for backlog items 27 and 28. It is opt-in research code outside the default Python SDK, broker and mandatory conformance levels. It is not an inference proof, a key-release operation or a live authorization decision. A successful result is `verified-historical-custody-proof`; `current_authorization` and `model_execution` remain `unestablished`.

## What the relation proves

The prover knows a private artifact-inventory digest, a two-level membership path and two commitment salts. The same digest must satisfy all three parts of the relation:

1. Its leaf belongs to the independently trusted four-leaf approved-set root.
2. It opens the public release commitment.
3. It opens the public claim commitment for the expected request and context.

The digest is represented by two big-endian 128-bit limbs. The circuit constrains both limbs, each public request/context limb, and both path-direction bits. Sibling nodes and path directions are private. At each level, direction zero places the current node on the left and direction one places it on the right.

The fixed-arity MiMC hashes use separate 64-bit domain tags:

| Purpose | Tag | Inputs after the tag |
|---|---|---|
| Approved leaf | `WCMZKLF1` | Artifact digest high limb, low limb |
| Tree node | `WCMZKND1` | Left child, right child |
| Release commitment | `WCMZKRL1` | Artifact digest high limb, low limb, release salt |
| Claim commitment | `WCMZKCL1` | Artifact digest high limb, low limb, request high/low, context high/low, claim salt |

Each MiMC input is one canonical BLS12-381 scalar. Native hashing refuses out-of-field aliases rather than reducing them. The circuit requires nonzero, unequal release and claim salts. The demo generates salts with a cryptographic random source; constraints on nonzero/distinct values do not prove their entropy. A caller must supply fresh unpredictable salts and keep their openings private.

The seven public field elements are, in order: approved-set root, release commitment, claim commitment, request high limb, request low limb, context high limb, context low limb. The two commitments have separate constrained public slots; they are not merely metadata beside an unrelated proof.

The context digest is SHA-256 of a domain prefix and canonical statement metadata, excluding the two commitments. It includes the request digest, root, policy, audience, epoch, challenge, profile identifiers, compiled-program digest and verification-key digest. SHA-256 is computed and checked by the recipient wrapper outside the circuit. The circuit binds the resulting two constrained 128-bit limbs. The artifact digest is also supplied as a digest: this circuit neither reads an artifact file nor proves that a prover possesses the model bytes or computed their SHA-256 correctly.

## Independent recipient trust

The verifier requires four separate inputs: bundle, independently expected statement, trust configuration and verifying key. Receiving all four from an untrusted prover is not independent verification.

The recipient must independently establish:

- The approved-set root, policy, audience and epoch.
- The expected request digest, challenge and commitment-bearing statement.
- The registered compiled-circuit digest and verifying-key digest.
- Two distinct role-bound Ed25519 public keys and signer identities: `model-owner` and `deploying-customer`.

Both holders sign the same canonical statement under the `WCM-ZK-CUSTODY-APPROVAL` domain. The verifier refuses repeated roles, identities or keys, malformed authority keys, a missing approval and altered or foreign signatures. Canonical nonidentity prime-order Ed25519 key validation uses the separately pinned `filippo.io/edwards25519` library. Signature validation is outside the proof circuit; a valid arithmetic proof cannot substitute for either approval. These approvals use this experiment's statement format, not existing WCM renewal/grant envelopes. They do not prove possession of model-key shares.

The verifier compares the received statement with the exact expected statement, checks its references against the trust configuration, recompiles the fixed relation to check the program digest, checks the supplied verifying-key digest and verifies the real proof. Pinning the program digest does not independently prove that arbitrary key bytes were generated for that program. That linkage must be established during a trusted setup/registration procedure. A prover cannot establish it by supplying its own key, root or expected statement.

The expected claim commitment is a deliberate trust input. The demo constructs it from known synthetic witnesses so that the experiment can run reproducibly. A customer deployment needs an authenticated enrollment/request procedure that connects it to the intended release and request without silently trusting a prover-selected substitute.

## What remains public

The bundle contains the full statement, both holder approvals and the proof. It does not need the private artifact digest, membership path, salts, witness or proving key. The public verifier can operate with the public package only.

Zero knowledge does not hide public metadata. The request digest may identify a known or guessable request; publishing it can link records. Audience, policy, epoch, challenge, root and repeated commitments can also identify or correlate a workflow. A small or publicly enumerated set limits what release anonymity means. A later profile needs a disclosure review for its actual approved set and recipient, not an assumption that a ZK proof makes the whole record private.

## Engine and dependency choice

The standalone module pins its dependencies in `go.mod` and `go.sum`:

- `github.com/consensys/gnark v0.16.5`: Groth16 circuit compilation, proving and verification; Apache-2.0.
- `github.com/consensys/gnark-crypto v0.22.1-0.20261109214502-1b28c4e97311`: pinned field/curve arithmetic and native MiMC; Apache-2.0.
- `filippo.io/edwards25519 v1.2.0`: authority-key validation; BSD-3-Clause.

These licence descriptions were checked against the downloaded source licences. Transitive dependencies retain their own notices. Go 1.26.8 is the module target; use the recorded validation toolchain when reproducing results. No dependency is described as the latest release, and a library's upstream security work is not a security review of this new relation.


## Setup boundary

`setup` creates fresh local Groth16 setup material for the fixed circuit. This is a single-party experimental setup, not an independently conducted production ceremony. A compromised setup can undermine soundness. The process does not establish trustworthy disposal of setup secrets; do not use these generated parameters as production trust anchors.

The program records the compiled-program digest, proving-key digest, verifying-key digest and explicit setup provenance. The proving key is separate from the public verifier package. Private witnesses and salts must remain separate as well. Owner-only creation modes are requested on POSIX systems; Windows deployments must enforce suitable directory ACLs independently.

Fresh local setup, public-key pins and two separately generated holder keys still run under one local administrator in the demo. They do not establish independent organizations, protected hardware, confidential execution, secure erasure or a post-quantum proof system.

## Local commands

From this module directory, build with the pinned module dependencies:

```text
go mod verify
go test ./...
go build -trimpath -o wcm-zk .
```

On Windows, use `wcm-zk.exe`. The CLI operations are:

```text
wcm-zk setup --out NEW_SETUP_DIRECTORY
wcm-zk prove --setup SETUP_DIRECTORY --statement STATEMENT.json --witness PRIVATE_WITNESS.json --out NEW_PROOF.bin
wcm-zk verify --bundle BUNDLE.json --expected EXPECTED.json --trust TRUST.json --vk VERIFYING_KEY.bin
wcm-zk demo --out NEW_DEMO_DIRECTORY
```

Use new output paths. Setup/key files are not overwritten. The `prove` command produces proof bytes for an already constructed statement; it does not manufacture holder approvals or permission. `verify` needs only public inputs, and refuses malformed or oversized documents, noncanonical encodings, substituted statements and invalid proofs. The demo creates a synthetic set, fresh setup and approvals, public verification inputs, and separate private witness/setup artifacts. It makes no outbound request and needs no GPU or VM.

For example, verify one generated bundle without supplying private files:

```text
wcm-zk verify --bundle NEW_DEMO_DIRECTORY/public/bundle-01.json --expected NEW_DEMO_DIRECTORY/public/expected-01.json --trust NEW_DEMO_DIRECTORY/public/trust.json --vk NEW_DEMO_DIRECTORY/public/verifying-key.bin
```

The public directory contains `bundle-01.json`, `expected-01.json`, `verdict-01.json`, the corresponding `02` files, `trust.json` and `verifying-key.bin`. Private `witness-01.json` and `witness-02.json` stay outside it, along with `private/setup/setup.json`, `private/setup/proving-key.bin` and `private/setup/verifying-key.bin`. `metrics.json` is outside the public package as well.

For a fresh setup, three fresh proofs and separate CLI verification/refusal cases:

```text
python smoke.py --binary ./wcm-zk --out NEW_VALIDATION_DIRECTORY
```

On Windows pass the absolute `wcm-zk.exe` path. This standard-library script
creates a private demo directory and a separate `public-only/` directory. Its
verification subprocesses receive only the public bundle, expected statement,
trust file and verifying key. It tests modified proofs, another release's proof,
changed request/challenge, missing/repeated holders, altered signatures, malformed
JSON and substituted keys. The recipient process is separate; this is not a claim
of independently administered organizations or OS isolation.

Proof and verifying-key encodings are checked against the pinned compressed
layout before library decoders can allocate slices. The proving-key reader also
preflights domain size, vector lengths, wire counts, canonical fields/Booleans,
point shapes and exact end of file before decoding. These bounds are specific to
this fixed circuit and engine version and must be reviewed when either changes.

The demo uses four synthetic approved digests. It privately chooses two distinct members using the operating system's cryptographic random source; opaque `01` and `02` case labels do not encode a particular digest or member index. The two proofs use fresh salts and proof randomness; they share a freshly generated demo challenge and the same public request digest. Synthetic fixture values and their small candidate set are known from the source, so this demonstrates the proof relation and public/private separation, not a realistic anonymity assessment. Never publish the private witness directory.
Canonical JSON here is the restricted, sorted-key encoding emitted by the tool: no insignificant whitespace, alternate escaping or trailing newline. Field-valued strings use a fixed prefix and 64 lowercase hex digits below the field modulus. SHA-256 references use `sha256:` followed by 64 lowercase hex digits; the epoch is an unpadded decimal string in `0..2^53-1`. Do not treat a different JSON serialization as the same signed byte sequence.

## Validation status

Validated locally on Windows with Go 1.27.4 and cached, checksum-verified dependencies:

- 120 named leaf cases passed across the circuit, protocol, holder-key checks,
  parsers and proving-key preflight, including four parser fuzz seeds.
- An additional 10,000 generated parser fuzz inputs completed without failure.
- The separate CLI smoke run generated three fresh proofs. All three verified
  from public files; all 13 refusal cases produced their expected nonzero result.
- The relation has 6,114 constraints. Compressed proofs are 244 bytes; the
  compressed verification key is 828 bytes.
- In one local run, the two measured proof generations took 1,018 and 1,356 ms.
  Full wrapper verification took 91 and 246 ms, including circuit compilation and
  signature/trust checks. Setup took 11,498 ms. These are observations from a
  shared development PC, not latency guarantees or an inference benchmark.
- `go vet` and `go mod verify` passed. The public export check found no witness
  fields, selected private descriptor values, salts or proving/setup files.

The unit tests include newly signed changed statements whose old proofs must fail,
so valid signatures cannot mask a missing proof binding. Tests also refuse
unapproved members, inconsistent witnesses, wrong paths, changed public signals,
foreign keys, malformed encodings and oversized internal allocation counts.
Compilation or a mock constraint check alone is not counted as proof verification.

Linux execution was not performed: the existing local container engine did not
respond, and no VM or engine was started. Native Windows results do not replace
Linux validation or independent cryptographic review.

## Remaining work before runtime acceptance

- Independent review of the complete circuit, MiMC commitment/disclosure choices, parser and recipient trust procedure.
- A production setup/registration process, parameter provenance and a reviewed method for authenticating the expected request/claim commitment.
- Larger approved-set profiles and tests for their actual disclosure and resource bounds.
- Item 29's live acceptance rules: fresh challenge issuance, expiry, persistent replay state, withdrawal, epoch transitions, concurrent acceptance, crash recovery and rollback assumptions.
- Deployment testing of the real holder and recipient boundaries, and measured end-to-end costs on the intended platforms.

This verifier intentionally accepts a cryptographically valid historical statement without establishing current permission. It has no live clock, expiry policy, nonce-spend store, withdrawal source or durable acceptance transaction. A valid result is not permission to release a model key or serve a response. Proving model inference, physical location or benign model behavior is outside this relation.

## Primary references

- [gnark pinned source](https://github.com/Consensys/gnark/tree/v0.16.5)
- [gnark documentation](https://docs.gnark.consensys.com/)
- [gnark-crypto source revision](https://github.com/Consensys/gnark-crypto/tree/1b28c4e97311)
- [Edwards25519 package](https://pkg.go.dev/filippo.io/edwards25519@v1.2.0)
- [Groth16 paper](https://eprint.iacr.org/2016/260)
