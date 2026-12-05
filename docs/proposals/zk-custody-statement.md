# ZK custody statement: review-only proposal

**Status: encoding and disclosure groundwork for review. No proof engine or
production acceptance path is implemented by this proposal.** It does not change
WCM v1, mandatory L1-L4 conformance, the SDK, broker release rules or runtime
records. The examples are public synthetic placeholders.

A separate [experimental implementation](https://github.com/agentrust-io/weight-custody-manifest/tree/main/papers/zk-custody-membership)
now instantiates a restricted relation using gnark, BLS12-381 Groth16 and MiMC.
It uses a separately versioned field encoding and four-leaf approved set; it
does not accept these proposal fixtures as proofs or implement live permission.
The original proposal fixtures remain encoding/disclosure tests.

## The claim and the gap

A future recipient could ask: "Does the release committed for this exact request
belong to the release set approved under my policy, without publishing which
member it is?" That is a membership claim. It is not a claim that an LLM executed
correctly, that its baseline is benign, or that any hardware erased a key.

A valid proof beside a valid authorization is insufficient when each concerns a
different release, request, recipient or epoch. The proof must constrain one
private release throughout the relation, and the recipient must independently
connect its public inputs to the intended request and authorization.

The [TRACE composable-assurance draft](https://trace.agentrust-io.com/docs/rfcs/composable-zk-assurance/)
separates verifying evidence from establishing that it supports a specific claim.
This proposal applies that distinction to WCM membership inputs. It is not a
TRACE implementation or an endorsement by its authors. Existing
[WCM runtime records](https://github.com/agentrust-io/weight-custody-manifest/blob/main/python/src/wcm/runtime_records.py)
include raw weight/manifest hashes and lease IDs; publishing them can identify
the release even when a separate proof hides its witness.

## Required relation for a future registered program

Let the single private witness contain:

- `d`: the complete release descriptor using the approved artifact identity
  recipe and scope, including relevant weights, tokenizer and configuration.
- `path`: the approved-set membership path for exactly `d`.
- `r_release`, `r_claim`: independent secret commitment randomness.
- `claim`: the exact request or computation claim, encoded as the registered
  program specifies; this includes the intended operation and request binding.

The public values below form `x`. A future circuit must check all three equations
with **the same `d`**, not three unrelated private values:

```text
Member(Leaf(d), approved_set_root, path) = true
release_commitment = Com_release(d; r_release)
claim_commitment = Com_claim(d, claim, policy_digest, audience,
                            epoch, challenge; r_claim)
```

`Com_release` and `Com_claim` require separate domain tags. The commitment
construction must be binding and hiding under explicitly stated assumptions;
randomness must meet that construction's requirements. These symbols are
requirements, **not a newly specified cryptographic scheme**. The registered
program must pin concrete algorithms, leaf and claim encodings, path rules,
commitment widths, parameter provenance and witness constraints before a real
proof is accepted. A generic hash of public model identifiers is not a hiding
commitment. This encoding sketch reserves 32-byte commitments; a different width
requires a separately reviewed profile rather than truncation.

A membership proof may bind a claimed computation to `d`; it still does not prove
that computation happened or produced a correct output. An inference proof would
need a separate relation that actually evaluates the identified computation on
committed inputs and uses the same release binding. Merely sharing a string or
placing two valid proofs in one record does not compose those guarantees.

## Independently trusted recipient inputs

The recipient must obtain the allowed proof system, program digest, verification
material digest, approved-set root, policy, audience and current epoch from its
own trusted policy source, not accept values just because a proof carries them.
An incoming proof cannot register its own program, set root or verification key.
The program registry must tie the commitment profile to that program.

The recipient must also hold an **independently authenticated expected
`claim_commitment` for the actual request**. A prover-selected commitment next to
a valid membership proof is not evidence for an external request. Establishing
that association requires a recipient-established commitment/opening procedure,
a policy-approved trusted authorization over the exact commitment and claim, or
a separately verified relation to recipient-held claim data. That interface and
its privacy audience must be defined and tested before backlog 27. If the
association is unavailable, the claim remains unestablished even when a future
proof verifies. This proposal does not implement that association.

A verifier-issued unpredictable 32-byte challenge must be scoped to the same
recipient and request. A challenge is not trusted time. Epochs are policy
versions, not timestamps. A recipient must separately enforce expiration,
withdrawal, challenge reuse and current authorization. A proof computed earlier
cannot override a later withdrawal. Durable one-time acceptance and crash or
rollback behavior belong to the later recipient-acceptance work; this document
provides no recovery guarantee.

## Public-input schema and disclosure review

All fields are mandatory strings. Unknown or omitted fields are refused.
Identifiers are opaque and compared exactly; no URI or Unicode normalization is
performed. The ASCII subset avoids alternative text encodings in this initial
review profile.

| Field | Encoding and role | Public disclosure |
| --- | --- | --- |
| `profile` | Exact `wcm/zk-custody-statement/proposal-v1` | Names this draft |
| `claim_type` | Exact `approved-release-membership` | Reveals the narrow claim |
| `proof_system` | Lowercase ASCII ID, maximum 96 characters | Reveals proving technology; must be policy-allowed |
| `verifier_program_digest` | `sha256:` plus 64 lowercase hex digits | Identifies the exact reviewed relation/program |
| `verification_key_digest` | Same SHA-256 form | Identifies canonical key or transparent parameter material |
| `approved_set_root` | Same SHA-256 form | Stable set identity; membership or a small set can reveal candidates |
| `policy_digest` | Same SHA-256 form | Links reports under one policy; known policies may identify customers |
| `commitment_profile` | Lowercase ASCII ID, maximum 96 characters | Names a registered scheme; no scheme is selected by the example |
| `release_commitment` | `commitment:` plus 64 lowercase hex digits | Linkable if reused; hiding depends on the actual scheme and randomness |
| `claim_commitment` | Same commitment form | Can link the exact request/claim; requires independent expected binding |
| `audience` | Opaque ASCII ID, maximum 192 characters | May identify or narrow the recipient |
| `epoch` | Unpadded decimal string, 0 through 2^53-1 | Reveals a policy version and permits correlation |
| `challenge` | Exactly 64 lowercase hex digits | Links one challenge session; freshness requires recipient state |

Raw model/manifest hashes, release names, per-release routes, lease IDs and
witness data are excluded from this public statement. Adding them as surrounding
metadata may defeat concealment. Stable commitments, timing, audience and repeated
reports can still enable linkage; a single-member approved set identifies its
member by definition. No universal anonymity claim follows from this schema.
The [synthetic disclosure experiment](https://github.com/agentrust-io/weight-custody-manifest/tree/main/papers/zk-audit-disclosure)
provides a way to compare explicitly chosen public views, not a privacy proof.

The example's set, program, key and commitment bytes are placeholders. The proof
and commitment IDs begin with `unregistered-`. The encoding tool deliberately
accepts their byte shape but explicitly reports `proof_verified: false` and
`authorization_established: false`. A deployment registry must refuse them.

### Readable placeholder example

For review, the public object is shown below with indentation. The actual
canonical input is the unindented, newline-free `example.canonical.json`.
No listed value is a live approval, key or cryptographic commitment.

```json
{
  "approved_set_root": "sha256:b5df658907be58e7808edec5e732c69f03610f5a454810d1e8b0253e54e20987",
  "audience": "urn:example:recipient:review",
  "challenge": "3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b",
  "claim_commitment": "commitment:5757575757575757575757575757575757575757575757575757575757575757",
  "claim_type": "approved-release-membership",
  "commitment_profile": "unregistered-commitment-placeholder/v1",
  "epoch": "7",
  "policy_digest": "sha256:ca06814b276f66631986e9fc5ea6f0c45fabdb218af3c2bbd7b2dec6a7381f19",
  "profile": "wcm/zk-custody-statement/proposal-v1",
  "proof_system": "unregistered-research-placeholder/v1",
  "release_commitment": "commitment:4242424242424242424242424242424242424242424242424242424242424242",
  "verification_key_digest": "sha256:7d24c09a69bb5d27f6df374599f9a07635beaef12211bb364320b62914d7476e",
  "verifier_program_digest": "sha256:62b8a22e2f6cb341fba1e076ca8dc13e9a9b71c85f70c1141a7084d8d53ec592"
}
```

## Exact bytes and reproducible checks

`tools/zk_custody_statement.py` reuses WCM's canonicalizer on a strict all-string,
ASCII-only schema. Object keys are serialized in the following order (ordinary
ASCII sorting equals JCS UTF-16 sorting for these keys):

```text
approved_set_root, audience, challenge, claim_commitment, claim_type,
commitment_profile, epoch, policy_digest, profile, proof_system,
release_commitment, verification_key_digest, verifier_program_digest
```

UTF-8 JSON has sorted keys, compact punctuation, no escapes for ordinary ASCII,
no whitespace outside strings and no trailing newline. Numbers, null, booleans,
duplicate members, unknown fields, unsupported claim/profile values, noncanonical
hex and alternative ordering/escaping are refused by the strict parser. Values
can be encoded from an object in any insertion order; already encoded bytes must
match the one canonical form exactly. The maximum input is 16,384 bytes.

The review binding is:

```text
SHA-256(ASCII("WCM-ZK-CUSTODY-STATEMENT") || 00 ||
        ASCII("proposal-v1") || 00 || canonical_public_input_json)
```

This digest binds the public inputs for comparison; it is not a proof or
signature. The future proof relation must constrain those actual inputs. A hash
printed next to a proof does not establish that the prover used it.

From the repository root:

```console
python tools/zk_custody_statement.py conformance/proposals/zk-custody/example.canonical.json
python -m pytest python/tests/test_zk_statement_proposal.py
```

The frozen corpus contains a base case, one accepted mutation for every variable
public field, and refusal cases. Independent tests reconstruct the ASCII JSON
and domain-separated SHA-256 without using WCM's canonicalizer, check changed
fields yield different bindings, and confirm no raw release field is present.
This validates encoding and input binding only; there is no proof generation,
proof verification, cryptographic commitment validation or authorized release.

## Acceptance responsibilities and compatibility

| Assertion | Evidence required before a recipient may rely on it |
| --- | --- |
| Public input encoding is unambiguous | This encoder and matching independent vectors |
| The proof uses the intended program and verification material | Independently trusted registry and actual proof-engine verification |
| One hidden release belongs to the approved set and both commitments | Audited circuit constraining the shared witness relation above |
| The proof concerns this request | Independently authenticated expected claim binding and recipient challenge |
| Release/use is currently allowed | Existing WCM signature/policy checks plus current authorization and expiry/withdrawal state |
| A specific model executed correctly | Separate execution relation and evidence; not this membership statement |
| Receipt survived crash/restart without replay | Tested durable recipient state; outside this proposal |

Existing verifiers continue their existing WCM checks. They gain no ZK guarantee
and must not silently treat an unsupported proof attachment as supported evidence.
These experimental fields are not added to the WCM manifest schema. Existing
signed runtime records cannot be silently redacted or replaced while claiming
their original signature still authenticates a minimized view.

Next work requires choosing and reviewing the real proof/commitment construction,
settling the authenticated claim-binding interface, implementing the shared
witness relation, independent verification and then recipient lifecycle tests.
Post-quantum signatures or transport do not automatically make a chosen ZK proof
system post-quantum secure. No NIST/FIPS validation or inference guarantee is
claimed by this proposal.
