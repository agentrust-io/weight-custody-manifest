# Recipient acceptance after historical proof verification

Optional, newly authored research extension for local backlog 29. It changes no
WCM v1 key-release, SDK, runtime, broker or mandatory conformance behavior. It
invokes the real pinned gnark custody verifier from the parent directory; it
never accepts a caller's `verified: true` assertion. Historical arithmetic and
holder-signature verification remain separately visible in every decision.

## Recipient trust boundary

`Receiver` construction and `enroll`, `withdraw`, and `advance_epoch` are trusted
recipient administrative operations, not public request handlers. The database,
binary, expected statement, trust file and verifying key must be independently
provisioned and protected from the prover. An authority identifier is an audit
label, not an authentication mechanism. This small local driver deliberately
provides no remote administrative API or authentication service. Never expose
those methods to an untrusted caller. Deployment needs an authenticated channel
and recipient authorization check before calling them.

The exact registered expected statement fixes the request digest, recipient
(audience), approval policy, epoch, challenge, release and claim commitments,
program and verifying-key identities. The independent recipient approval adds
its authenticated authority and `[not_before, deadline)` interval. This local
approval must be obtained independently of the proof; the historical statement's
holder signatures alone contain no live deadline. Enrollment is immutable. A new
approval requires a new challenge and database registration. The test fixtures
simulate this administrative boundary under one local account; they do not
establish independently administered organizations.

Only `submit(bundle=..., payload=..., idempotency_key=...)` accepts prover input.
It checks the request bytes against the signed, independently expected digest,
then calls the actual pinned CPU verifier with copied public-only inputs. The
verifier binary is checked against an independently supplied SHA-256 pin on every
call. No private witness, proving key, fake verifier or network lookup is used.
Protect the binary and its directories against replacement during execution;
this wrapper is not an OS isolation boundary.

## Clock and ordered decisions

No ordinary wall clock is silently trusted. The recipient must provision a
`TimeBounds` provider independently of the request. Its inclusive integer bounds
must cover the actual durable decision's linearization time, including clock
uncertainty and transaction/commit latency. This requirement is an explicit
trusted-clock assumption; the driver cannot manufacture or validate that external
guarantee. Test ticks are synthetic, not Unix time. A real deployment must define
its time unit, authenticated source, maximum uncertainty and commit-latency bound.
Missing or malformed bounds deny. Approval requires `earliest >= not_before` and
`latest < deadline`; crossing the deadline or activation boundary denies. A
persisted nondecreasing lower-time floor rejects clock rollback visible locally.
It does not defend against restoring an older whole database or lying time source.

Each operation takes SQLite's `BEGIN IMMEDIATE` write lock. Approval, withdrawal,
epoch advancement, acceptance and refusal share an increasing durable sequence.
SQLite `synchronous=FULL` is requested with its normal rollback journal. Acceptance
records its receipt, event and one-shot challenge consumption in the same commit.
The lock's winning order, not thread start time or proof generation time, decides:

| Recipient-committed order | New request outcome |
| --- | --- |
| Approval, valid proof, time within interval | One acceptance and challenge spend |
| Approval, withdrawal, request | Refusal; historical proof remains valid |
| Approval, acceptance, withdrawal | Acceptance remains historical; withdrawal affects later requests |
| Approval, epoch advance, request from old epoch | Refusal |
| No independent approval or trusted time | Refusal |
| Same accepted request/key replayed after expiry or withdrawal | Original historical receipt; zero new acceptances; current use not reassessed |
| Same key with changed proof or payload | Idempotency conflict |
| Different key for a spent challenge | Refusal |

The fingerprint includes exact proof-bundle and request bytes; a randomized new
proof counts as changed input under an old key. Refusals are durable too. Retry an
identical refused request and the original refusal is returned. A malformed input
that fails parsing or a local I/O/verifier failure can abort without a receipt;
none creates acceptance. A replayed receipt is not renewed permission or a second
side effect. This driver performs no delivery, service call or key release; an
external consumer must bind any side effect to this durable receipt with its own
transaction/outbox protocol.

Only withdrawals actually received and committed by this recipient are known.
An undelivered withdrawal cannot be inferred from the proof. A proof has no
trusted event-time assertion here, so historical computation time is unknown.
A previously delivered plaintext or accepted result cannot be recalled.

## Run the experiment

Build the parent gnark command as documented in its README, then record its hash
from that independently trusted build. Run a fresh synthetic demo into a new path:

```text
wcm-zk demo --out NEW_DEMO
python test_recipient.py --binary /absolute/path/wcm-zk --binary-sha256 sha256:HEX --public NEW_DEMO/public --out NEW_RESULTS
```

On Windows use the `.exe` name. `test_recipient.py` reads the deterministic corpus
at `conformance/proposals/zk-custody/acceptance/cases.json` and writes ordered event
traces and original historical verdicts into `results.json`. Keep NEW_DEMO's
private directory private. The public demo statement/request is synthetic.

Local native Windows/Python 3.12 validation on 2026-12-04 passed **32 cases** using
fresh real Groth16 proofs. The pinned executable SHA-256 was
`be812a6b1c217ff849d7687a408463bd2d3b24b179ff4a0cfa7c2f39891e045c`, built for
baseline `9a09f4e` with Go 1.27.4. Cases cover deadline and uncertainty boundaries,
missing authority/time, changed request/context/challenge/epoch, tampered proof,
payload mismatch, one-shot challenge consumption, identical concurrent requests,
both overlapping withdrawal/acceptance orders, restart replay after expiry and
withdrawal, and termination of a process during an uncommitted write. A committed
receipt is recovered; the killed writer's partial acceptance and receipt vanish.
No GPU, VM, model execution or protected hardware was used.

Crash tests concern process termination and SQLite transactional recovery on the
local filesystem. They do not simulate physical disk failure, faulty storage,
network filesystems, malicious local administrators, rollback from backups or
availability attacks. External rollback-resistant storage, independent clock and
control-channel authentication remain deployment requirements. Receipt-gated
serving is related but separate: see `papers/receipt-gated-model-serving/README.md`
(CC BY 4.0). No source or records from that paper were copied into this extension.
