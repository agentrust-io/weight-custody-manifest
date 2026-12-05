# FlashProve interoperability: bounded offline groundwork

Optional research for local backlog 30, outside the WCM SDK and runtime. This
package compares separately: arithmetic verification, independently authenticated
release binding, decoding semantics and current permission. It does not claim a
verified model inference or complete the positive native-verifier acceptance
criterion on Windows. No production dependency or provider affiliation is implied.

## Pinned public inputs

The public Apache-2.0 upstream revision is
[`9e2bdd8ff5bf9c62f18263d7dac189b0400b260c`](https://github.com/anthropics/FlashProve/tree/9e2bdd8ff5bf9c62f18263d7dac189b0400b260c),
FlashProve 0.16.0-rc.26. `upstream-lock.json` records exact Git-blob SHA-256 and
size for every used fixture, verifier source and relevant provenance document.
The repository's third-party notices remain applicable. No external circuit or
verifier source is copied into WCM; the driver reads a separately obtained pinned
public source tree. No Custodian files, code, records, model or prompt are used.

The measured negative control is the 7,680-byte public
[`tiny.cheat-PSC_FALSE_TARGET.proof`](https://github.com/anthropics/FlashProve/blob/9e2bdd8ff5bf9c62f18263d7dac189b0400b260c/examples/protocol-toy-false-files/LIST.tsv).
Its SHA-256 is `9d7f3cf2a01e80261b093cd1003209687608ed562c21025e444c8ba3eb618c03`.
The unchanged upstream `tests/new/second/toy_check.py` function checks the toy
product relation `a_i * b_i = c_i`, with independently pinned public configuration
and parameters and the pinned `docs/format/format_rules.py` module. The wrapper
executes exactly those hash-checked source bytes, bypassing bytecode caches. This
is an actual CPU arithmetic check, not a mocked verdict. It returns the recorded
upstream refusal `BASE: the linear check fails` (D4).

The upstream secondary verifier takes its plans and parameters as given and does
not compute a soundness bound. Its independence from the C++ verifier is limited,
as documented in its own header. The false file's producer is not public; its
provenance is the pinned public fixture, not a freshly generated proof. This toy
contains public small-number witnesses; it neither proves inference nor measures
realistic confidentiality or inference performance.

The positive candidate is also pinned: `examples/accepted-proof`, its public key,
configuration, quantization scales, request, output and 4,145,300-byte proof. Its
commitment ID is
`79a5a2bc7a469b40df73dedf40abeb740671e8ae8077738bd3743897aeb22183`.
Upstream documents an integer synthetic model and greedy first-ranked tokens
61..63 and the next token (199), under exact-match policy. Its ID arrives with the
fixture, so it is sufficient only for a public self-consistency example. It is
not an independently approved WCM release binding.

## What executed, and the precise remaining input

On native Windows/Python 3.12, the offline driver exited 0 after the actual toy
negative control returned D4. A measured run took 35.155 ms inside the arithmetic
function; this is one shared-machine observation, not an inference benchmark.
The 24 separate compatibility and parser-bound unit tests passed.

The positive synthetic-model proof was **not executed**. Upstream `cp_verify`
needs a Linux build with g++ 13+ (or its documented tested clang route). No native
compatible binary/compiler was available. The Windows `bash.exe` found on PATH
is the WSL launcher, and no WSL, VM or container was started. The missing input is
an independently built and pinned compatible `cp_verify` executable and its
supported CPU environment. Its local exit code, last line and binary hash are
null, and arithmetic validity remains `unestablished`. Upstream's published `YES`
is not substituted for a local measurement.

The CLI can invoke an independently pinned `cp_verify` on a suitable future host.
That branch is prepared but has not been exercised locally. It fixes all fixture
files before execution, supplies the pinned commitment itself, bounds retained
output and checks exit code, last line and `result-v1` identity/coverage. It records
source-build and executable identities separately. It accepts no proof-supplied
verification key or unpinned executable. Neither the native model route nor a
positive proof is claimed tested by the unit policy comparisons.

## WCM release and trust

`release-fixture.json` is a newly authored unsigned synthetic WCM v1 manifest and
public marker artifact. The actual marker-byte digest is
`sha256:5902a7bd121ef1961b2c504abb79298f589b100e7a8d29a374d4228463f09319`.
The manifest parses under the baseline SDK (`9a09f4e`); its example keys and
measurements are placeholders and no hardware was attested. It is intentionally
not the FlashProve model. Hash equality alone authenticates no owner approval.

A real release match needs an independently authenticated recipient record tying
that WCM `weights_hash` to the exact committed integer representation, configuration,
quantization scales, commitment ID and decoding mode. The `Binding` and `Approval`
objects are trusted administrator inputs after that authentication; their authority
labels are not credentials. The default measured run supplies neither, so release
binding is `unestablished` and current use is refused. Never expose these objects
as prover-controlled approval assertions.

`assess` is a pure comparison function, not a proof verifier or a durable acceptance
transaction. Synthetic unit observations marked `valid` test policy logic only;
they are not fabricated measurements or evidence of a verified FlashProve proof.
Even complete matches yield only `comparison-only`, never a serving authorization.
The item 29 recipient experiment separately addresses ordering and persistence.

| Input condition | Arithmetic | Release binding | Current use |
| --- | --- | --- | --- |
| Actual pinned false-product control | Invalid (D4) | Unestablished | Refused |
| Positive candidate without local cp_verify | Unestablished | Unestablished | Refused |
| Unit-policy valid arithmetic, missing trusted binding | Valid hypothetical input | Unestablished | Refused |
| Unit-policy valid arithmetic, different release/representation/commitment | Valid hypothetical input | Unmatched | Refused |
| Unit-policy valid arithmetic, greedy vs sampling mismatch | Valid hypothetical input | Independent of decoding | Refused |
| Unit-policy valid arithmetic, approval expired or uncertainty touches deadline | Valid hypothetical input | Separately reported | Refused |

The half-open interval uses trusted inclusive decision-time bounds. Missing time
or authority refuses. An absent authenticated event-time assertion remains unknown.
No proof here establishes equality to a floating-point source model, Qwen exact
inference, stochastic sampling, physical hardware execution, location, current
permission or recall of a previously delivered result. `exact_source_inference`
and `hardware_execution` always remain `unestablished`.

## Reproduce without network during verification

Obtain the pinned public source revision separately. Preserve exact Git-blob bytes:
Windows newline conversion changes the configuration digest and is refused. In
this validation, files were restored directly from their exact pinned Git blobs;
no upstream source algorithm or fixture contents were edited.

```text
python research.py --upstream /absolute/path/FlashProve --out results.json
python -m unittest discover -s . -p test_research.py -v
```

On a supported host, add `--binary /absolute/path/cp_verify --binary-sha256 HEX`.
The hash must come from an independently trusted build, not its proof package.
Run as an ordinary user in accordance with upstream instructions. This driver does
not download anything, start virtualization, build a prover or use a GPU.

See `docs/validation/flashprove-interoperability-groundwork.md` for the acceptance
criterion status. Existing receipt-gated serving findings and their CC BY 4.0
license are unchanged; no material was copied from that paper.
