# FlashProve interoperability groundwork: measured scope

Local validation date: 2026-12-04. WCM baseline: `9a09f4e`.
Public upstream revision: `9e2bdd8ff5bf9c62f18263d7dac189b0400b260c`.

The optional lab in `papers/flashprove-interoperability/` pins exact public source
and fixture bytes and implements bounded offline comparison. Its actual CPU
measurement is the upstream secondary Python verifier rejecting the public false
product proof at D4 (`BASE: the linear check fails`). Driver exit: 0, meaning the
expected negative control agreed. This is not a positive arithmetic-proof verdict.
One run's arithmetic-function time was 35.155 ms. No GPU or VM was used.

| Backlog 30 criterion | Evidence and status |
| --- | --- |
| Pinned public example returns recorded upstream verdict offline | Actual false toy control reproduces D4. Positive synthetic-model example is pinned but NOT VERIFIED locally: missing compatible Linux/g++13-built cp_verify. Positive verification criterion remains open. |
| Valid proof with other release/absent independent binding cannot match | Comparison logic tested using explicitly synthetic unit-policy observations; 24 unit tests passed overall. No positive FlashProve proof measurement is claimed. |
| Different decoding/unverified float relationship cannot yield exact inference | Unit tests refuse greedy/sampling mismatch; exact source inference always unestablished, including the fully matched integer-policy case. |
| Expired permission separate from historical validity; absent event time unknown | Unit tests preserve hypothetical historical validity while refusing expired/uncertain current permission. Actual measured model validity remains unestablished; event time unknown. |

The newly authored WCM v1 release fixture is a public marker artifact with digest
`sha256:5902a7bd121ef1961b2c504abb79298f589b100e7a8d29a374d4228463f09319`.
It passed SDK model parsing, but is unsigned, has no real keys/hardware claims and
has no authenticated mapping to the FlashProve commitment. The measured release
verdict is therefore unestablished. Neither inherited fixture IDs nor a proof's
own metadata supply an independent WCM approval.

To close the remaining work, run the pinned candidate and a corrupted proof on
an authorized supported CPU host with an independently pinned verifier build;
retain its exit code, full final line, covered/result-v1 fields, build/executable
identities and resource measurements. Obtain an independently authenticated mapping
of an actual WCM release to the committed integer representation and decoding mode.
A relation to an unverified floating-point source is still outside the statement.

This report claims research groundwork only. It adds no SDK dependency, runtime
acceptance, provider affiliation, inference guarantee or hardware-execution claim.
Pinned public provenance and reproduction commands are in the lab README and
`upstream-lock.json`; local detailed outputs are in queue `validation/zk/30-*`.
