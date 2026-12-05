# Local broker benchmark

Run `python python/examples/benchmark_broker.py --iterations 25 --warmups 3`.
The example exercises the real `KeyBrokerService.verify_and_release` and
`verify_for_renewal` paths with X25519 and opt-in hybrid ML-KEM-768 + X25519.
It uses disposable keys and locally signed **synthetic JSON quotes**, not vendor
hardware evidence. Both modes require actual CPU-quote signature, chain, nonce
and transport-key verification by the reference verifier.

Each sample generates a fresh challenge and recipient key. Every initial release
must decrypt to the expected random key. Every signed keyless renewal must verify
against the independently held broker key and bind the manifest, evidence and
challenge. Reusing that challenge must be refused. Renewals transport no key;
their size is not an ML-KEM ciphertext cost.

JSON includes raw samples, warmups, failures, median, nearest-rank p95, platform,
Python/cryptography/OpenSSL versions and comparable encoded message sizes.
`broker_ms` times only the actual broker call. The larger local cycle also times
fresh key/evidence creation, verification and replay checks. Broker calls include
synthetic quote verification; network, real attestation, inference and holder
services are absent. Manifest approval is pinned by identity outside timing.
Do not compare these results to a hardware end-to-end service latency.

The benchmark fails when a returned value cannot be verified. CI smoke tests
check counts, cryptographic round trips, refusals and schema invariants, **not a
machine-dependent performance threshold**. Use a quiet host and retain several
runs before drawing performance conclusions. Native PQ support is required;
unavailable cryptography support is an error, never a classical downgrade.
