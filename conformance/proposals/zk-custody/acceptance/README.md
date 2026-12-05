# Experiment 29: ordered recipient acceptance

The driver and its trust/clock/persistence assumptions are documented in
`papers/zk-custody-membership/recipient-acceptance/README.md`. These vectors are
optional research inputs, not WCM v1 mandatory conformance. Each run verifies a
fresh, real proof; no `proof_valid` fixture flag is trusted. Times are deterministic
synthetic ticks, and the enrolled half-open approval interval is [100, 200).

The additional driver tests exercise concurrency, persistent restart, crash
rollback, replay, proof/request/context substitution and administrative failures.
