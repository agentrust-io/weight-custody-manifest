# Hybrid trust rotation exercise

`python/examples/hybrid_trust_rotation.py` is an offline administrator-controlled
exercise. It reuses WCM Ed25519 and hybrid Ed25519 + ML-DSA-65 signatures,
`VerificationContext` role/identity bindings and `OwnerEpochStore` transactions.
It does not introduce a signature construction or change manifest signing bytes.

The demonstrated phases are:

| Phase | Administrator-selected keys | Old classical release | New hybrid release |
|---|---|---|---|
| Prepare | Old role keys | Accept | Refuse |
| Overlap | Old and new role keys | Accept | Accept |
| Retire | New hybrid role keys only | Refuse | Accept |

Every row assumes an unchanged, otherwise valid manifest, correct role identities,
current epoch and an evaluation within the administrator's policy interval.
Missing/mutated hybrid components, foreign keys and wrong role bindings refuse.
Each phase has a finite, timezone-aware interval; expiry and exact interval-end
evaluation refuse. Signed `signed_at` claims do not establish trusted issue time.

Use a private, trusted owner-side database and a stable namespace. Construct a
`TrustSnapshot`, create a `RotationVerifier` with an explicitly supplied trusted
clock, and invoke `activate()` only through the administrator control plane.
Subsequent requests call `verify(manifest)`; they cannot supply replacement keys,
profiles, epochs or a different trust database. Never expose `activate()` as an
unauthenticated request endpoint. The snapshot is an administrator input, not a
signed policy distribution protocol.

The phase names describe the chosen keys; they do not constrain a trusted
administrator's future policy choices. An intentional later downgrade by that
administrator is outside this exercise's rollback refusal.

New epochs invalidate older verifier objects even after process restart. A
same-epoch different snapshot refuses. Keep the database transaction through the
verification decision so a parallel policy update cannot interleave with it.
Deleting, replacing or rolling back the database, changing its namespace, altering
the process or rolling back its clock is outside this software-only guarantee.
This exercise does not erase already released model keys or stop running workers.

The signature policy and key-transport policy are independent. A hybrid-signed
manifest may still be configured for X25519 transport. The result reports that
configuration and explicitly does not claim transport capability verification.
Use the broker's separate capability checks for actual release transport.
Missing native ML-DSA support refuses snapshot construction or verification;
there is no automatic classical fallback. Remaining classical trust layers are
not upgraded by this exercise.

Historical signature verification is a separate operation against archived trust
material. A retired signature can remain mathematically valid while current
permission refuses. An old signed timestamp alone cannot establish that issuance
preceded revocation. The exercise leaves the historical record unchanged.

The machine-readable test matrix is in
`conformance/profiles/hybrid-rotation/matrix.json`. It is an example profile and
test plan, not an additional mandatory WCM conformance level. The associated
tests generate disposable keys and verify actual cryptographic signatures.

From `python/`, run `python -m pytest -q tests/test_hybrid_trust_rotation.py`.
