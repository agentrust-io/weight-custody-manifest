# TRACE authorization references: WCM-side replay

The [existing WCM bridge](https://github.com/revenue7-eng/wcm-trace-custody/tree/971fca3ba844700c96e754fc17c5bad9f5477d67) maps `authorized-intent` to a WCM renewal decision. This original fixture matrix follows that WCM mapping, not its Custodian receipt mapping. The bridge README and Apache-2.0 license were checked on 2026-12-04. No downstream implementation, fixtures, Custodian code, data or records were copied. All new material is Apache-2.0.

The [TRACE references registry](https://github.com/agentrust-io/trace-spec/blob/516fae0709642ea09a0b1f299f8a75f7fb5dc358/docs/references-registry.md) separates an external reference from the Trust Record's verification. This checker operates on an extracted reference context. It does **not** parse, authenticate or grade a complete TRACE record: that remains the caller's separate prerequisite. A reference failure never invalidates a TRACE record. The retained WCM runtime record is authenticated separately with its pinned observer key.

The profile `wcm-renewal-reference-null-omission-v1` pins WCM `9a09f4e`. Reference id is the WCM renewal identity (hash of signing payload); reference digest covers the complete stored decision including signature. Both use WCM canonicalization: omit null-valued object members recursively, retain array elements, then canonicalize. This differs from unmodified RFC 8785 over explicit nulls. The restricted portable fixtures use ASCII strings, safe integers and UTC timestamps at exact second precision; the independent JavaScript reader is not a general-purpose JCS or TRACE implementation.

Run from the repository root:

```sh
python python/examples/trace_authorization.py
node conformance/interop/trace-authorization/verify.mjs
python -m pytest -q python/tests/test_trace_authorization_interop.py
```

`conformance/interop/trace-authorization/matrix.json` retains source revisions, input identifiers and expected verdicts. Python uses WCM RenewalDecision and RuntimeRecord verification plus the existing canonicalizer. JavaScript independently encodes and verifies using Node's standard crypto library. They must agree on the exact canonical bytes, null-handling and every retained verdict.

A valid link requires the trusted broker signature, exact reference id and digest, approved model and manifest identities, a matching retained evidence digest, and the issuer's complete positive gate-check claims. Those claims are a labeled software evaluator simulation, not hardware appraisal or a fresh release gate. The example uses WCM SoftwareProvider. No key is released.

Time is graded separately. Record `iat` is deliberately a day later; it never supplies event time. Without separate time evidence the result is `unestablished`, even when the link verifies. A separately signed synthetic observer statement binds an event time to the WCM record hash; the fixture checks `issued_at <= event_time < expires_at`. Exact expiry fails. A changed witness is untrusted. This demonstrates comparison under the assumed observer trust; it does not prove a real execution or inference occurred.

Wrong model, reference digest, id or issuer gives a distinct non-success link; a signed denial is not a release. The retained runtime signature still verifies in each of these cases. `new_release_grant` is always false. Actual execution, current policy, revocation, trusted event time and complete TRACE verification require independent evidence.
