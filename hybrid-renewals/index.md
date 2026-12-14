# Experimental hybrid renewal signatures

A WCM broker can sign a keyless renewal decision with both Ed25519 and ML-DSA-65 (FIPS 204). A trusted application can pin the combined public key before starting a session. Both signatures must verify. Classical Ed25519 remains the default. This is an optional Python SDK experiment. Both signatures come from one broker. The number of authorities is unchanged.

## Configuration

Upgrade both the broker and the verifier before enabling the hybrid profile. Both need native ML-DSA-65 support in `cryptography`. Legacy Ed25519 verifiers reject hybrid decisions. The following fragments assume an existing broker configuration and an authenticated initial release.

```
from wcm import KeyBrokerService, generate_hybrid, renewal_public_key

# Demonstration only. In a deployment, provision a dedicated renewal pair
# and distribute the full public pin through an authenticated channel.
signer = generate_hybrid()
trusted_pin = renewal_public_key(signer)
broker = KeyBrokerService(
    keystore,
    renewal_signing_key=signer,
    trusted_manifest_identities=approved_manifest_digests,
)
```

The normal release policy, evidence and transport requirements still apply. The example below uses the default X25519 transport. On the recipient, `trusted_pin` comes from the independently authenticated channel.

```
from wcm.custody import EnclaveSession

session = EnclaveSession.from_release(
    manifest, release,
    expected_renewal_public_key_b64url=trusted_pin,
    transport_private_key=transport_private_key,
    max_operations=operation_budget,
)
# Obtain fresh evidence for the broker's next single-use challenge.
decision = broker.verify_for_renewal(manifest, fresh_evidence)
session.apply_renewal(manifest, decision, evidence=fresh_evidence)
```

Authenticate the initial release in all cases. Supplying the expected pin additionally requires the matching broker key and manifest digest before opening the sealed key. If omitted, the session uses the key delivered in the authenticated release. Each subsequent decision must match the full public pin bound at release. A reviewer must supply a trusted pin to `decision.verify(trusted_pin)`. Copying the key from the decision itself only checks internal consistency. Key rotation requires a new authenticated pin and session. Never replace the pin of an active session to accommodate an unexpected key.

## Encoding and verification

| Field               | Hybrid profile                                                                       |
| ------------------- | ------------------------------------------------------------------------------------ |
| `kind`              | `wcm-renewal/v1`                                                                     |
| `algorithm`         | `hybrid-Ed25519-ML-DSA-65`                                                           |
| `public_key_b64url` | Ed25519 raw public key (32 bytes) followed by ML-DSA-65 raw public key (1,952 bytes) |
| `signature_b64url`  | Ed25519 signature (64 bytes) followed by ML-DSA-65 signature (3,309 bytes)           |

The renewal record uses a different encoding from a hybrid manifest signature. Encode each concatenation once as canonical, unpadded base64url. Both algorithms sign the same WCM canonical JSON of all decision fields except `signature_b64url`, omitting null object values. This includes the algorithm, combined pin, evidence and nonce hashes, gate results, identity and time bounds. ML-DSA uses the pure signature operation with empty context. The original Ed25519 layout and canonical message are unchanged.

Verification selects the expected algorithm by the exact length of the trusted pin, rejects profile or key mismatches, verifies the Ed25519 component and, for hybrid pins, verifies the ML-DSA component as well. Malformed encodings, unavailable ML-DSA support and either signature failure cannot authorize renewal. A broker unable to sign must propagate failure. There is no fallback.

A signed denial can pass `decision.verify(trusted_pin)`. When a matching, current decision denies renewal, `session.apply_renewal` raises `RenewalDenied`. See SPEC section 3.2 for how to handle that verdict. A failure to verify a response is inconclusive. Neither outcome extends the lease.

The renewal ID hashes the canonical signing payload with SHA-256, excluding the signature. Re-signing the same payload cannot reset replay protection within the session, even when ML-DSA produces different signature bytes. An archive digest over the full decision can change on re-signing. A verifier must check both references when an archive binds both.

## Limits

Signature validity alone cannot establish execution, freshness or current authorization. Session application still enforces the evidence, policy, gate, uniqueness, operation and timing rules. The decision application window is separate from the custody lease. This change applies only to broker renewal signatures. Key-share transport, manifest signatures, hardware attestation, holder grants, and external audit records have their own algorithms and trust requirements. The hybrid protocol has not received independent cryptographic review or FIPS validation.

See [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) and [experimental hybrid key-share protection](https://wcm.agentrust-io.com/hybrid-key-sealing/index.md).
