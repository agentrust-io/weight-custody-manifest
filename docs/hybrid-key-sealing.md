# Experimental hybrid key-share protection

Status: opt-in experimental SDK feature, using finalized NIST guidance. The WCM
wire format is experimental; it is not a NIST-standardized envelope or a
FIPS-validated module. No deployment, hardware validation, manifest-schema
change or default-profile migration is included.

## Purpose and construction

A captured X25519-only seal could become decryptable if the classical exchange
is broken in the future. This profile adds ML-KEM-768 to protect the transported
model key or share. It does not change threshold sharing itself.

The profile uses native ML-KEM-768 (FIPS 203) and X25519, combines their shared
secrets using one-step SHA3-256 derivation (SP 800-56C Rev. 2 section 4.1,
following SP 800-227 section 4.6), and encrypts with AES-256-GCM (SP 800-38D).
Both public keys and both encapsulation components enter the derivation.
There is no X-Wing draft dependency, TLS/HPKE interoperability claim, or new
implementation of the underlying asymmetric primitives.

This is a NIST-guided construction, not a certification or a formal security
proof for this WCM protocol. X25519 is not independently NIST-approved key
agreement. The FIPS qualification conditions are described below. Replacing a
reviewed draft construction with this profile does not remove the need for
independent cryptographic review.

Protection here concerns sealed keys/shares. Ed25519 grants, manifest signatures,
attestation certificate chains, TLS, storage and time sources are separate.
Do not describe the complete system as post-quantum secure because this transport
profile is enabled.

## API

```python
from wcm import (
    generate_hybrid_transport_keypair, seal_to_hybrid_public_key,
    open_hybrid_sealed,
)

private, public = generate_hybrid_transport_keypair()
# Authenticate public directly with the holder or through verified runtime evidence.
context = b"holder-A:model-digest:provisioning-transaction-1"
sealed = seal_to_hybrid_public_key(public, b"non-secret-example-share", context)
assert open_hybrid_sealed(sealed, private, context) == b"non-secret-example-share"
```

Each component is generated independently with the native backend RNG.
`HybridTransportPrivateKey(encoded)` restores a versioned 101-byte private
encoding. Use `private_bytes_raw()` only for protected caller-managed storage;
never log or transmit its output. The object representation redacts secrets.
Python does not guarantee erasure of all copies of private keys or shared secrets.

Payload and associated data (AAD) are each limited to 65,536 bytes. This API is
for keys/shares, not model files. Invalid encodings, wrong keys/context, tampered
blobs, unsupported backends and mismatched profiles raise `SealError`. There is
no retry with classical-only protection.

## Release gate and quote binding

```python
from wcm import HYBRID_TRANSPORT_PROFILE, KeyBrokerService

kbs = KeyBrokerService(
    keystore,
    transport_profile=HYBRID_TRANSPORT_PROFILE,
    require_channel_binding=True,
    require_cpu_quote_verification=True,
    cpu_quote_verifier=qualified_quote_verifier,
    trusted_manifest_identities=approved_manifest_digests,
)
```

The profile is trusted broker configuration, not a requester-selected negotiation
field. Unknown profiles and hybrid mode without channel binding are refused.
Hybrid release always requires a configured CPU quote verifier and successful
verification of the quote binding to the nonce and complete recipient descriptor.
This applies to initial releases and renewals, even when the manifest sets
`require_evidence_verification: false` or the caller leaves
`require_cpu_quote_verification` at its default (or explicitly sets it to `False`).
Without a verifier, release fails the `cpu_quote_verified` check and returns no
plaintext or sealed key. Descriptor validation alone does not authenticate a
recipient; there is no structural-only hybrid broker mode.

The standalone sealing API does not verify quotes or authorize release. Its
caller must authenticate the recipient and apply its own release policy. The
classical broker's existing structural-only policy remains unchanged.

A hybrid broker refuses classical keys; the unchanged classical default refuses
hybrid descriptors. Sealing failure returns neither plaintext nor a sealed key.
Existing policy checks and single-use challenges still apply, including nonce
consumption after a failed release attempt.

`cpu.transport_public_key` contains canonical lowercase hex of the complete
versioned public descriptor. Existing quote machinery binds
`SHA256(nonce_bytes || descriptor_bytes)` in REPORT_DATA. Both public keys and
the format version must be covered. Binding just the classical component is
insufficient.

Local release tests use signed synthetic quote bodies and test certificate
chains. They are not TDX/SNP hardware quotes. Protected key generation, actual
quote capture and hardware adapters remain to be qualified. The native-SNP
provisioning CLI and HTTP server configuration are not migrated; holder/runtime
services must explicitly adopt the new API on both provisioning and release
hops. Upgrading the library alone does not migrate a deployment.

## Wire format and key derivation

Profile: `mlkem768-x25519-sha3-256-aes256gcm-v1`.
The binary envelope version is **2**, reserving version 1 for the earlier local
X-Wing experiment. Old hybrid descriptors, envelopes and private encodings are
refused. There is no automatic conversion. The existing classical format is
unchanged and remains a separate API.

| Object | Encoding |
| --- | --- |
| Private key | `WCMK` + `02` + ML-KEM seed (64 bytes, d then z) + X25519 private bytes (32): **101 bytes** |
| Public descriptor D | `WCMH` + `02` + ML-KEM public key (1184) + X25519 public key (32): **1221 bytes** |
| Encapsulation C | ML-KEM ciphertext (1088) + ephemeral X25519 public key (32): **1120 bytes** |
| Header H | `WCMH` + `02` + C + 12-byte nonce: **1137 bytes** |
| Sealed envelope | H + AES-256-GCM ciphertext + full 16-byte tag: **1153 bytes + payload** |

All sizes above are fixed except payload and caller AAD. `02` denotes one byte.
Private and public prefixes are deliberately different.

```text
Z         = ss_M (32 bytes) || ss_X (32 bytes)
domain    = ASCII("wcm/sealed-key/mlkem768-x25519-sha3-256-aes256gcm/v1") || 00
FixedInfo = C || D || domain || uint32_be(256)
AES_key   = SHA3-256(uint32_be(1) || Z || FixedInfo)
AEAD_AAD  = H || D || caller_aad
```

`ConcatKDFHash` supplies the required one-step counter. ML-KEM comes first in Z;
the ordering, domain, output length, both ciphertext components and both public
keys are fixed by this profile. The counter is explicit rather than omitted
from the simplified combiner notation. Tests check this encoding with an
independent `hashlib` oracle and check both directions of envelope compatibility.
This oracle is a test implementation, not an independent security review.

Each seal generates a fresh native ML-KEM encapsulation, fresh ephemeral X25519
key and random 96-bit GCM nonce. Nonce reuse under the same AES key must never
be introduced by caching or retry logic. There is no reusable traffic key here.
The present OS/backend RNG configuration has not undergone FIPS validation.

X25519 low-order/all-zero shared secrets are refused by the native backend.
ML-KEM coefficient checks occur before encapsulation. A changed ML-KEM
ciphertext may yield an implicit-rejection secret; the GCM tag check then
refuses it. No unauthenticated plaintext is returned.

## Reference HTTP broker configuration

For the mounted-key reference server (`wcm.server:app_from_env`), select the
existing hybrid transport with trusted process-start configuration:

```sh
export WCM_TRANSPORT_PROFILE=mlkem768-x25519-sha3-256-aes256gcm-v1
```

Leaving this variable unset preserves `x25519`. An explicit empty value, an
unknown profile, or unavailable native hybrid operations refuses startup. The
factory performs a throwaway round trip through the existing hybrid API to
check backend availability; this is not cryptographic-module certification.
Changing the environment after construction does not change a running broker.
A request cannot select a weaker transport or negotiate a fallback.

The [reference KBS trust configuration](reference-kbs.md) still applies:
`WCM_CPU_TRUST_ROOT_FILE`, its required launch-measurement offset, and exact
approved manifest identities must be independently configured. Without a CPU
trust root, health and challenges remain available but releases are refused.
The complete versioned runtime descriptor must be bound into the signed quote;
a classical key or substituted component is refused in hybrid mode. GPU
verification remains separately required whenever GPU evidence is present.

The reference HTTP surface exposes `/challenge` and `/release`, not a renewal
endpoint. The environment-built broker retains the same checks when a separate
SDK caller invokes its existing `renewal=True` path. No new network renewal
protocol is introduced here.

This selects broker-to-runtime transport only. It does not protect provisioning
keys from the broker's administrator, enable a second provisioning hop, or
make the reference HTTP service a production-qualified deployment. Local tests
use signed reports under a synthetic certificate root and in-process HTTP
requests; they are not hardware or network-deployment validation.

## What this does not enforce

The raw sealer does not authenticate the sender, enforce authorization or
thresholds, reject replay, or make ciphertext expire. The caller must authenticate
recipient keys and verify grants, transaction context, replay state and validity.
KBS challenge checks cover its release path, not arbitrary reuse of exported
ciphertext. The two-holder test composes independent brokers in a test harness;
it is not a production holder/grant service.

Possession of the complete recipient private key can decrypt recorded envelopes.
This is not forward secrecy against later full-key compromise. Rotation and
destruction require deployment-specific controls. No all-copy zeroization,
side-channel resistance, hardware qualification or end-to-end PQ guarantee is
established by these software tests.

## FIPS validation boundary

**WCM is not FIPS-validated.** Using standardized algorithms and passing test
vectors are not a module certificate. A specific cryptographic module, version,
operating environment and approved mode must be assessed through an accredited
laboratory and CMVP. Algorithm validation is a separate prerequisite.

CMVP Implementation Guidance D.S permits X25519 as an auxiliary non-approved
component of an approved ML-KEM hybrid, subject to restrictions. The module
must enforce the allowed combinations and shared-secret sequencing and provide
an approved combiner. Standalone X25519 does not thereby become approved.

Here Python orchestrates components and concatenates their shared secrets;
no validated module boundary or approved operating mode has been established.
Pointing this code at a validated OpenSSL provider alone would not establish
validation of that composition.

The practical next step is to identify a validated module whose certificate
and security policy cover the required hybrid service, KDF, AES-GCM and RNG,
then integrate and test within those boundaries. If no suitable service exists,
a dedicated module and laboratory validation are a separate project. The
reference SDK should not claim certification for either route without evidence.

## Reproduction and remaining checks

### Portable envelope-opening vectors

[Read the public test corpus](https://github.com/agentrust-io/weight-custody-manifest/blob/main/conformance/interop/hybrid-seal-v1.json)
to check a receiver implementation without generating random test inputs.
Decode each `*_hex` field as bytes. `public_test_receiver_hex` is a deliberately
published synthetic private encoding shared by all cases. Derive its public
descriptor and compare with `descriptor_hex`. For each case, open
`envelope_hex` with `aad_hex` as caller-supplied associated data. Return the
exact plaintext indicated by `expected_plaintext_hex`: an empty string means
successful decryption of zero bytes, and JSON `null` requires refusal with no
plaintext.

The recipient uses the ML-KEM seed bytes 0 through 63 and X25519 private bytes
0 through 31. A primitive-level sender using the wire format above produced
the two accepted envelopes with fresh encapsulations, ephemeral X25519 keys
and nonces. The ten cases contain two accepted envelopes and eight refusals:
wrong caller context, an unsupported version, a changed authentication tag,
three truncations, a low-order X25519 ephemeral key and a changed ML-KEM
ciphertext. The Python tests check each verdict and cross-check both accepted
envelopes using the direct SHA3-256 derivation without the SDK parser or KDF.

Use the corpus from the same pinned checkout or release as the implementation.
The wheel includes identical bytes at `wcm/_conformance/interop/hybrid-seal-v1.json`.
The receiver's published private bytes must never protect a real key or share.
These opening fixtures are a small interoperability corpus, not exhaustive
parser coverage or FIPS validation. Sender
authorization, replay and expiry are separate checks. The ordinary L1-L4
conformance score is unchanged.

### Independent native receiver

The [Go reader](https://github.com/agentrust-io/weight-custody-manifest/tree/main/conformance/interop/go-hybrid)
opens the same ten frozen cases using Go's native ML-KEM, X25519, SHA3 and AES-GCM
implementations, with no Python/WCM crypto imports or third-party Go modules.
It derives and checks the published descriptor, requires exact recovered bytes,
and reports each accepted/refused case without printing plaintext. CI pins Go
1.27.4 and runs the static reader in a Python-free, network-disabled container.

This adds a second-language receiver check for this corpus, not protocol security
review, a sender implementation or production qualification. See its README for
exit statuses, malformed-input checks, test bounds and offline reproduction.

```sh
python -m pip install --require-hashes -r requirements/dev.txt
python -m pip install --require-hashes -r python/docker/requirements-build.lock
python -m pip install --no-deps --no-build-isolation ./python
cd python
PYTHONPATH=src python -m pytest tests/test_hybrid_seal.py tests/test_hybrid_release.py tests/test_hybrid_nist.py -q
PYTHONPATH=src python -m pytest -q --cov=wcm
python -m mypy src/wcm
python -m bandit -q -c pyproject.toml -r src/wcm
```

On PowerShell set `$env:PYTHONPATH = (Resolve-Path src).Path` before testing.
The native Windows run excluded the Bash/jq workflow test file. The complete
[local Linux matrix](validation/hybrid-key-sealing-linux-2026-11-12.md) subsequently
passed on Python 3.11, 3.12 and 3.13. Repository CI remains a merge gate.

Independent protocol review remains necessary; inclusion in the SDK and passing
CI are not deployment qualification. Before deployment, qualify protected key
storage and quote binding, integrate both transport hops and enforce the
application's authenticated key/grant/rotation/recovery policies.

## Sources

- [NIST FIPS 203, ML-KEM](https://csrc.nist.gov/pubs/fips/203/final).
- [NIST SP 800-227, final September 2025](https://csrc.nist.gov/pubs/sp/800/227/final), section 4.6.
- [NIST SP 800-56C Rev. 2, final August 2020](https://csrc.nist.gov/pubs/sp/800/56/c/r2/final), section 4.1.
- [NIST SP 800-38D, AES-GCM](https://csrc.nist.gov/pubs/sp/800/38/d/final).
- [NIST AES-GCM examples](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_GCM.pdf), AES-256 Example 2.
- [NIST ACVP test vectors](https://github.com/usnistgov/ACVP-Server/tree/975de31eb83d87039ec88934fdc47d8c312b892d/gen-val/json-files/ML-KEM-keyGen-FIPS203). The fixture records the source revision, source checksum and 25 selected test IDs. All fixture seeds are public test data.
- [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748.html#section-6.1), X25519 vector.
- [CMVP FIPS 140-3 Implementation Guidance](https://csrc.nist.gov/csrc/media/Projects/cryptographic-module-validation-program/documents/fips%20140-3/FIPS%20140-3%20IG.pdf), D.S, version consulted 19 August 2026.
- [CMVP validation process](https://csrc.nist.gov/projects/cryptographic-module-validation-program).
- [Algorithm validation program](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program).
