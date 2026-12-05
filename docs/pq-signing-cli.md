# Post-quantum manifest signing from the CLI

The CLI exposes the SDK's existing **ML-DSA-65** and **Ed25519 + ML-DSA-65**
signature profiles. The default remains Ed25519. These are manifest signatures,
not broker transport encryption, hardware attestation or inference proofs.
Using a standardized algorithm does not make WCM a FIPS-validated module.

## Generate separate party keys

The example uses the identities in `python/examples/manifest.example.json`.
Each party must generate and protect its own private key in an actual deployment.
These commands are an operator demonstration with fresh local keys:

```sh
wcm keygen --algorithm hybrid-Ed25519-ML-DSA-65 --out builder.key
wcm keygen --algorithm ML-DSA-65 --out custodian.key
wcm sign python/examples/manifest.example.json --role builder --signer example-builder --key-file builder.key --out signed.json
wcm sign signed.json --role custodian --signer example-custodian --key-file custodian.key --out signed.json
wcm verify signed.json --trust-key builder example-builder builder.key.pub --trust-key custodian example-custodian custodian.key.pub
```

Use `--algorithm ML-DSA-65` for a PQ-only signer or
`--algorithm hybrid-Ed25519-ML-DSA-65` for a signer requiring both component
signatures. Algorithms can differ between parties. Each party still signs the
same existing WCM signed-field preimage, and required parties need distinct keys.

`sign --algorithm ALG` optionally asserts the expected profile; a mismatch
with the key file is refused. Otherwise the type is taken from the versioned
key file. A raw key file always means Ed25519, even if its bytes could also be
interpreted as a PQ seed. PQ signing requires the typed file.

## Distribute trust independently

Repeat `--trust-key ROLE SIGNER FILE` for every required role and exact identity.
A missing role binding, wrong identity, foreign key or signature algorithm
mismatch is refused. For a dual signer, both components must verify. Dropping
or damaging either is not a request to fall back to the other.

Trust keys and role assignments are operator inputs. Obtain and confirm them
independently of the manifest under review. A key's self-described `key_id`
is recomputed from its actual public material; it is not a trust certificate.
Keep private files private and distribute only `.pub` files.

Legacy `verify --key-file PUB` remains available for raw Ed25519 trust with its
existing flat-key semantics. It cannot be mixed with `--trust-key`; typed public
keys require the explicit role/identity form, including mixed-profile manifests.

## Key files and failure behavior

- Default Ed25519 keygen preserves the raw base64url files and stdout JSON.
- PQ/dual files are strict JSON with `format: wcm-signing-key/v1`, `kind`,
  `algorithm`, `key_id` and the required component fields. PQ private material
  uses `seed_b64url`; dual private material uses `ed25519_private_key_b64url`
  and `ml_dsa65_seed_b64url`. Public dual fields are
  `ed25519_public_key_b64url` and `ml_dsa65_public_key_b64url`.
- Duplicate, extra, missing or incorrectly typed fields are refused. Public
  inputs cannot contain the private form. Key input is bounded to 32,768 characters.
- Files contain **unencrypted secret material**. On POSIX, newly created private
  files use 0600 regardless of a permissive umask. Windows mode bits are not ACLs;
  use an appropriately protected directory. No Windows ACL provisioning is claimed.
- Key generation now refuses existing files and symbolic links. Choose a new
  output prefix for rotation. It does not truncate a key that is already present.
- Use a trusted output directory. The two-file operation is not a transaction;
  an I/O failure may leave a fresh partial file. No secure-erasure guarantee is made.
- Without native ML-DSA support, an explicit PQ operation reports an actionable
  error and fails. There is no automatic classical fallback.

These local file formats are CLI interchange formats, not changes to manifest
schema v1. A successful signature check establishes the manifest's authorization
under supplied trust, not release, execution or hardware qualification.
