# Declared model-memory observation, portable profile v1

Optional offline replay profile for the existing WCM model_memory API at base `9a09f4e`. No changes to the manifest, KBS default release behavior, or L2 test-region memory-sweep vectors. Original synthetic data, signatures, code and prose are Apache-2.0; no external fixture or customer record copied.

`index.json` names exact inputs, separately pinned observer and transport public keys, expected challenge and expected verdicts. `baseline.canonical.json` and `observation.unsigned.canonical.json` are byte-exact signing/hash known answers with no trailing newline. Other JSON files are presentation encodings. The JSON profile uses ASCII names/strings and safe integer lengths; `verify.mjs` independently canonicalizes this restricted RFC 8785-compatible subset, not general JSON. Python uses WCM canonicalization. Both verify Ed25519 signatures using their own crypto libraries.

Coverage is exactly two toy CPU buffers: adapter.bias (4 bytes) and linear.weight (8 bytes). The approver supplies the baseline from an independent preparation process. A trusted observer must enumerate the actual serving buffers and hold them stable while reading; these fixtures simulate that contract. The creation/observation time in the index is provenance metadata, not an authenticated observation field. Neither signatures nor these measurements establish whole-memory, GPU, inference, malicious-observer or post-observation integrity.

Run from the repository root:

```sh
python -m pytest -q python/tests/test_model_memory_profile.py python/tests/test_model_memory.py
node conformance/profiles/model-memory-observation/verify.mjs
```

The Python test issues the fixed nonce through the real ChallengeStore with an injected clock and deterministic test nonce source. It consumes even a failed attempt and refuses replay. The independent JavaScript reader simulates single use with a set, not a production issuer. This verifies historical bindings; present freshness needs a trusted issuer tracking unpredictable outstanding challenges and time. Never reuse the fixture keys or nonce in deployment.

Wrong nonce, observer key, layout, transport key and omitted declared buffer all fail. The omitted-buffer observation is authentically signed so its failure specifically exercises coverage comparison. Baseline and observation formats are defined by the existing [WCM model-memory guide](../../../docs/model-memory-integrity.md). A portable success never grants a key or a lease.
