# Verify a calculation against the BF16 and FP8 SmolLM2 releases

The same four coefficients applied to the same named weights produce **376/65,536** for BF16 and **256/65,536** for FP8. This experiment lets a recipient verify which approved checkpoint supplied the weights behind each result. Both approvals cover complete checkpoint files. The calculation uses four entries of `model.layers.0.input_layernorm.weight`.

| Checkpoint | Full file bytes | Raw SHA-256 |
| --- | ---: | --- |
| Published BF16 `HuggingFaceTB/SmolLM2-135M` | 269,060,552 | `80521b40281d6ce74e35c9282c22539e75aa0ac8578892b2a59955ef78d55da1` |
| Reproducible unscaled FP8 E4M3FN derivative | 134,546,072 | `1e20ab7c64d6c40ed3133763f6ac3ed644a1b34feb5b0a9760ab3d5e3ae2c0e8` |

The BF16 source is Apache-2.0 and pinned to revision `93efa2f097d58c2a74874c7e644dbc9b0cee75a2`. The FP8 artifact is an experimental re-export of that source. Rebuilding it reproduced all 134,546,072 bytes of the retained FP8 file. The two experimental WCM approval roles use newly generated keys and make no claim to speak for the upstream model publisher. [Original checkpoint](https://huggingface.co/HuggingFaceTB/SmolLM2-135M/tree/93efa2f097d58c2a74874c7e644dbc9b0cee75a2)

## Replay the published research evidence

Use Python 3.11 or newer with the dependencies in the checkout's `python/pyproject.toml`, and the Go version in `proofengine/go.mod`. The following shell commands start in the repository root. Store both checkpoints outside the checkout. The download and initial installation require network access. Replay works offline with the packages, proof engine and checkpoint files already available.

```sh
python -m pip install ./python
cd research/smollm2-release-proof
mkdir -p /tmp/wcm-smollm2/bf16 /tmp/wcm-smollm2/fp8
curl -fL 'https://huggingface.co/HuggingFaceTB/SmolLM2-135M/resolve/93efa2f097d58c2a74874c7e644dbc9b0cee75a2/model.safetensors' -o /tmp/wcm-smollm2/bf16/model.safetensors
python reexport.py /tmp/wcm-smollm2/bf16/model.safetensors /tmp/wcm-smollm2/fp8/model.safetensors
(cd proofengine && go build -mod=readonly -o /tmp/wcm-smollm2/proofengine .)
python proofs.py verify --parent /tmp/wcm-smollm2/bf16/model.safetensors --fp8 /tmp/wcm-smollm2/fp8/model.safetensors --engine /tmp/wcm-smollm2/proofengine --bundle evidence --trust trust
```

Use `proofs.py create` with fresh external `--bundle` and `--trust` directories to generate your own approvals and Groth16 setup. Recipient trust consists of role-bound public keys and a trusted verification key for this circuit. The keys in `trust/` belong to this research run. Obtain that directory independently of a claimant-controlled bundle. The adjacent verification-key checksum checks consistency within the selected trust package. A freshly generated setup needs fresh trust pins and produces different proof and signature bytes.

## What the verifier checks

1. For each supplied file the verifier streams the header and data through SHA-256, checks the full-file pin, validates the safetensors inventory, and extracts the selected tensor from the measured stream. The signed WCM identifier uses `wcm-artifact-digest/v1` with the logical filename `model.safetensors`, encoded as its eight-byte big-endian length, its UTF-8 bytes, the eight-byte big-endian file size and all file bytes. The raw SHA-256 in the table identifies the content alone.
2. Each manifest requires both a builder and a custodian signature. Each role uses the SDK's hybrid Ed25519 plus ML-DSA-65 profile. The verifier binds separate public keys to the two signer identities, checks both signatures for each release and verifies the FP8 manifest's `derived_from` link to the BF16 weights. The manifest's required serving and KBS policy records are explicitly marked offline fixtures. No deployment was measured.
3. The full exporter converts all 134,515,008 finite BF16 values across 272 tensors to unscaled E4M3FN, rounds to nearest with ties to even, preserves signed zero and saturates at ±448. It writes tensors in lexicographic order, emits a compact safetensors header padded to eight-byte alignment, and checks the final FP8 size and SHA-256. The verifier checks the named tensor's 576 converted values directly against the retained FP8 tensor on each replay.
4. For each release, the verifier independently reads indices 0 through 3 and multiplies each by 65,536. It requires exact signed 32-bit integers. Its public commitment hashes `ASCII("WCM-SMOLLM2-Q16-V1") || 0x00 || raw_32_byte_WCM_weights_hash || four_big_endian_signed_int32_values`. This binds the expected four words to the selected release. The Groth16/BN254 circuit opens that commitment with the same four signed words used for the dot product with `(1,-2,3,-4)`. The public circuit inputs are the release hash, commitment and signed result numerator.

| Precision | Exact Q16 words | Projection numerator |
| --- | --- | ---: |
| BF16 | `1224, 1200, -2384, -2176` | 376 |
| FP8 E4M3FN | `1280, 1152, -2304, -2048` | 256 |

The replay verifies both proofs and requires four substitutions to fail independently: a swapped proof, altered numerator, substituted release hash, and substituted commitment. The generated report includes those outcomes, both manifest-bound identities, and the verification-key and proof digests. A recipient can run the Python tests with `python -m unittest discover -s .`. Set `WCM_SMOLLM2_PARENT` to the published BF16 file to include the full-checkpoint reader test.

## Claim and assumptions

The result is an exact four-term projection on public weights. It establishes neither an end-to-end model response nor token generation. The safetensors parsing, tensor selection and BF16 conversion are recomputed by the verifier outside the proof circuit. The circuit attests to the commitment opening and arithmetic. The report deliberately publishes the four weights, and the exercise makes no weight-privacy claim. Identical public statements admit replay. No server, request time, active lease, KBS decision or runtime execution is identified. The Groth16 proof is classical and depends on the correctness of the circuit and on a trusted setup. The hybrid signatures authenticate the research manifests.
