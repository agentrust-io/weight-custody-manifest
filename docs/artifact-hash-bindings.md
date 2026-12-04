# Bind different digests to one approved file scope

`wcm.artifact_bindings.verify_artifact_bindings` is an optional offline adapter.
It verifies a jointly signed WCM manifest, an independently pinned file inventory,
a CycloneDX file inventory, and an OpenSSF model-signing publisher signature over
one private copied model directory. It returns distinct digest observations;
it does not translate one hash into another or add a universal model hash.

## What passes

The caller supplies the model directory, BOM, publisher signature, independently
trusted publisher public key, WCM verification context, approved `InventoryPin`,
and expected source revision. The revision is a caller assertion: equality does
not prove which repository produced the bytes. Remote URLs are never fetched.

The adapter:

1. Verifies the WCM manifest authorization and refuses unsupported hash recipes.
2. Requires the actual file names to equal the independently approved inventory.
3. Copies regular files under configured entry, file and byte budgets, checking
   file identities and sizes before and after each read. Symlinks are refused.
4. Reconciles the BOM and the approved per-file SHA256 pins against that copy.
5. Recomputes `wcm-artifact-digest/v1` and compares the signed `weights_hash`.
6. Calls the existing real OpenSSF `verify_provenance` with the copied publisher
   signature and key. It additionally checks the authenticated resource list:
   every approved file must appear with its approved SHA256 digest.
7. Rechecks the copy and source inventory before returning a verified report.

Step 6 matters because a valid model-signing signature can deliberately ignore
files. WCM's artifact convention includes `.gitignore` and `.github` while the
default model-signing configuration excludes them. A valid subset signature is
not publisher evidence for the full approved snapshot. This adapter refuses that
scope mismatch instead of silently claiming that both recipes cover the same files.

## Supported profile

The model must be a directory with the exact approved inventory after the existing
WCM bookkeeping exclusions. The supported publisher format is the Sigstore bundle
v0.3 JSON envelope carrying an in-toto Statement v1 and
`https://model_signing/signature/v1.0`, using the `files` serializer, SHA256 and
`allow_symlinks=false`. Other profiles are unresolved/refused, not silently adapted.
The external format is inspected only for scope; the existing model-signing library
performs cryptographic verification. This adapter never implements signature math.

Install the existing `[model-signing]` optional dependency for publisher checking.
If it is absent, the result is `dependency-unavailable`, never verified. No new
dependency or required manifest field is introduced.

```python
from pathlib import Path
from wcm.artifact_bindings import ArtifactSource, BindingLimits, verify_artifact_bindings

result = verify_artifact_bindings(
    manifest, Path("model"), Path("model.bom.json"),
    context=independently_pinned_wcm_context,
    approved=approved_inventory,
    signature_path=Path("model.sig"),
    public_key=Path("publisher.pub"),
    source=ArtifactSource("approved-revision"),
    expected_revision="approved-revision",
    limits=BindingLimits(artifact_bytes=8 * 1024**3),
)
assert result.verified, (result.status, result.reason)
```

The report names four different subjects: exact BOM bytes, approved inventory,
the WCM artifact file set, and model-signing resources. Each includes its recipe
and evidence source. The source revision remains labelled `caller-assertion-only`.

## Bounds and trust assumptions

Defaults permit 10,000 files, 50,000 traversed entries, 64 GiB of model bytes and
8 MiB per control file. AIBOM parsing also uses its own independent default limits.
Administrators should set budgets appropriate to the deployment. Copying requires
temporary disk space and additional reads; this is an offline verification adapter,
not an inference-request memory scanner.

The temporary directory and host filesystem must be trustworthy against other
writers. Portable metadata checks and final hashes refuse detected changes but do
not establish an atomic snapshot against a malicious host or a process that can
alter the checker. The adapter destroys its temporary copy after verification.
It does not authorize later changed files or prove what a later worker loaded;
the deployment must preserve its own immutable artifact/worker binding.

Passing these checks does not establish that the model is safe, free of poisoning,
executed in hardware, located in a region, or continuously monitored. It does not
authenticate the producer of the BOM; that is a separate evidence-authentication
decision. Original signatures and their serialization remain unchanged.
