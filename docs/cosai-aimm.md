# Replayable CoSAI AIMM artifact evidence

This original offline case exercises selected practices in [AIMM v1.0, 07 September 2026](https://www.coalitionforsecureai.org/wp-content/uploads/2026/10/aimm-artifact-integrity-maturity-model.pdf), sections 5.1, 5.2 and 5.3. The [CoSAI introduction](https://www.coalitionforsecureai.org/how-much-assurance-does-your-ai-supply-chain-need/) was also checked on 2026-12-04. It assigns no organization-wide level, certification, deployment readiness or behavioral safety result.

Run from the repository root with the existing `model-signing` development extra:

```sh
python python/examples/aimm_example.py
python -m pytest -q python/tests/test_aimm_example.py
```

Retained inputs and the fixed expected report are in `python/tests/fixtures/aimm/`. The consumer pins `trust.json` and `publisher.pem` separately; these are demonstration trust inputs, never keys trusted because they came with a downloaded package. Manifest signatures are role and identity bound. Both raw artifact SHA-256 and the distinct OMS resource-inventory digest are checked. Only manifests with valid joint signatures and matching signed artifact bytes enter WCM's existing lineage resolver.

| Named practice | Observed result | Boundary |
| --- | --- | --- |
| 5.1 Basic Artifact Integrity | Child bytes, OMS signature and joint manifest verify; changing a byte fails. | No training quality or present-time freshness result. |
| 5.2 Provenance and Lineage | Signed parent and child resolve; omitted parent is incomplete; modified parent signature fails. | Signed derivation assertion only; no reproduction of training, transformation, dataset or process history. |
| 5.3 Structured Attestations for Policy Automation | A separately signed toy appraisal satisfies a local evaluator simulation. Removing, altering or expiring it leaves policy unsatisfied while valid lower rows remain. | Synthetic appraisal is not external evaluation evidence and cannot authorize a real deployment. |

The report uses fixed replay time `2026-12-02T00:00:00Z`. Signature issue labels alone do not demonstrate trusted timestamps, anti-replay or current approval. A production reviewer must supply trusted time, key governance, revocation, real appraisals, and complete process evidence. This is a bounded illustration of named practices, not evidence of full AIMM Level 2 or Level 3 achievement. No hardware is exercised.

All case code, data and prose are original Apache-2.0 contributions. CoSAI source titles are attributed by links; the paper and its prose are not redistributed. No Custodian code, data or records are used.
