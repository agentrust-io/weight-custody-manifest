# Weight-protection evidence for NIST SSDF PS.1.3

This informational evidence index addresses [NIST SP 800-218A, July 2024 final](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-218A.pdf#page=20), printed page 12, task PS.1.3. The [publication record](https://csrc.nist.gov/pubs/sp/800/218/a/final) and final task text were checked on 2026-12-04. No NIST endorsement, validation, certification or blanket compliance score is implied.

The following recommendation summaries distinguish the task from adjacent PS.1.1, PS.1.2 and PS.2.1:

| Reference | Recommendation focus | WCM evidence and remaining owner |
| --- | --- | --- |
| PS.1.3 R1 | Separate weight/configuration assets from training and evaluation datasets. | Operator storage architecture and separation evidence required. |
| PS.1.3 R2 | Ongoing integrity monitoring; confidentiality monitoring for closed models. | WCM can contribute bounded artifact and declared-buffer checks. Operator must provide continuous coverage, configuration inventory, access logs and response evidence. |
| PS.1.3 R3 | Least privilege for development access to weights, configuration and services. | Development owner provides role/access policy and its operation. A deployment release gate is not this whole control. |
| PS.1.3 R4 | Add protection measures in proportion to risk, including cryptographic controls. | Local tests exercise hashes, signatures and encrypted key release. Risk owner must justify selected controls and production operation. |

The [machine-readable index](assets/nist-ssdf-model-weights.json) names every recommendation once per scenario, executable test, retained input, evidence class, scope and remaining owner. A missing file, missing test function, absent scope, duplicate recommendation or complete-coverage overclaim fails its checker.

Run from the repository root:

```sh
python python/examples/nist_weight_evidence.py
python -m pytest -q python/tests/test_nist_weight_evidence.py
```

The public scenario verifies jointly signed identity and exact raw artifact bytes; mutation and manifest substitution fail. Confidentiality of the already-public original weights is outside this scenario. The proprietary scenario uses real local AES-GCM and WCM sealed key release with explicitly waived hardware checks and SoftwareProvider evidence. An approved image can decrypt the toy bytes; an unapproved image receives no release; modified ciphertext fails authentication. This is **simulated** release-policy evidence, not live TEE qualification or proof that a real operator cannot read memory.

A separate toy memory guard measures one named CPU buffer and stops on a changed byte. This establishes only the declared sample at a point in time. Configuration, omitted buffers, future writes and whole-runtime state remain unverified. The index cannot mark all weights and configuration verified on that basis. On-disk identity, sampled live buffers, key-release policy and operator storage/access processes remain distinct evidence classes. All operator-side monitoring and development-access evidence is absent here; proprietary confidentiality remains unestablished at deployment scale.

These original synthetic examples contain no trained models, customer data or external records and are Apache-2.0. NIST is attributed by the references above; the publication is not redistributed. No new production dependency, default key-broker behavior or frozen specification/schema changes are introduced.
