# Post-quantum migration evidence for WCM

This guide is for a model builder, recipient or reviewer deciding what evidence to request during a cryptographic migration. A deployment can use post-quantum signatures for model releases while relying on a different security assumption for the broker channel, attestation certificates or an inference proof. Record a separate result for each operation.

## Sources and applicability

| Jurisdiction | Questions covered |
| --- | --- |
| [United States](us.md) | Which NIST standards apply to signatures and key establishment? Which federal migration deadlines cover this system? What evidence would a module-validation claim require? |
| [European Union](eu.md) | Who is covered by the migration roadmap, NIS2 or DORA? What interoperability and key-lifecycle evidence can a recipient ask for? |
| [United Arab Emirates](uae.md) | Which federal, emirate or financial-sector authority addresses the entity? What do Dubai, Abu Dhabi and TII publications establish? |
| [Additional UAE source coverage](uae-coverage.md) | Which emirate, sector and research sources were checked? Which public technical requirements could be located? |

This review used public primary materials available by **5 December 2026**. Chapters identify the issuing body, audience and instrument type. A published duty, a migration target, a supervisory expectation, a standards proposal and an academic experiment carry different authority. Where the official text or an annex could not be retrieved, the chapter reports the evidence available. The review covers the named sources; private supervisory notices, contractual obligations and unindexed publications require separate review.

## Applying the evidence

| Decision | Evidence to ask for | What that evidence establishes |
| --- | --- | --- |
| Accept a signed release | Manifest, expected signer roles, separately trusted public keys, algorithm policy and exact signed bytes | Whether the named verifier accepted the signatures for the selected release and trust configuration. |
| Release an encrypted model key | Key-establishment algorithm and parameters, recipient binding, authenticated-encryption profile and test results | Which transport operation and recipient the evidence covers. A manifest signature alone leaves this question open. |
| Accept a mathematical result | Pinned verification key and circuit, artifact and conversion rules, claimed input and output, verification result | Whether the proof's defined statement holds. Record the proof system's own security assumptions, including a classical assumption where applicable. |
| Rely on approved cryptography for procurement | Named module, certificate, approved service, version and covered operating environment | Whether the deployment can substantiate the specific module claim. An algorithm interoperability test establishes a narrower result. |

When updating a regional chapter, recheck the official text and note its publication status, effective date, affected party and scope. Mark any proposed WCM test separately from tests that have actually run. Keep model inputs, customer identities, tenant policy and operational key material out of public fixtures.
