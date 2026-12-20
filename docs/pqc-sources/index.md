# Post-quantum migration evidence for WCM

This guide is for a model builder, recipient or reviewer deciding what evidence to request during a cryptographic migration. A WCM manifest signature authenticates signed release fields under the recipient's selected trust configuration. Key delivery and the hardware attestation trust chain have separate security assumptions. Record evidence for each operation rather than treating a post-quantum manifest signature as protection for the whole deployment.

## Sources and applicability

| Jurisdiction | Questions covered |
| --- | --- |
| [United States](us.md) | Which NIST standards apply to signatures and key establishment? Which federal migration deadlines cover this system? What evidence would a module-validation claim require? |
| [European Union](eu.md) | Who is covered by the migration roadmap, NIS2 or DORA? What interoperability and key-lifecycle evidence can a recipient ask for? |
| [United Arab Emirates](uae.md) | Which federal, emirate or financial-sector authority addresses the entity? What do Dubai, Abu Dhabi and TII publications establish? |
| [Additional UAE source coverage](uae-coverage.md) | Which emirate, sector and research sources were checked? Which public technical requirements could be located? |

The original source review covered public primary materials available by **5 December 2026**. Citation corrections and the WCM capability boundary were reviewed on **9 December 2026**. Chapters identify the issuing body, audience and instrument type. A published duty, a migration target, a supervisory expectation, a standards proposal and an academic experiment carry different authority. Where the official text or an annex could not be retrieved, the chapter reports the evidence available and does not infer its clauses. This targeted refresh is not a new clause-by-clause review of every source. Private supervisory notices, contractual obligations and unindexed publications require separate review.

## What WCM supplies today

The current manifest models the release's `weights_hash`, release terms and policy, custody information, and signatures with signer roles, key identifiers and algorithms. Signature verification checks those signed fields against the caller's trusted keys and required policy. The SDK also has an opt-in experimental hybrid key-delivery profile. These are separate operations. [Manifest schema and signature records](https://github.com/agentrust-io/weight-custody-manifest/blob/df68e7eabe6eec06c0bcf9cc441f4767b66e7f08/python/src/wcm/models.py) · [Hybrid key-delivery scope](../hybrid-key-sealing.md)

The manifest does **not** model a migration-plan approver, an organisation's policy-version approval record, or a deployment-wide cryptographic dependency inventory. An operator must maintain those records separately and establish any link to a release digest. A WCM signature is not, by itself, evidence that the signer holds the organisation's migration-approval authority. Inference-proof verification is not a current WCM operation covered by this guide.

## Applying the evidence

| Decision | Current WCM evidence | Additional evidence supplied outside WCM |
| --- | --- | --- |
| Accept a signed release | Manifest fields, exact signed bytes and signature verification results under the selected roles, algorithms and trusted keys | Who is authorised to approve the organisation's migration plan or security policy, and which approved version applies. |
| Release an encrypted model key | The selected transport profile, recipient binding and implementation/test results for that key-delivery operation | Evidence about storage encryption, other network channels, service operation and the surrounding attestation trust chains. A manifest signature does not establish those properties. |
| Plan and track a cryptographic migration | Release identities and the signature or key-delivery profiles actually used by the selected WCM implementation | Asset and dependency discovery, service owners, migration decisions, policy history and exceptions. WCM does not export this organisation-wide inventory. |
| Rely on approved cryptography for procurement | The identified WCM operation and implementation that need assessment | A matching module certificate, version, approved service and covered operating environment. Interoperability tests do not confer module validation. |

When updating a regional chapter, recheck the official text and note its publication status, effective date, affected party and scope. Mark proposed tests separately from tests that have actually run. Keep model inputs, customer identities, tenant policy and operational key material out of public fixtures. A successful documentation build checks the pages, not the legal applicability or accuracy of every external source.
