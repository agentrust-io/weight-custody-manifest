# Local acceptance of unsigned model artifacts

`wcm.provenance.verify_intake` is an optional offline profile. Authenticate and
approve the WCM manifest first, then supply that manifest and the local model.
The artifact is compared with its `weights_hash` using `wcm-artifact-digest/v1`.
Do not use this profile with manifests using another digest convention.

An importer signs a separate UTF-8 JSON receipt with OpenSSF model-signing's
elliptic-key signer. The receipt has exactly these fields:

```json
{"profile":"wcm-local-intake/v1","issuer_role":"importer","issuer":"local-intake","recipe":"wcm-artifact-digest/v1","weights_hash":"sha256:<64 lowercase hex digits>"}
```

Pass its paths as `IntakeEvidence(receipt, signature)` and an independently
configured `IntakeTrust(identity, public_key)` as `importer_trust`. These trust
pins must come from the approving organization, never from the receipt itself.
Receipt creation uses the existing optional OpenSSF dependency; no alternative
signing scheme or frozen manifest field is introduced.

`allow_local_intake=True` explicitly permits a verified importer receipt when
publisher evidence is absent. The default requires publisher proof. The
`publisher_signature` and separate `publisher_trust` use the unchanged
`verify_provenance` path. A valid importer receipt never changes a publisher
verdict from `absent` or `failed` to `verified`, regardless of model-card claims.
Supplied invalid evidence fails closed. Results report both identities and
outcomes separately. Tampered model bytes cannot carry an approval forward.

This attests local admission, not original authorship, safety, lawful rights,
numerical behavior or runtime execution. Trust starts at the local intake.
The signature files and receipt should be outside the model inventory.

## Local input boundary

Verification assumes stable local artifacts and evidence files during the call.
The artifact recipe excludes `.cache`, `.git`, `.gitattributes` and `.huggingface`
bookkeeping entries; a match covers the recipe inventory, not every filesystem
entry. This helper does not create an atomic snapshot or protect against a hostile
local administrator replacing files during verification.
