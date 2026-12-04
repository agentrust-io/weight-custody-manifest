# Reference broker configuration preflight

`wcm.broker_config` compares an explicit required-control profile with the public
configuration consumed by the reference HTTP broker. Startup and preflight use
`BrokerConfigSpec` and `resolve_public_config`; preflight does not open the model
keystore, start a service, issue a challenge or contact a vendor endpoint.

```json
{
  "recipient_binding": true,
  "cpu_verifier": true,
  "trusted_manifest_identities": true,
  "transport_profile": "x25519"
}
```

Save that public requirement as `requirements.json`, configure the existing
`WCM_*` environment variables, and run:

```console
python -m wcm.broker_config --requirements requirements.json
```

Exit 0 means only that the explicitly requested configuration checks were
satisfied. Exit 1 means a configuration/check refused; exit 2 means malformed
requirements. Unsupported requirements cannot silently pass. A requirement may
also name `gpu_verifier`, `allowed_platform_instances`, `cpu_evidence_required`
or `gpu_evidence_required`. The HTTP server always requires channel binding and
cryptographic CPU/GPU verification for applicable evidence. Requiring a control
to be false does not disable it.

Transport selection is separate from signature policy. The explicit hybrid
transport is exercised locally with disposable keys to check native provider
support. An unavailable provider refuses; it does not select classical transport.
This probe is not a FIPS self-test or certification.

The `wcm-broker-preflight/v1` result contains a digest of the effective public
configuration, stable check outcomes and redacted control flags. Paths, trust
inventory contents and model keys are not printed. The digest covers normalized
public trust/configuration, not private model keys. Different public paths with
identical effective inputs yield the same digest. GPU trust input retains its
exact input-byte identity. Inspection does not persist or sign this report.

Public configuration files are bounded to 1 MiB each and strict JSON parsing
rejects duplicate keys and nonfinite numbers. Trusted projected-volume symlinks
may resolve to regular files; ordinary replacement during reading is detected.
A public configuration path that resolves or hard-links to the configured model
keystore is refused. No operating-system inspection can identify every secret
file an administrator might incorrectly label as public.

The result explicitly leaves hardware attestation and deployed-configuration
verification false and model keys uninspected. It does not prove that a running
process uses the inspected inputs, that a key exists, that administrators are
independent, that clocks/storage are protected, or that a host is production
qualified. Filesystem and configuration paths remain administrator trusted.
Startup consumes one public snapshot; a separate earlier preflight does not
prevent later configuration changes. Recheck the reported identity as part of
the deployment's own controlled startup procedure.
