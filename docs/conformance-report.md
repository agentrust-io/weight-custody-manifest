# Versioned conformance reports

`wcm conformance --json` emits `wcm/conformance-report/v1`. Default text and exit
codes are unchanged: 0 is a passing scored suite; 1 is a failed suite or invalid
input. `--level L4` selects one level. `--results result.json` scores an external
implementation, explicitly labelled as submitter-supplied results. JSON output
cannot be combined with the listing commands.

The published schema is `schema/wcm-conformance-report-v1.schema.json` (also
shipped in the wheel). Reports include every scored outcome, observed/expected
codes, totals, limitations, and selected level. Vendor wall-clock freshness
checks are separate and **never contribute to the deterministic score**.

The corpus identity includes all files under `vectors/` and `roots/`: each
relative path and exact-file SHA-256 is sorted by path; SHA-256 hashes the ASCII
JSON array encoded with sorted keys and comma/colon separators. This recipe is
`wcm/conformance-corpus-sha256/v1`. Line endings change exact-file identity.
The complete corpus is identified even for a single selected level. This allows
an installed wheel and a checkout to identify the same supplied inputs.

A report is unsigned evidence of a run, not certification, new hardware evidence,
or a guarantee of security outside the tested corpus. External submissions are
scored but their implementation is not run by this command. Keep the report,
implementation version, source revision and test environment together.
