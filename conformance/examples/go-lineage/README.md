# Independent Go L4 example

This stdlib-only implementation derives structural lineage verdicts and WCM-L4
codes directly from vector inputs, without Python or the reference evaluator.
It covers all ten supplied L4 vectors. Test code compares expected outcomes;
the evaluator does not read `expect`, `code` or `reject_reason`.

From this directory:

```sh
go test ./...
go run . ../../vectors/lineage > results.json
wcm conformance --level L4 --results results.json
```

The reader checks the structural fields it uses, input size (4 MiB), nesting,
duplicate JSON members, manifest and vector IDs. It is deliberately **not an L1
manifest validator**. It accepts prevalidated WCM documents and caller-supplied
log/revocation sets. It does not verify signatures, transparency proofs, legal
terms, hardware or runtime custody. Its independent implementation is a useful
interoperability check, not a separate cryptographic assurance claim.

Rules: follow the parent chain, reject cycles/missing parents, prevent forbidden
or widened structured derivative/environment rights, then enforce supplied
revocation and log sets. Unspecified derivative policy remains unspecified,
matching the current corpus; free-text licence restrictions are not compared.
