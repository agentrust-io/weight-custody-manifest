# ZK custody statement encoding examples

Review-only proposal. These files exercise the byte encoding described in
`docs/proposals/zk-custody-statement.md`; they are not scored L1-L4 vectors.
The placeholder commitments and verification identifiers are not cryptographic
objects. `encoding_accepted` means the encoder accepts the shape and bytes; it
never means a proof verified, a release was authorized or a model executed.

The base example excludes raw release hashes. Eleven accepted mutations each
change one variable public field. Refusal examples cover ambiguity, wrong types,
unknown/raw-release fields, encoding alternatives and unsupported claim types.
The whole corpus is public synthetic test data.
