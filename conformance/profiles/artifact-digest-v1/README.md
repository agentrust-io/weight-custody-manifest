# Artifact digest v1 fixtures

The [vectors](vectors.json) are fixed input and output examples for the
`wcm-artifact-digest/v1` directory recipe. A consumer can use them in any
language. This recipe is one way to calculate `weights_hash`; other recipes can
be used in a conforming manifest.

Treat each case as a separate directory. Each entry under `files` gives a
relative POSIX path and the exact file contents in hexadecimal. Decode the
hexadecimal before hashing. A path containing any of the components `.cache`,
`.git`, `.gitattributes`, or `.huggingface` is excluded. Reject a case with
no remaining regular files (`empty-inventory`).

Sort the remaining paths lexicographically by Unicode code point. For each
UTF-8 path and its file bytes, append the following fields to one SHA-256 input:
the unsigned 8-byte big-endian path byte length, path bytes, unsigned 8-byte
big-endian file length, and file bytes. Compare `sha256:` plus the resulting
lowercase hexadecimal digest with `expect.digest`.

The binary shards, tokenizer edits and metadata in these fixtures are
synthetic. The path in the empty-file case uses a precomposed UTF-8 character.
No model framework or network access is required.
