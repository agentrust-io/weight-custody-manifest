# Independent Go hybrid-envelope reader

This test-only command opens the frozen [public WCM corpus](../hybrid-seal-v1.json)
using Go's standard-library `crypto/mlkem`, `crypto/ecdh`, `crypto/sha3` and
`crypto/aes`. It imports no Python or WCM implementation code and has no
third-party Go modules. Go source remains in the source distribution; the Python
wheel carries the JSON corpus, not the native test program. The primitive provider and parsing path are independent
of the Python/OpenSSL SDK. The wire format remains the existing experimental
`mlkem768-x25519-sha3-256-aes256gcm-v1` profile.

## Reproduce

Use **Go 1.27.4**, pinned in `go.mod` and the workflow. Do not silently substitute
an automatically downloaded compiler; set `GOTOOLCHAIN=local`.

```sh
cd conformance/interop/go-hybrid
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go test -count=1 ./...
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go vet ./...
CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off go build -trimpath -o reader .
./reader ../hybrid-seal-v1.json
```

On PowerShell, set environment variables with `$env:GOTOOLCHAIN = 'local'`
(and likewise for `GOPROXY`, `GOSUMDB` and `CGO_ENABLED`) before the commands.
CI also runs the race detector and a bounded parser fuzz test, and executes the
static Linux binary in a `scratch` container with no network or Python runtime.

The command derives both public keys from the explicitly public test receiver
and checks the complete published descriptor. Each case emits one JSON verdict
with `id`, `actual` and `matched`, followed by a summary. Neither successful nor
refused cases print plaintext, plaintext hashes or private material.

- Exit **0**: every actual result matches the fixture, including expected refusals.
- Exit **1**: a cryptographic outcome or recovered plaintext differs from the fixture.
- Exit **2**: usage, input/schema/descriptor or output error. Input errors emit no verdicts.

The current corpus contains two accepted and eight refused cases. An empty
`expected_plaintext_hex` means a successful zero-byte plaintext; `null` means
refusal. Removing the expected field is malformed input, not a refusal fixture.
The reader rejects duplicate JSON members, duplicate IDs, extra/misnamed fields,
noncanonical hex and trailing JSON. Bounds are 8 MiB per corpus, 256 cases,
64 KiB per payload/AAD, and the profile's fixed descriptor/envelope sizes.

## What this establishes

Both implementations agree on these fixed opening examples: descriptor derivation,
component order, SHA3 KDF context, AES-GCM associated data, and refusal without
plaintext for the eight tested alterations. Mutation tests additionally exercise
truncation, descriptor/context changes and output failure. The malformed-corpus
checks protect the **test report**, not a new WCM network protocol.

This is not an independent protocol security analysis, a sender implementation,
a production SDK, exhaustive parser coverage or FIPS validation. Opening an
envelope does not authenticate its sender, establish release authority, reject
replays, check expiry or prove hardware identity/model execution. These remain
separate controls. Mandatory L1-L4 conformance scoring is unchanged.

All receiver material in the corpus is deliberately public and synthetic.
Never use it to protect real keys or shares. This tool is for that test corpus,
not private operational records; it does not claim all-copy zeroization.

Sources: [Go ML-KEM](https://pkg.go.dev/crypto/mlkem),
[Go X25519](https://pkg.go.dev/crypto/ecdh),
[Go SHA3](https://pkg.go.dev/crypto/sha3), and the
[WCM envelope specification](../../../docs/hybrid-key-sealing.md).
