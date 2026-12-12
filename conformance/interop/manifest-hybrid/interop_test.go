package manifesthybrid_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type rolePin struct {
	Signer  string `json:"signer"`
	Ed25519 string `json:"ed25519"`
	MLDSA65 string `json:"ml_dsa_65"`
}

type signatureBlock struct {
	Role      string `json:"role"`
	Signer    string `json:"signer"`
	KeyID     string `json:"key_id"`
	Algorithm string `json:"algorithm"`
	Value     string `json:"signature_value"`
	Classical string `json:"classical_signature"`
	PQ        string `json:"pq_signature"`
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func decode(t *testing.T, value string, size int) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(b) != size || base64.RawURLEncoding.EncodeToString(b) != value {
		t.Fatalf("expected canonical base64url encoding of %d bytes", size)
	}
	return b
}

func corrupt(b []byte) []byte {
	v := bytes.Clone(b)
	v[0] ^= 1
	return v
}

func TestWCMHybridManifest(t *testing.T) {
	var manifest struct {
		Signatures []signatureBlock `json:"signatures"`
	}
	var pins map[string]rolePin
	if err := json.Unmarshal(readFixture(t, "manifest.json"), &manifest); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(readFixture(t, "trust.json"), &pins); err != nil {
		t.Fatal(err)
	}
	message := readFixture(t, "signed-preimage.json")
	if len(pins) != 2 || len(manifest.Signatures) != 2 {
		t.Fatal("expected exactly two independent signers")
	}
	blocks := make(map[string]signatureBlock)
	for _, block := range manifest.Signatures {
		blocks[block.Role] = block
	}
	for _, role := range []string{"builder", "custodian"} {
		t.Run(role, func(t *testing.T) {
			other := "custodian"
			if role == "custodian" {
				other = "builder"
			}
			pin, block := pins[role], blocks[role]
			if pin.Signer != "interop-"+role || block.Signer != pin.Signer || block.Role != role ||
				block.Algorithm != "hybrid-Ed25519-ML-DSA-65" || block.Value != "" {
				t.Fatal("fixture identity or hybrid envelope differs from its expected profile")
			}
			params := mldsa.MLDSA65()
			edKey := decode(t, pin.Ed25519, ed25519.PublicKeySize)
			pqKey := decode(t, pin.MLDSA65, params.PublicKeySize())
			keyID := sha256.Sum256(bytes.Join([][]byte{edKey, pqKey}, nil))
			if block.KeyID != hex.EncodeToString(keyID[:]) {
				t.Fatal("block key ID differs from the separately pinned role keys")
			}
			edSig := decode(t, block.Classical, ed25519.SignatureSize)
			pqSig := decode(t, block.PQ, params.SignatureSize())
			otherEdKey := decode(t, pins[other].Ed25519, ed25519.PublicKeySize)
			otherPQKey := decode(t, pins[other].MLDSA65, params.PublicKeySize())
			otherEdSig := decode(t, blocks[other].Classical, ed25519.SignatureSize)
			otherPQSig := decode(t, blocks[other].PQ, params.SignatureSize())
			for _, tc := range []struct {
				name                            string
				msg, edKey, pqKey, edSig, pqSig []byte
				wantEd, wantPQ                  bool
			}{
				{"valid", message, edKey, pqKey, edSig, pqSig, true, true},
				{"altered-preimage", corrupt(message), edKey, pqKey, edSig, pqSig, false, false},
				{"corrupt-classical", message, edKey, pqKey, corrupt(edSig), pqSig, false, true},
				{"corrupt-pq", message, edKey, pqKey, edSig, corrupt(pqSig), true, false},
				{"wrong-classical-pin", message, otherEdKey, pqKey, edSig, pqSig, false, true},
				{"wrong-pq-pin", message, edKey, otherPQKey, edSig, pqSig, true, false},
				{"substituted-classical", message, edKey, pqKey, otherEdSig, pqSig, false, true},
				{"substituted-pq", message, edKey, pqKey, edSig, otherPQSig, true, false},
				{"other-role-signatures", message, edKey, pqKey, otherEdSig, otherPQSig, false, false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					key, err := mldsa.NewPublicKey(params, tc.pqKey)
					if err != nil {
						t.Fatal(err)
					}
					edOK := ed25519.Verify(tc.edKey, tc.msg, tc.edSig)
					pqOK := mldsa.Verify(key, tc.msg, tc.pqSig, &mldsa.Options{}) == nil
					if edOK != tc.wantEd || pqOK != tc.wantPQ {
						t.Errorf("Ed25519=%v, ML-DSA-65=%v; want %v, %v", edOK, pqOK, tc.wantEd, tc.wantPQ)
					}
				})
			}
		})
	}
}
