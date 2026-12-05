package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/edwards25519"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func cloneJSON[T any](value T) T {
	b, _ := json.Marshal(value)
	var out T
	_ = json.Unmarshal(b, &out)
	return out
}
func fixture(t *testing.T) (string, Bundle, Statement, Trust, []byte) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "demo")
	if _, e := runDemo(dir); e != nil {
		t.Fatal(e)
	}
	public := filepath.Join(dir, "public")
	var b Bundle
	var s Statement
	var trust Trust
	for _, f := range []struct {
		name  string
		value any
	}{{"bundle-01.json", &b}, {"expected-01.json", &s}, {"trust.json", &trust}} {
		raw, e := os.ReadFile(filepath.Join(public, f.name))
		if e != nil || decodeCanonical(raw, f.value) != nil {
			t.Fatal(f.name, e)
		}
	}
	vk, e := os.ReadFile(filepath.Join(public, "verifying-key.bin"))
	if e != nil {
		t.Fatal(e)
	}
	return dir, b, s, trust, vk
}
func resignForTest(t *testing.T, b *Bundle, trust *Trust) {
	t.Helper()
	message, e := approvalMessage(b.Statement)
	if e != nil {
		t.Fatal(e)
	}
	b.Approvals = nil
	trust.Authorities = nil
	for _, role := range []string{"model-owner", "deploying-customer"} {
		pub, priv, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal(e)
		}
		id := "test-" + role
		trust.Authorities = append(trust.Authorities, Authority{Role: role, SignerID: id, PublicKeyHex: hex.EncodeToString(pub)})
		b.Approvals = append(b.Approvals, Approval{Role: role, SignerID: id, SignatureHex: hex.EncodeToString(ed25519.Sign(priv, message))})
	}
}
func requireRefused(t *testing.T, r Result) {
	t.Helper()
	if r.ProofValid || r.Status == "verified-historical-custody-proof" {
		t.Fatalf("unexpected success: %+v", r)
	}
	if r.CurrentAuthorization != "unestablished" || r.ModelExecution != "unestablished" {
		t.Fatal("proof inferred a live permission or execution")
	}
}
func TestBundleVerificationAndRefusals(t *testing.T) {
	dir, base, expected, pins, vk := fixture(t)
	t.Run("valid_public_bundle", func(t *testing.T) {
		r := verifyBundle(base, expected, pins, vk)
		if !r.ProofValid || !r.AuthorizationSignaturesValid || !r.StatementBindingValid {
			t.Fatalf("%+v", r)
		}
		if r.CurrentAuthorization != "unestablished" {
			t.Fatal("historical proof granted live permission")
		}
	})
	tests := []struct {
		name   string
		change func(*Bundle, *Statement, *Trust, *[]byte)
		status string
	}{
		{"missing_holder", func(b *Bundle, s *Statement, p *Trust, k *[]byte) { b.Approvals = b.Approvals[:1] }, "authorization-invalid"},
		{"repeated_holder", func(b *Bundle, s *Statement, p *Trust, k *[]byte) { b.Approvals[1] = b.Approvals[0] }, "authorization-invalid"},
		{"wrong_holder_role", func(b *Bundle, s *Statement, p *Trust, k *[]byte) { b.Approvals[0].Role = "deploying-customer" }, "authorization-invalid"},
		{"foreign_signer", func(b *Bundle, s *Statement, p *Trust, k *[]byte) { b.Approvals[0].SignerID = "foreign" }, "authorization-invalid"},
		{"altered_signature", func(b *Bundle, s *Statement, p *Trust, k *[]byte) {
			b.Approvals[0].SignatureHex = strings.Repeat("00", 64)
		}, "authorization-invalid"},
		{"noncanonical_signature", func(b *Bundle, s *Statement, p *Trust, k *[]byte) {
			b.Approvals[0].SignatureHex = strings.ToUpper(b.Approvals[0].SignatureHex)
		}, "authorization-invalid"},
		{"unpinned_holder", func(b *Bundle, s *Statement, p *Trust, k *[]byte) {
			pub, _, _ := ed25519.GenerateKey(rand.Reader)
			p.Authorities[0].PublicKeyHex = hex.EncodeToString(pub)
		}, "authorization-invalid"},
		{"shared_holder_key", func(b *Bundle, s *Statement, p *Trust, k *[]byte) {
			p.Authorities[1].PublicKeyHex = p.Authorities[0].PublicKeyHex
		}, "invalid-trust-configuration"},
		{"missing_trust_holder", func(b *Bundle, s *Statement, p *Trust, k *[]byte) { p.Authorities = p.Authorities[:1] }, "invalid-trust-configuration"},
		{"unknown_program", func(b *Bundle, s *Statement, p *Trust, k *[]byte) { p.VerifierProgramDigest = digest([]byte("other")) }, "invalid-trust-configuration"},
		{"key_substitution", func(b *Bundle, s *Statement, p *Trust, k *[]byte) { (*k)[0] ^= 1 }, "invalid-trust-configuration"},
		{"unknown_backend", func(b *Bundle, s *Statement, p *Trust, k *[]byte) { b.Statement.ProofSystem = "foreign/backend" }, "malformed-bundle"},
		{"unknown_profile", func(b *Bundle, s *Statement, p *Trust, k *[]byte) { b.Statement.Profile = "foreign/profile" }, "malformed-bundle"},
		{"changed_root", func(b *Bundle, s *Statement, p *Trust, k *[]byte) {
			b.Statement.ApprovedSetRoot = fieldString(big.NewInt(7))
		}, "statement-mismatch"},
		{"wrong_expected_claim", func(b *Bundle, s *Statement, p *Trust, k *[]byte) { s.ClaimCommitment = fieldString(big.NewInt(7)) }, "statement-mismatch"},
		{"changed_policy", func(b *Bundle, s *Statement, p *Trust, k *[]byte) {
			b.Statement.PolicyDigest = digest([]byte("changed"))
		}, "statement-mismatch"},
		{"changed_audience", func(b *Bundle, s *Statement, p *Trust, k *[]byte) { b.Statement.Audience = "other-recipient" }, "statement-mismatch"},
		{"changed_epoch", func(b *Bundle, s *Statement, p *Trust, k *[]byte) { b.Statement.Epoch = "2" }, "statement-mismatch"},
		{"changed_challenge", func(b *Bundle, s *Statement, p *Trust, k *[]byte) { b.Statement.Challenge = strings.Repeat("ab", 32) }, "statement-mismatch"},
		{"changed_request", func(b *Bundle, s *Statement, p *Trust, k *[]byte) {
			b.Statement.RequestDigest = digest([]byte("changed"))
		}, "statement-mismatch"},
		{"changed_release_commitment", func(b *Bundle, s *Statement, p *Trust, k *[]byte) {
			b.Statement.ReleaseCommitment = fieldString(big.NewInt(7))
		}, "statement-mismatch"},
		{"malformed_proof_hex", func(b *Bundle, s *Statement, p *Trust, k *[]byte) { b.ProofHex = "zz" }, "malformed-proof"},
		{"modified_proof", func(b *Bundle, s *Statement, p *Trust, k *[]byte) {
			raw, _ := hex.DecodeString(b.ProofHex)
			raw[len(raw)/2] ^= 1
			b.ProofHex = hex.EncodeToString(raw)
		}, "proof-invalid"},
		{"trailing_proof_bytes", func(b *Bundle, s *Statement, p *Trust, k *[]byte) { b.ProofHex += "00" }, "proof-invalid"},
		{"empty_proof", func(b *Bundle, s *Statement, p *Trust, k *[]byte) { b.ProofHex = "" }, "proof-invalid"},
		{"oversized_proof_hex", func(b *Bundle, s *Statement, p *Trust, k *[]byte) { b.ProofHex = strings.Repeat("00", MaxProof+1) }, "malformed-proof"},
		{"malicious_internal_proof_count", func(b *Bundle, s *Statement, p *Trust, k *[]byte) {
			raw, _ := hex.DecodeString(b.ProofHex)
			for i := 192; i < 196; i++ {
				raw[i] = 255
			}
			b.ProofHex = hex.EncodeToString(raw)
		}, "proof-invalid"},
		{"uncompressed_proof_marker", func(b *Bundle, s *Statement, p *Trust, k *[]byte) {
			raw, _ := hex.DecodeString(b.ProofHex)
			raw[0] &= 0x7f
			b.ProofHex = hex.EncodeToString(raw)
		}, "proof-invalid"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := cloneJSON(base)
			s := expected
			p := cloneJSON(pins)
			key := append([]byte(nil), vk...)
			tc.change(&b, &s, &p, &key)
			r := verifyBundle(b, s, p, key)
			requireRefused(t, r)
			if r.Status != tc.status {
				t.Fatalf("got %s want %s", r.Status, tc.status)
			}
		})
	}
	// Re-signing an altered statement with valid fresh authorities cannot make the
	// old mathematical proof cover a different request, challenge or commitment.
	for _, field := range []string{"request", "challenge", "policy", "audience", "epoch", "root", "release", "claim"} {
		t.Run("valid_signatures_cannot_rebind_"+field, func(t *testing.T) {
			b := cloneJSON(base)
			p := cloneJSON(pins)
			switch field {
			case "request":
				b.Statement.RequestDigest = digest([]byte("other-request"))
			case "challenge":
				b.Statement.Challenge = strings.Repeat("cd", 32)
			case "policy":
				b.Statement.PolicyDigest = digest([]byte("other-policy"))
				p.PolicyDigest = b.Statement.PolicyDigest
			case "audience":
				b.Statement.Audience = "another-recipient"
				p.Audience = b.Statement.Audience
			case "epoch":
				b.Statement.Epoch = "2"
				p.Epoch = "2"
			case "root":
				b.Statement.ApprovedSetRoot = fieldString(big.NewInt(13))
				p.ApprovedSetRoot = b.Statement.ApprovedSetRoot
			case "release":
				b.Statement.ReleaseCommitment = fieldString(big.NewInt(13))
			case "claim":
				b.Statement.ClaimCommitment = fieldString(big.NewInt(13))
			}
			resignForTest(t, &b, &p)
			r := verifyBundle(b, b.Statement, p, vk)
			requireRefused(t, r)
			if r.Status != "proof-invalid" || !r.AuthorizationSignaturesValid {
				t.Fatalf("%+v", r)
			}
		})
	}
	t.Run("changed_authorization_reference", func(t *testing.T) {
		raw, _ := os.ReadFile(filepath.Join(dir, "public", "bundle-02.json"))
		var second Bundle
		if decodeCanonical(raw, &second) != nil {
			t.Fatal("fixture")
		}
		b := cloneJSON(base)
		b.Approvals = second.Approvals
		r := verifyBundle(b, expected, pins, vk)
		requireRefused(t, r)
		if r.Status != "authorization-invalid" {
			t.Fatal(r)
		}
	})
	t.Run("standalone_commands", func(t *testing.T) {
		var out, stderr bytes.Buffer
		public := filepath.Join(dir, "public")
		args := []string{"verify", "--bundle", filepath.Join(public, "bundle-01.json"), "--expected", filepath.Join(public, "expected-01.json"), "--trust", filepath.Join(public, "trust.json"), "--vk", filepath.Join(public, "verifying-key.bin")}
		if run(args, &out, &stderr) != 0 {
			t.Fatal(stderr.String(), out.String())
		}
		// Public-only export copies no proving key, witness or signing credential.
		isolated := t.TempDir()
		for _, name := range []string{"bundle-01.json", "expected-01.json", "trust.json", "verifying-key.bin"} {
			b, _ := os.ReadFile(filepath.Join(public, name))
			if e := os.WriteFile(filepath.Join(isolated, name), b, 0644); e != nil {
				t.Fatal(e)
			}
		}
		out.Reset()
		stderr.Reset()
		args = []string{"verify", "--bundle", filepath.Join(isolated, "bundle-01.json"), "--expected", filepath.Join(isolated, "expected-01.json"), "--trust", filepath.Join(isolated, "trust.json"), "--vk", filepath.Join(isolated, "verifying-key.bin")}
		if run(args, &out, &stderr) != 0 {
			t.Fatal(stderr.String(), out.String())
		}
		proofPath := filepath.Join(t.TempDir(), "fresh.bin")
		out.Reset()
		stderr.Reset()
		if run([]string{"prove", "--setup", filepath.Join(dir, "private", "setup"), "--statement", filepath.Join(public, "expected-01.json"), "--witness", filepath.Join(dir, "private", "witness-01.json"), "--out", proofPath}, &out, &stderr) != 0 {
			t.Fatal(stderr.String(), out.String())
		}
		fresh, e := os.ReadFile(proofPath)
		if e != nil || verifyCryptographicProof(fresh, vk, expected) != nil {
			t.Fatal("fresh CLI proof failed")
		}
		b := cloneJSON(base)
		b.ProofHex = hex.EncodeToString(fresh)
		if !verifyBundle(b, expected, pins, vk).ProofValid {
			t.Fatal("fresh proof bundle failed")
		}
		out.Reset()
		stderr.Reset()
		if run([]string{"prove", "--setup", filepath.Join(dir, "private", "setup"), "--statement", filepath.Join(public, "expected-01.json"), "--witness", filepath.Join(dir, "private", "witness-02.json"), "--out", filepath.Join(isolated, "must-not-exist.bin")}, &out, &stderr) == 0 {
			t.Fatal("wrong private release proved")
		}
		if out.Len() != 0 {
			t.Fatal("failed prove emitted success output")
		}
	})
}
func TestAuthorityKeys(t *testing.T) {
	for i := 0; i < 8; i++ {
		pub, _, e := ed25519.GenerateKey(rand.Reader)
		if e != nil || !validAuthorityKey(pub) {
			t.Fatal("valid generated key rejected")
		}
	}
	for _, key := range [][]byte{nil, make([]byte, 32), append([]byte{1}, make([]byte, 31)...), bytes.Repeat([]byte{255}, 32)} {
		if validAuthorityKey(key) {
			t.Fatal("invalid/identity key accepted")
		}
	}
	// The all-zero encoding is order4. Adding it to a valid prime-order point
	// creates mixed torsion, which must not become a holder trust anchor.
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	p, _ := new(edwards25519.Point).SetBytes(pub)
	torsion, e := new(edwards25519.Point).SetBytes(make([]byte, 32))
	if e != nil {
		t.Fatal(e)
	}
	mixed := new(edwards25519.Point).Add(p, torsion)
	if validAuthorityKey(mixed.Bytes()) {
		t.Fatal("mixed-torsion key accepted")
	}
}
func TestStrictDocumentAndFieldBounds(t *testing.T) {
	cases := [][]byte{nil, []byte(`{}`), []byte(`{"format":"a","format":"b"}`), []byte(`{"FORMAT":"a"}`), []byte(`{"format":"x","unknown":0}`), []byte(`{"format":1}`), []byte(`null`), []byte(`[]`), bytes.Repeat([]byte{'x'}, MaxDocument+1), []byte{255}, []byte(strings.Repeat("[", 1000) + strings.Repeat("]", 1000))}
	for i, b := range cases {
		var trust Trust
		if decodeCanonical(b, &trust) == nil {
			t.Fatalf("accepted malformed case %d", i)
		}
	}
	for _, value := range []string{fieldString(fr.Modulus()), "-1", fieldPrefix + strings.Repeat("F", 64), fieldPrefix + "00", fieldPrefix + strings.Repeat("f", 64)} {
		if _, e := parseField(value); e == nil {
			t.Fatal("accepted noncanonical field")
		}
	}
	for _, epoch := range []string{"-1", "01", "9007199254740992", "1e2", ""} {
		if validEpoch(epoch) {
			t.Fatal("bad epoch")
		}
	}
	path := filepath.Join(t.TempDir(), "large")
	_ = os.WriteFile(path, bytes.Repeat([]byte{'x'}, MaxDocument+2), 0600)
	if _, e := readBounded(path, MaxDocument); e == nil {
		t.Fatal("oversized file accepted")
	}
}
func FuzzBoundedBundleParser(f *testing.F) {
	for _, s := range []string{`{}`, `null`, `{"format":"x"}`, `{"format":"a","format":"b"}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > MaxDocument+1 {
			return
		}
		var bundle Bundle
		if decodeCanonical(b, &bundle) == nil {
			encoded, e := canonical(bundle)
			if e != nil || !bytes.Equal(encoded, b) {
				t.Fatal("accepted bytes not canonical")
			}
		}
	})
}

func TestFixedProofAndKeyShapeBounds(t *testing.T) {
	for _, n := range []int{0, 1, 192, 243, 245, 4096} {
		if fixedProofShape(make([]byte, n)) {
			t.Fatal("unexpected proof shape")
		}
	}
	for _, n := range []int{0, 1, 432, 827, 829, 32768} {
		if fixedVerifyingKeyShape(make([]byte, n)) {
			t.Fatal("unexpected key shape")
		}
	}
}
