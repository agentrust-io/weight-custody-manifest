// Experimental custody proof protocol. It never releases keys or establishes live authorization.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"regexp"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/frontend"
)

const (
	Profile           = "wcm/zk-custody-membership/experimental-v1"
	ProofSystem       = "gnark-0.16.5/groth16/bls12-381"
	CommitmentProfile = "mimc-bls12-381-salted-fixed-arity-v1"
	BundleFormat      = "wcm/zk-custody-bundle/experimental-v1"
	TrustFormat       = "wcm/zk-custody-trust/experimental-v1"
	MaxDocument       = 32768
	MaxProof          = 4096
	MaxVerifyingKey   = 32768
	fieldPrefix       = "mimc-bls12-381:"
)

var identifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,191}$`)
var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
var epochPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,15})$`)

type Statement struct {
	ApprovedSetRoot       string `json:"approved_set_root"`
	Audience              string `json:"audience"`
	Challenge             string `json:"challenge"`
	ClaimCommitment       string `json:"claim_commitment"`
	CommitmentProfile     string `json:"commitment_profile"`
	Epoch                 string `json:"epoch"`
	PolicyDigest          string `json:"policy_digest"`
	Profile               string `json:"profile"`
	ProofSystem           string `json:"proof_system"`
	ReleaseCommitment     string `json:"release_commitment"`
	RequestDigest         string `json:"request_digest"`
	VerificationKeyDigest string `json:"verification_key_digest"`
	VerifierProgramDigest string `json:"verifier_program_digest"`
}
type Authority struct {
	PublicKeyHex string `json:"public_key_hex"`
	Role         string `json:"role"`
	SignerID     string `json:"signer_id"`
}
type Approval struct {
	Role         string `json:"role"`
	SignatureHex string `json:"signature_hex"`
	SignerID     string `json:"signer_id"`
}
type Trust struct {
	ApprovedSetRoot       string      `json:"approved_set_root"`
	Audience              string      `json:"audience"`
	Authorities           []Authority `json:"authorities"`
	Epoch                 string      `json:"epoch"`
	Format                string      `json:"format"`
	PolicyDigest          string      `json:"policy_digest"`
	VerificationKeyDigest string      `json:"verification_key_digest"`
	VerifierProgramDigest string      `json:"verifier_program_digest"`
}
type Bundle struct {
	Approvals []Approval `json:"approvals"`
	Format    string     `json:"format"`
	ProofHex  string     `json:"proof_hex"`
	Statement Statement  `json:"statement"`
}
type PrivateWitness struct {
	ClaimSalt        string    `json:"claim_salt"`
	DescriptorSHA256 string    `json:"descriptor_sha256"`
	Index            [2]string `json:"index"`
	Path             [2]string `json:"path"`
	ReleaseSalt      string    `json:"release_salt"`
}
type Result struct {
	AuthorizationSignaturesValid bool   `json:"authorization_signatures_valid"`
	CurrentAuthorization         string `json:"current_authorization"`
	ModelExecution               string `json:"model_execution"`
	ProofValid                   bool   `json:"proof_valid"`
	StatementBindingValid        bool   `json:"statement_binding_valid"`
	Status                       string `json:"status"`
}

func result(status string) Result {
	return Result{Status: status, CurrentAuthorization: "unestablished", ModelExecution: "unestablished"}
}
func canonical(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var tree any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err = decoder.Decode(&tree); err != nil {
		return nil, err
	}
	return json.Marshal(tree)
}

// Re-encoding equality additionally rejects duplicate/case-folded members, whitespace,
// trailing values, omitted fields, alternate escapes and invalid UTF-8 replacement.
func decodeCanonical(raw []byte, value any) error {
	if len(raw) == 0 || len(raw) > MaxDocument {
		return errors.New("document exceeds fixed bound")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return errors.New("malformed document")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("trailing content")
	}
	encoded, err := canonical(value)
	if err != nil || !bytes.Equal(raw, encoded) {
		return errors.New("noncanonical document")
	}
	return nil
}
func readBounded(path string, max int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(b) == 0 || len(b) > max {
		return nil, errors.New("file exceeds fixed bound")
	}
	return b, nil
}
func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}
func writeJSON(path string, value any, mode os.FileMode) error {
	b, err := canonical(value)
	if err != nil {
		return err
	}
	return writeNew(path, b, mode)
}
func digest(data []byte) string {
	x := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(x[:])
}
func digestBytes(s string) ([]byte, error) {
	if len(s) != 71 || s[:7] != "sha256:" || !hex64.MatchString(s[7:]) {
		return nil, errors.New("invalid SHA256 digest")
	}
	return hex.DecodeString(s[7:])
}
func fieldString(x *big.Int) string { return fieldPrefix + fmt.Sprintf("%064x", x) }
func parseField(s string) (*big.Int, error) {
	if len(s) != len(fieldPrefix)+64 || s[:len(fieldPrefix)] != fieldPrefix || !hex64.MatchString(s[len(fieldPrefix):]) {
		return nil, errors.New("invalid field encoding")
	}
	x, ok := new(big.Int).SetString(s[len(fieldPrefix):], 16)
	if !ok || x.Cmp(fr.Modulus()) >= 0 {
		return nil, errors.New("noncanonical field value")
	}
	return x, nil
}
func splitDigest(s string) ([2]*big.Int, error) {
	b, err := digestBytes(s)
	if err != nil {
		return [2]*big.Int{}, err
	}
	return [2]*big.Int{new(big.Int).SetBytes(b[:16]), new(big.Int).SetBytes(b[16:])}, nil
}
func validEpoch(s string) bool {
	if !epochPattern.MatchString(s) {
		return false
	}
	x, ok := new(big.Int).SetString(s, 10)
	return ok && x.Cmp(big.NewInt(9007199254740991)) <= 0
}
func (s Statement) Validate() error {
	if s.Profile != Profile || s.ProofSystem != ProofSystem || s.CommitmentProfile != CommitmentProfile {
		return errors.New("unregistered experimental profile")
	}
	if !identifier.MatchString(s.Audience) || !hex64.MatchString(s.Challenge) || !validEpoch(s.Epoch) {
		return errors.New("invalid context")
	}
	for _, d := range []string{s.PolicyDigest, s.RequestDigest, s.VerificationKeyDigest, s.VerifierProgramDigest} {
		if _, e := digestBytes(d); e != nil {
			return e
		}
	}
	for _, v := range []string{s.ApprovedSetRoot, s.ReleaseCommitment, s.ClaimCommitment} {
		if _, e := parseField(v); e != nil {
			return e
		}
	}
	return nil
}

// Fixed context excludes both commitments; they are separate constrained public
// signals. All remaining metadata, including request/program/key/root, is bound here.
func contextDigest(s Statement) ([2]*big.Int, error) {
	b, err := canonical(s)
	if err != nil {
		return [2]*big.Int{}, err
	}
	var fields map[string]string
	if err = json.Unmarshal(b, &fields); err != nil {
		return [2]*big.Int{}, err
	}
	delete(fields, "claim_commitment")
	delete(fields, "release_commitment")
	b, err = canonical(fields)
	if err != nil {
		return [2]*big.Int{}, err
	}
	return splitDigest(digest(append([]byte("WCM-ZK-CUSTODY-CONTEXT\x00experimental-v1\x00"), b...)))
}
func publicAssignment(s Statement) (*Circuit, error) {
	if e := s.Validate(); e != nil {
		return nil, e
	}
	root, _ := parseField(s.ApprovedSetRoot)
	release, _ := parseField(s.ReleaseCommitment)
	claim, _ := parseField(s.ClaimCommitment)
	req, e := splitDigest(s.RequestDigest)
	if e != nil {
		return nil, e
	}
	ctx, e := contextDigest(s)
	if e != nil {
		return nil, e
	}
	return &Circuit{Root: root, ReleaseCommitment: release, ClaimCommitment: claim, Request: [2]frontend.Variable{req[0], req[1]}, Context: [2]frontend.Variable{ctx[0], ctx[1]}}, nil
}
func privateAssignment(s Statement, w PrivateWitness) (*Circuit, error) {
	c, e := publicAssignment(s)
	if e != nil {
		return nil, e
	}
	d, e := splitDigest(w.DescriptorSHA256)
	if e != nil {
		return nil, e
	}
	c.Descriptor = [2]frontend.Variable{d[0], d[1]}
	for i := 0; i < 2; i++ {
		p, e := parseField(w.Path[i])
		if e != nil {
			return nil, e
		}
		if w.Index[i] != "0" && w.Index[i] != "1" {
			return nil, errors.New("invalid path bit")
		}
		c.Path[i] = p
		c.Index[i] = w.Index[i]
	}
	rs, e := parseField(w.ReleaseSalt)
	if e != nil {
		return nil, e
	}
	cs, e := parseField(w.ClaimSalt)
	if e != nil {
		return nil, e
	}
	if rs.Sign() == 0 || cs.Sign() == 0 || rs.Cmp(cs) == 0 {
		return nil, errors.New("salts must be nonzero and distinct")
	}
	c.ReleaseSalt = rs
	c.ClaimSalt = cs
	return c, nil
}
func approvalMessage(s Statement) ([]byte, error) {
	b, e := canonical(s)
	if e != nil {
		return nil, e
	}
	return append([]byte("WCM-ZK-CUSTODY-APPROVAL\x00experimental-v1\x00"), b...), nil
}
func (t Trust) Validate() error {
	if t.Format != TrustFormat || !identifier.MatchString(t.Audience) || !validEpoch(t.Epoch) || len(t.Authorities) != 2 {
		return errors.New("invalid trust configuration")
	}
	for _, s := range []string{t.PolicyDigest, t.VerificationKeyDigest, t.VerifierProgramDigest} {
		if _, e := digestBytes(s); e != nil {
			return e
		}
	}
	if _, e := parseField(t.ApprovedSetRoot); e != nil {
		return e
	}
	roles := map[string]bool{}
	ids := map[string]bool{}
	keys := map[string]bool{}
	for _, a := range t.Authorities {
		if (a.Role != "model-owner" && a.Role != "deploying-customer") || roles[a.Role] || !identifier.MatchString(a.SignerID) || ids[a.SignerID] || keys[a.PublicKeyHex] {
			return errors.New("holders must be distinct and role-bound")
		}
		key, e := hex.DecodeString(a.PublicKeyHex)
		if e != nil || len(key) != ed25519.PublicKeySize || hex.EncodeToString(key) != a.PublicKeyHex || !validAuthorityKey(key) {
			return errors.New("invalid authority key")
		}
		roles[a.Role] = true
		ids[a.SignerID] = true
		keys[a.PublicKeyHex] = true
	}
	return nil
}
func verifyApprovals(s Statement, approvals []Approval, trust Trust) bool {
	if len(approvals) != 2 {
		return false
	}
	msg, e := approvalMessage(s)
	if e != nil {
		return false
	}
	seen := map[string]bool{}
	for _, a := range approvals {
		if seen[a.Role] {
			return false
		}
		seen[a.Role] = true
		found := false
		for _, p := range trust.Authorities {
			if a.Role == p.Role && a.SignerID == p.SignerID {
				key, _ := hex.DecodeString(p.PublicKeyHex)
				sig, e := hex.DecodeString(a.SignatureHex)
				if e != nil || len(sig) != 64 || hex.EncodeToString(sig) != a.SignatureHex || !ed25519.Verify(key, msg, sig) {
					return false
				}
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
