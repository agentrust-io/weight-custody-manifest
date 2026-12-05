package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
)

type SetupRecord struct {
	Format                string `json:"format"`
	ProgramDigest         string `json:"program_digest"`
	ProofSystem           string `json:"proof_system"`
	ProvingKeyDigest      string `json:"proving_key_digest"`
	Provenance            string `json:"provenance"`
	VerificationKeyDigest string `json:"verification_key_digest"`
}

func serialize(value io.WriterTo) ([]byte, error) {
	var b bytes.Buffer
	_, e := value.WriteTo(&b)
	return b.Bytes(), e
}
func programDigest(cs constraint.ConstraintSystem) (string, error) {
	b, e := serialize(cs)
	if e != nil {
		return "", e
	}
	return digest(b), nil
}
func setupLocal(dir string) (SetupRecord, error) {
	cs, e := CompileCircuit()
	if e != nil {
		return SetupRecord{}, e
	}
	program, e := programDigest(cs)
	if e != nil {
		return SetupRecord{}, e
	}
	pk, vk, e := groth16.Setup(cs)
	if e != nil {
		return SetupRecord{}, e
	}
	pb, e := serialize(pk)
	if e != nil {
		return SetupRecord{}, e
	}
	vb, e := serialize(vk)
	if e != nil {
		return SetupRecord{}, e
	}
	// An exclusive directory avoids replacing another setup or silently following it.
	if e = os.Mkdir(dir, 0700); e != nil {
		return SetupRecord{}, e
	}
	record := SetupRecord{Format: "wcm/zk-setup/experimental-v1", ProgramDigest: program, ProofSystem: ProofSystem, ProvingKeyDigest: digest(pb), VerificationKeyDigest: digest(vb), Provenance: "fresh local single-party experimental setup; not a production ceremony"}
	for _, f := range []struct {
		name string
		data []byte
	}{{"proving-key.bin", pb}, {"verifying-key.bin", vb}} {
		if e = writeNew(filepath.Join(dir, f.name), f.data, 0600); e != nil {
			return SetupRecord{}, e
		}
	}
	if e = writeJSON(filepath.Join(dir, "setup.json"), record, 0600); e != nil {
		return SetupRecord{}, e
	}
	return record, nil
}
func proveBytes(cs constraint.ConstraintSystem, pk groth16.ProvingKey, s Statement, w PrivateWitness) ([]byte, error) {
	assignment, e := privateAssignment(s, w)
	if e != nil {
		return nil, e
	}
	witness, e := frontend.NewWitness(assignment, ecc.BLS12_381.ScalarField())
	if e != nil {
		return nil, e
	}
	proof, e := groth16.Prove(cs, pk, witness)
	if e != nil {
		return nil, errors.New("witness does not satisfy custody relation")
	}
	return serialize(proof)
}
func proveFromSetup(dir string, s Statement, w PrivateWitness) ([]byte, error) {
	recordBytes, e := readBounded(filepath.Join(dir, "setup.json"), MaxDocument)
	if e != nil {
		return nil, e
	}
	var record SetupRecord
	if e = decodeCanonical(recordBytes, &record); e != nil {
		return nil, e
	}
	cs, e := CompileCircuit()
	if e != nil {
		return nil, e
	}
	program, e := programDigest(cs)
	if e != nil {
		return nil, e
	}
	if record.Format != "wcm/zk-setup/experimental-v1" || record.ProofSystem != ProofSystem || record.ProgramDigest != program || s.VerifierProgramDigest != program || s.VerificationKeyDigest != record.VerificationKeyDigest {
		return nil, errors.New("setup does not match statement")
	}
	raw, e := readBounded(filepath.Join(dir, "proving-key.bin"), 64*1024*1024)
	if e != nil {
		return nil, e
	}
	if digest(raw) != record.ProvingKeyDigest {
		return nil, errors.New("proving key digest mismatch")
	}
	if e = validateProvingKeyShape(raw, cs); e != nil {
		return nil, errors.New("invalid bounded proving key")
	}
	pk := groth16.NewProvingKey(ecc.BLS12_381)
	reader := bytes.NewReader(raw)
	if _, e = pk.ReadFrom(reader); e != nil || reader.Len() != 0 {
		return nil, errors.New("invalid proving key")
	}
	return proveBytes(cs, pk, s, w)
}

// This pinned circuit uses seven public scalars and no gnark BSB22 commitments.
// Check fixed compressed shapes BEFORE dependency decoders read slice counts.
func fixedProofShape(raw []byte) bool {
	if len(raw) != 244 || binary.BigEndian.Uint32(raw[192:196]) != 0 {
		return false
	}
	for _, offset := range []int{0, 48, 144, 196} {
		if raw[offset]&0x80 == 0 {
			return false
		}
	}
	if raw[196] != 0xc0 {
		return false
	}
	for _, b := range raw[197:] {
		if b != 0 {
			return false
		}
	}
	return true
}
func fixedVerifyingKeyShape(raw []byte) bool {
	if len(raw) != 828 || binary.BigEndian.Uint32(raw[432:436]) != 8 || binary.BigEndian.Uint32(raw[820:824]) != 0 || binary.BigEndian.Uint32(raw[824:828]) != 0 {
		return false
	}
	for _, offset := range []int{0, 48, 96, 192, 288, 336, 436, 484, 532, 580, 628, 676, 724, 772} {
		if raw[offset]&0x80 == 0 {
			return false
		}
	}
	return true
}
func verifyCryptographicProof(raw, vkRaw []byte, s Statement) error {
	if !fixedProofShape(raw) || !fixedVerifyingKeyShape(vkRaw) {
		return errors.New("unexpected pinned proof/key encoding shape")
	}
	vk := groth16.NewVerifyingKey(ecc.BLS12_381)
	reader := bytes.NewReader(vkRaw)
	if _, e := vk.ReadFrom(reader); e != nil || reader.Len() != 0 {
		return errors.New("invalid verifying key")
	}
	proof := groth16.NewProof(ecc.BLS12_381)
	reader = bytes.NewReader(raw)
	if _, e := proof.ReadFrom(reader); e != nil || reader.Len() != 0 {
		return errors.New("malformed proof")
	}
	canonicalProof, e := serialize(proof)
	if e != nil || !bytes.Equal(canonicalProof, raw) {
		return errors.New("noncanonical proof")
	}
	assignment, e := publicAssignment(s)
	if e != nil {
		return e
	}
	public, e := frontend.NewWitness(assignment, ecc.BLS12_381.ScalarField(), frontend.PublicOnly())
	if e != nil {
		return e
	}
	if e = groth16.Verify(proof, vk, public); e != nil {
		return errors.New("invalid custody proof")
	}
	return nil
}
func verifyBundle(bundle Bundle, expected Statement, trust Trust, vkRaw []byte) (answer Result) {
	answer = result("invalid-trust-configuration")
	// Third-party decoders are never allowed to turn malformed public data into a
	// successful result or crash the command. Tests also check bounded malformed inputs.
	defer func() {
		if recover() != nil {
			answer = result("verification-error")
		}
	}()
	if trust.Validate() != nil || expected.Validate() != nil {
		return answer
	}
	cs, e := CompileCircuit()
	if e != nil {
		answer.Status = "verification-error"
		return answer
	}
	program, e := programDigest(cs)
	if e != nil {
		answer.Status = "verification-error"
		return answer
	}
	if trust.VerifierProgramDigest != program || expected.VerifierProgramDigest != program || len(vkRaw) > MaxVerifyingKey || digest(vkRaw) != trust.VerificationKeyDigest {
		return answer
	}
	if expected.ApprovedSetRoot != trust.ApprovedSetRoot || expected.PolicyDigest != trust.PolicyDigest || expected.Audience != trust.Audience || expected.Epoch != trust.Epoch || expected.VerificationKeyDigest != trust.VerificationKeyDigest {
		return answer
	}
	if bundle.Format != BundleFormat || bundle.Statement.Validate() != nil {
		answer.Status = "malformed-bundle"
		return answer
	}
	if bundle.Statement != expected {
		answer.Status = "statement-mismatch"
		return answer
	}
	answer.StatementBindingValid = true
	if !verifyApprovals(expected, bundle.Approvals, trust) {
		answer.Status = "authorization-invalid"
		return answer
	}
	answer.AuthorizationSignaturesValid = true
	if len(bundle.ProofHex) > MaxProof*2 {
		answer.Status = "malformed-proof"
		return answer
	}
	raw, e := hex.DecodeString(bundle.ProofHex)
	if e != nil || len(raw) > MaxProof || hex.EncodeToString(raw) != bundle.ProofHex {
		answer.Status = "malformed-proof"
		return answer
	}
	if e = verifyCryptographicProof(raw, vkRaw, expected); e != nil {
		answer.Status = "proof-invalid"
		return answer
	}
	answer.ProofValid = true
	answer.Status = "verified-historical-custody-proof"
	return answer
}
func verifyFiles(bundlePath, expectedPath, trustPath, vkPath string) (Result, error) {
	var bundle Bundle
	var expected Statement
	var trust Trust
	for _, input := range []struct {
		path  string
		value any
	}{{bundlePath, &bundle}, {expectedPath, &expected}, {trustPath, &trust}} {
		b, e := readBounded(input.path, MaxDocument)
		if e != nil {
			return result("malformed-input"), fmt.Errorf("cannot read bounded input")
		}
		if e = decodeCanonical(b, input.value); e != nil {
			return result("malformed-input"), e
		}
	}
	vk, e := readBounded(vkPath, MaxVerifyingKey)
	if e != nil {
		return result("invalid-trust-configuration"), errors.New("cannot read verifying key")
	}
	return verifyBundle(bundle, expected, trust, vk), nil
}
