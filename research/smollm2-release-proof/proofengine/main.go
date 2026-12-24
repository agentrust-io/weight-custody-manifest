package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16"
	bn254 "github.com/consensys/gnark/backend/groth16/bn254"
	"github.com/consensys/gnark/frontend"
)

var errRejected = errors.New("proof rejected")

// Only keys from the caller's trusted setup are accepted here; they never
// come from the untrusted proof bundle.
func readLocalKey(path string, dst io.ReaderFrom) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	n, err := dst.ReadFrom(f)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || n != info.Size() {
		return errors.New("invalid local key file length")
	}
	return nil
}

// All outputs are fresh files. A failed write is removed so retries can use
// the same destination without accidentally trusting a partial artifact.
func writeNew(path string, value io.WriterTo) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, writeErr := value.WriteTo(f)
	closeErr := f.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return errors.Join(err, os.Remove(path))
	}
	return nil
}

func setup(pkPath, vkPath string) error {
	cs, err := compile()
	if err != nil {
		return err
	}
	// Single-party setup solely for this local experiment.
	pk, vk, err := groth16.Setup(cs)
	if err != nil {
		return err
	}
	if err := writeNew(pkPath, pk); err != nil {
		return err
	}
	if err := writeNew(vkPath, vk); err != nil {
		return errors.Join(err, os.Remove(pkPath))
	}
	return nil
}

func readExact(path string, size int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(size)+1))
	if err != nil {
		return nil, err
	}
	if len(b) != size {
		return nil, fmt.Errorf("expected exactly %d bytes", size)
	}
	return b, nil
}

func prove(pkPath, valuesPath string, context [32]byte, result int64, output string) error {
	data, err := readExact(valuesPath, 16)
	if err != nil {
		return err
	}
	var values [4]int32
	for i := range values {
		values[i] = int32(binary.BigEndian.Uint32(data[4*i:]))
	}
	assignment := statement(context, commitment(context, values), result)
	for i, value := range values {
		assignment.Words[i] = uint32(value)
	}
	witness, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
	if err != nil {
		return err
	}
	cs, err := compile()
	if err != nil {
		return err
	}
	pk := groth16.NewProvingKey(ecc.BN254)
	if err := readLocalKey(pkPath, pk); err != nil {
		return err
	}
	proof, err := groth16.Prove(cs, pk, witness)
	if err != nil {
		return err
	}
	return writeNew(output, proof)
}

// Check the fixed-width framing before gnark reads any slice lengths from
// the untrusted file. BN254 compressed G1 and G2 take 32 and 64 bytes.
func readProof(path string, commitmentCount int) (*bn254.Proof, error) {
	const countOffset = 32 + 64 + 32
	raw, err := readExact(path, countOffset+4+32*commitmentCount+32)
	if err != nil {
		return nil, err
	}
	if int(binary.BigEndian.Uint32(raw[countOffset:])) != commitmentCount {
		return nil, errors.New("invalid proof commitment count")
	}
	// Reject uncompressed points so ReadFrom cannot advance past the checked
	// count field and interpret attacker-controlled coordinates as a length.
	offsets := []int{0, 32, 96}
	for i := 0; i <= commitmentCount; i++ {
		offsets = append(offsets, countOffset+4+i*32)
	}
	for _, offset := range offsets {
		if raw[offset]&0xc0 == 0 {
			return nil, errors.New("expected compressed proof points")
		}
	}
	var proof bn254.Proof
	if _, err := proof.ReadFrom(bytes.NewReader(raw)); err != nil {
		return nil, err
	}
	var canonical bytes.Buffer
	if _, err := proof.WriteTo(&canonical); err != nil {
		return nil, err
	}
	if !bytes.Equal(raw, canonical.Bytes()) {
		return nil, errors.New("noncanonical proof")
	}
	return &proof, nil
}

func verify(vkPath string, context, digest [32]byte, result int64, path string) error {
	vk := &bn254.VerifyingKey{}
	if err := readLocalKey(vkPath, vk); err != nil {
		return err
	}
	proof, err := readProof(path, len(vk.CommitmentKeys))
	if err != nil {
		return err
	}
	public, err := frontend.NewWitness(statement(context, digest, result), ecc.BN254.ScalarField(), frontend.PublicOnly())
	if err != nil {
		return err
	}
	if err := groth16.Verify(proof, vk, public); err != nil {
		return fmt.Errorf("%w: %v", errRejected, err)
	}
	return nil
}

func parseDigest(s string) ([32]byte, error) {
	var digest [32]byte
	hexText, ok := strings.CutPrefix(s, "sha256:")
	if !ok || len(hexText) != 64 || strings.ToLower(hexText) != hexText {
		return digest, errors.New("expected sha256: followed by 64 lowercase hex digits")
	}
	_, err := hex.Decode(digest[:], []byte(hexText))
	return digest, err
}

func numerator(s string) (int64, error) {
	// Sum of positive coefficients is 4; sum of negative coefficients is -6.
	const minDot = -21474836474
	const maxDot = 21474836476
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < minDot || n > maxDot || strconv.FormatInt(n, 10) != s {
		return 0, errors.New("expected canonical signed Q16 numerator within the dot-product range")
	}
	return n, nil
}

func run(args []string) error {
	if len(args) == 3 && args[0] == "setup" {
		return setup(args[1], args[2])
	}
	if len(args) != 6 || (args[0] != "prove" && args[0] != "verify") {
		return errors.New("usage: setup <pk> <vk> | prove <pk> <sha256:context> <values.bin> <numerator> <proof> | verify <vk> <sha256:context> <sha256:commitment> <numerator> <proof>")
	}
	context, err := parseDigest(args[2])
	if err != nil {
		return err
	}
	result, err := numerator(args[4])
	if err != nil {
		return err
	}
	if args[0] == "prove" {
		return prove(args[1], args[3], context, result, args[5])
	}
	digest, err := parseDigest(args[3])
	if err != nil {
		return err
	}
	return verify(args[1], context, digest, result, args[5])
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		if errors.Is(err, errRejected) {
			os.Exit(2)
		}
		os.Exit(1)
	}
}
