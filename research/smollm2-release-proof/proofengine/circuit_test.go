package main

import (
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
)

func TestSmolLM2Relation(t *testing.T) {
	a, err := parseDigest("sha256:f116b7ae5d100eb2fd645b8fd9f7a93e3565002c6cf79b6283e3e96fbabb1d37")
	if err != nil {
		t.Fatal(err)
	}
	b, err := parseDigest("sha256:e9ffe67a2f45a31af81f0e7c8dc41121bfb0a806ee6906178708c5bf457cd034")
	if err != nil {
		t.Fatal(err)
	}
	bf16 := [4]int32{1224, 1200, -2384, -2176}
	fp8 := [4]int32{1280, 1152, -2304, -2048}
	da, db := commitment(a, bf16), commitment(b, fp8)
	wantA, err := parseDigest("sha256:355bf40ceac4e6753e23776f2208a867b9d91a03496b1a4becb71a150a998073")
	if err != nil || da != wantA {
		t.Fatal("BF16 commitment differs from the independently extracted checkpoint fixture")
	}
	wantB, err := parseDigest("sha256:410ab0b9d02ad9976811444d78fe9abe0a13f012dc1f0a8d9cd80ce73c778ac8")
	if err != nil || db != wantB {
		t.Fatal("FP8 commitment differs from the independently extracted checkpoint fixture")
	}
	maxWords := [4]int32{2147483647, -2147483648, 2147483647, -2147483648}
	minWords := [4]int32{-2147483648, 2147483647, -2147483648, 2147483647}
	cs, err := compile()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("constraints: %d", cs.GetNbConstraints())
	for _, tc := range []struct {
		name            string
		context, digest [32]byte
		values          [4]int32
		result          int64
		ok              bool
	}{
		{"pinned_BF16", a, da, bf16, 376, true},
		{"pinned_FP8", b, db, fp8, 256, true},
		{"wrong_precision_witness", a, da, fp8, 256, false},
		{"wrong_context", b, da, bf16, 376, false},
		{"wrong_result", a, da, bf16, 377, false},
		{"modified_weights_same_dot", a, da, [4]int32{1226, 1201, -2384, -2176}, 376, false},
		{"minimum_dot", a, commitment(a, minWords), minWords, -21474836474, true},
		{"maximum_dot", a, commitment(a, maxWords), maxWords, 21474836476, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assignment := statement(tc.context, tc.digest, tc.result)
			for i, v := range tc.values {
				assignment.Words[i] = uint32(v)
			}
			w, err := frontend.NewWitness(assignment, ecc.BN254.ScalarField())
			if err != nil {
				t.Fatal(err)
			}
			_, err = cs.Solve(w)
			if (err == nil) != tc.ok {
				t.Fatalf("valid=%v, got %v", tc.ok, err)
			}
		})
	}
	assign := statement(a, da, 376)
	for i, v := range bf16 {
		assign.Words[i] = uint32(v)
	}
	assign.Words[0] = (uint64(1) << 32) + uint64(bf16[0])
	w, err := frontend.NewWitness(assign, ecc.BN254.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.Solve(w); err == nil {
		t.Fatal("accepted noncanonical word")
	}
}

func TestNumeratorBoundaries(t *testing.T) {
	for _, s := range []string{"-0", "01", "+1", "21474836477", "-21474836475", "0.2"} {
		if _, err := numerator(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
	for _, s := range []string{"21474836476", "-21474836474", "0", "-1"} {
		if _, err := numerator(s); err != nil {
			t.Error(err)
		}
	}
}
