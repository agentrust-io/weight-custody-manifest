package main

import (
	"bytes"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16"
	"github.com/consensys/gnark/frontend"
)

func circuitTestHash(t *testing.T, tag uint64, values ...*big.Int) *big.Int {
	t.Helper()
	out, err := NativeHash(tag, values...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func circuitTestAssignment(t *testing.T, selected int) Circuit {
	t.Helper()
	descriptors := [4][2]*big.Int{
		{big.NewInt(11), big.NewInt(101)}, {big.NewInt(22), big.NewInt(202)},
		{big.NewInt(33), big.NewInt(303)}, {big.NewInt(44), big.NewInt(404)},
	}
	var leaves [4]*big.Int
	for i := range leaves {
		leaves[i] = circuitTestHash(t, TagLeaf, descriptors[i][0], descriptors[i][1])
	}
	nodes := [2]*big.Int{
		circuitTestHash(t, TagNode, leaves[0], leaves[1]),
		circuitTestHash(t, TagNode, leaves[2], leaves[3]),
	}
	request := [2]*big.Int{big.NewInt(501), big.NewInt(502)}
	context := [2]*big.Int{big.NewInt(601), big.NewInt(602)}
	rs, cs := big.NewInt(701), big.NewInt(702)
	d := descriptors[selected]
	return Circuit{
		Root:              circuitTestHash(t, TagNode, nodes[0], nodes[1]),
		ReleaseCommitment: circuitTestHash(t, TagRelease, d[0], d[1], rs),
		ClaimCommitment:   circuitTestHash(t, TagClaim, d[0], d[1], request[0], request[1], context[0], context[1], cs),
		Request:           [2]frontend.Variable{request[0], request[1]},
		Context:           [2]frontend.Variable{context[0], context[1]},
		Descriptor:        [2]frontend.Variable{d[0], d[1]},
		Path:              [2]frontend.Variable{leaves[selected^1], nodes[(selected/2)^1]},
		Index:             [2]frontend.Variable{selected % 2, selected / 2},
		ReleaseSalt:       rs, ClaimSalt: cs,
	}
}

func circuitTestRecommit(t *testing.T, c *Circuit) {
	t.Helper()
	d0, d1 := c.Descriptor[0].(*big.Int), c.Descriptor[1].(*big.Int)
	c.ReleaseCommitment = circuitTestHash(t, TagRelease, d0, d1, c.ReleaseSalt.(*big.Int))
	c.ClaimCommitment = circuitTestHash(t, TagClaim, d0, d1,
		c.Request[0].(*big.Int), c.Request[1].(*big.Int), c.Context[0].(*big.Int), c.Context[1].(*big.Int), c.ClaimSalt.(*big.Int))
}

func TestCustodyCircuitRealProofs(t *testing.T) {
	cs, err := CompileCircuit()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("BLS12-381 Groth16 custody relation: %d constraints", cs.GetNbConstraints())
	pk, vk, err := groth16.Setup(cs)
	if err != nil {
		t.Fatal(err)
	}

	var retained groth16.Proof
	for _, index := range []int{0, 3} {
		t.Run([]string{"approved-first", "", "", "approved-last"}[index], func(t *testing.T) {
			assignment := circuitTestAssignment(t, index)
			witness, err := frontend.NewWitness(&assignment, ecc.BLS12_381.ScalarField())
			if err != nil {
				t.Fatal(err)
			}
			proof, err := groth16.Prove(cs, pk, witness)
			if err != nil {
				t.Fatal(err)
			}
			public, err := witness.Public()
			if err != nil {
				t.Fatal(err)
			}
			if err := groth16.Verify(proof, vk, public); err != nil {
				t.Fatal(err)
			}
			if index == 0 {
				retained = proof
			}
		})
	}
	if retained == nil {
		t.Fatal("no baseline proof generated")
	}

	invalid := []struct {
		name   string
		mutate func(*Circuit)
	}{
		{"unapproved-descriptor-with-consistent-commitments", func(c *Circuit) { c.Descriptor[0] = big.NewInt(999); circuitTestRecommit(t, c) }},
		{"different-descriptor-release-commitment", func(c *Circuit) { c.ReleaseCommitment = circuitTestAssignment(t, 3).ReleaseCommitment }},
		{"different-descriptor-claim-commitment", func(c *Circuit) { c.ClaimCommitment = circuitTestAssignment(t, 3).ClaimCommitment }},
		{"wrong-sibling", func(c *Circuit) { c.Path[0] = big.NewInt(12345) }},
		{"wrong-upper-sibling", func(c *Circuit) { c.Path[1] = big.NewInt(12345) }},
		{"wrong-direction", func(c *Circuit) { c.Index[0] = 1 }},
		{"nonboolean-lower-index", func(c *Circuit) { c.Index[0] = 2 }},
		{"nonboolean-upper-index", func(c *Circuit) { c.Index[1] = 2 }},
		{"oversized-descriptor-high", func(c *Circuit) { c.Descriptor[0] = new(big.Int).Lsh(big.NewInt(1), 128); circuitTestRecommit(t, c) }},
		{"oversized-descriptor-low", func(c *Circuit) { c.Descriptor[1] = new(big.Int).Lsh(big.NewInt(1), 128); circuitTestRecommit(t, c) }},
		{"oversized-request-high", func(c *Circuit) { c.Request[0] = new(big.Int).Lsh(big.NewInt(1), 128); circuitTestRecommit(t, c) }},
		{"oversized-request-low", func(c *Circuit) { c.Request[1] = new(big.Int).Lsh(big.NewInt(1), 128); circuitTestRecommit(t, c) }},
		{"oversized-context-high", func(c *Circuit) { c.Context[0] = new(big.Int).Lsh(big.NewInt(1), 128); circuitTestRecommit(t, c) }},
		{"oversized-context-low", func(c *Circuit) { c.Context[1] = new(big.Int).Lsh(big.NewInt(1), 128); circuitTestRecommit(t, c) }},
		{"zero-release-randomness", func(c *Circuit) { c.ReleaseSalt = big.NewInt(0); circuitTestRecommit(t, c) }},
		{"zero-claim-randomness", func(c *Circuit) { c.ClaimSalt = big.NewInt(0); circuitTestRecommit(t, c) }},
		{"repeated-commitment-randomness", func(c *Circuit) { c.ClaimSalt = big.NewInt(701); circuitTestRecommit(t, c) }},
	}
	for _, bad := range invalid {
		t.Run(bad.name, func(t *testing.T) {
			assignment := circuitTestAssignment(t, 0)
			bad.mutate(&assignment)
			witness, err := frontend.NewWitness(&assignment, ecc.BLS12_381.ScalarField())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := groth16.Prove(cs, pk, witness); err == nil {
				t.Fatal("backend proved an unsatisfied custody witness")
			}
		})
	}
	changed := []struct {
		name   string
		mutate func(*Circuit)
	}{
		{"root", func(c *Circuit) { c.Root = big.NewInt(987) }},
		{"release-commitment", func(c *Circuit) { c.ReleaseCommitment = big.NewInt(987) }},
		{"claim-commitment", func(c *Circuit) { c.ClaimCommitment = big.NewInt(987) }},
		{"request-high", func(c *Circuit) { c.Request[0] = big.NewInt(987) }},
		{"request-low", func(c *Circuit) { c.Request[1] = big.NewInt(987) }},
		{"context-high", func(c *Circuit) { c.Context[0] = big.NewInt(987) }},
		{"context-low", func(c *Circuit) { c.Context[1] = big.NewInt(987) }},
	}
	for _, change := range changed {
		t.Run("proof-refuses-changed-"+change.name, func(t *testing.T) {
			assignment := circuitTestAssignment(t, 0)
			change.mutate(&assignment)
			public, err := frontend.NewWitness(&assignment, ecc.BLS12_381.ScalarField(), frontend.PublicOnly())
			if err != nil {
				t.Fatal(err)
			}
			if err := groth16.Verify(retained, vk, public); err == nil {
				t.Fatal("proof accepted different public inputs")
			}
		})
	}
	t.Run("wrong-verification-key", func(t *testing.T) {
		_, foreignVK, err := groth16.Setup(cs)
		if err != nil {
			t.Fatal(err)
		}
		assignment := circuitTestAssignment(t, 0)
		public, err := frontend.NewWitness(&assignment, ecc.BLS12_381.ScalarField(), frontend.PublicOnly())
		if err != nil {
			t.Fatal(err)
		}
		if err := groth16.Verify(retained, foreignVK, public); err == nil {
			t.Fatal("foreign verification key accepted")
		}
	})
	t.Run("serialized-proof-tampering", func(t *testing.T) {
		var encoded bytes.Buffer
		if _, err := retained.WriteTo(&encoded); err != nil {
			t.Fatal(err)
		}
		b := encoded.Bytes()
		b[len(b)-1] ^= 1
		altered := groth16.NewProof(ecc.BLS12_381)
		if _, err := altered.ReadFrom(bytes.NewReader(b)); err != nil {
			return
		}
		assignment := circuitTestAssignment(t, 0)
		public, err := frontend.NewWitness(&assignment, ecc.BLS12_381.ScalarField(), frontend.PublicOnly())
		if err != nil {
			t.Fatal(err)
		}
		if err := groth16.Verify(altered, vk, public); err == nil {
			t.Fatal("tampered proof accepted")
		}
	})
}

func TestNativeHashCanonicalScalarBoundaries(t *testing.T) {
	for _, bad := range []*big.Int{nil, big.NewInt(-1), fr.Modulus(), new(big.Int).Add(fr.Modulus(), big.NewInt(1))} {
		if _, err := NativeHash(TagLeaf, bad); err == nil {
			t.Fatal("noncanonical field scalar accepted")
		}
	}
	if _, err := NativeHash(0, big.NewInt(1)); err == nil {
		t.Fatal("unregistered domain accepted")
	}
	a, err := NativeHash(TagLeaf, big.NewInt(1), big.NewInt(2))
	if err != nil {
		t.Fatal(err)
	}
	b, err := NativeHash(TagNode, big.NewInt(1), big.NewInt(2))
	if err != nil {
		t.Fatal(err)
	}
	if a.Cmp(b) == 0 {
		t.Fatal("domain tags did not separate hashes")
	}
}
