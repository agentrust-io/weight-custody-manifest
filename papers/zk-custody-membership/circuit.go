// The custody circuit proves private membership and request binding, not inference.
package main

import (
	"errors"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	nativeMiMC "github.com/consensys/gnark-crypto/ecc/bls12-381/fr/mimc"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	circuitMiMC "github.com/consensys/gnark/std/hash/mimc"
)

// Fixed 64-bit ASCII domain tags are part of the experiment's pinned relation.
const (
	TagLeaf    uint64 = 0x57434d5a4b4c4631 // WCMZKLF1
	TagNode    uint64 = 0x57434d5a4b4e4431 // WCMZKND1
	TagRelease uint64 = 0x57434d5a4b524c31 // WCMZKRL1
	TagClaim   uint64 = 0x57434d5a4b434c31 // WCMZKCL1
)

// Circuit has one private artifact-inventory digest shared by all three claims.
// Digest limbs are big-endian high then low, each exactly in [0, 2^128).
// Path siblings and Index bits run from the leaf to the root (depth two).
// Index=0 puts the current node on the left; Index=1 puts it on the right.
// Public request/context digests are independently reconstructed by the recipient.
type Circuit struct {
	Root              frontend.Variable    `gnark:",public"`
	ReleaseCommitment frontend.Variable    `gnark:",public"`
	ClaimCommitment   frontend.Variable    `gnark:",public"`
	Request           [2]frontend.Variable `gnark:",public"`
	Context           [2]frontend.Variable `gnark:",public"`

	Descriptor  [2]frontend.Variable
	Path        [2]frontend.Variable
	Index       [2]frontend.Variable
	ReleaseSalt frontend.Variable
	ClaimSalt   frontend.Variable
}

func circuitHash(api frontend.API, tag uint64, values ...frontend.Variable) (frontend.Variable, error) {
	h, err := circuitMiMC.NewMiMC(api)
	if err != nil {
		return nil, err
	}
	h.Write(tag)
	h.Write(values...)
	return h.Sum(), nil
}

func (c *Circuit) Define(api frontend.API) error {
	for i := 0; i < 2; i++ {
		// ToBinary constrains reconstruction as well as each bit's Booleanity.
		api.ToBinary(c.Descriptor[i], 128)
		api.ToBinary(c.Request[i], 128)
		api.ToBinary(c.Context[i], 128)
		api.AssertIsBoolean(c.Index[i])
	}
	api.AssertIsDifferent(c.ReleaseSalt, 0)
	api.AssertIsDifferent(c.ClaimSalt, 0)
	api.AssertIsDifferent(c.ReleaseSalt, c.ClaimSalt)

	leaf, err := circuitHash(api, TagLeaf, c.Descriptor[0], c.Descriptor[1])
	if err != nil {
		return err
	}
	node := leaf
	for i := 0; i < 2; i++ {
		left := api.Select(c.Index[i], c.Path[i], node)
		right := api.Select(c.Index[i], node, c.Path[i])
		node, err = circuitHash(api, TagNode, left, right)
		if err != nil {
			return err
		}
	}
	api.AssertIsEqual(node, c.Root)

	release, err := circuitHash(api, TagRelease, c.Descriptor[0], c.Descriptor[1], c.ReleaseSalt)
	if err != nil {
		return err
	}
	api.AssertIsEqual(release, c.ReleaseCommitment)
	claim, err := circuitHash(api, TagClaim, c.Descriptor[0], c.Descriptor[1],
		c.Request[0], c.Request[1], c.Context[0], c.Context[1], c.ClaimSalt)
	if err != nil {
		return err
	}
	api.AssertIsEqual(claim, c.ClaimCommitment)
	return nil
}

func CompileCircuit() (constraint.ConstraintSystem, error) {
	return frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, &Circuit{})
}

// NativeHash matches the in-circuit MiMC gadget. Every input is one canonical
// 32-byte big-endian scalar; out-of-field aliases are rejected, not reduced.
func NativeHash(tag uint64, values ...*big.Int) (*big.Int, error) {
	switch tag {
	case TagLeaf, TagNode, TagRelease, TagClaim:
	default:
		return nil, errors.New("unregistered custody hash domain")
	}
	h := nativeMiMC.NewMiMC()
	inputs := append([]*big.Int{new(big.Int).SetUint64(tag)}, values...)
	modulus := fr.Modulus()
	for _, value := range inputs {
		if value == nil || value.Sign() < 0 || value.Cmp(modulus) >= 0 {
			return nil, errors.New("noncanonical custody hash scalar")
		}
		var block [32]byte
		value.FillBytes(block[:])
		if _, err := h.Write(block[:]); err != nil {
			return nil, err
		}
	}
	return new(big.Int).SetBytes(h.Sum(nil)), nil
}
