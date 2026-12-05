package main

import (
	"crypto/sha256"
	"encoding/binary"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/constraint"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/std/hash/sha2"
	"github.com/consensys/gnark/std/math/uints"
)

const domain = "WCM-SMOLLM2-Q16-V1\x00"

func commitment(context [32]byte, values [4]int32) [32]byte {
	b := append([]byte(domain), context[:]...)
	for _, v := range values {
		b = binary.BigEndian.AppendUint32(b, uint32(v))
	}
	return sha256.Sum256(b)
}

type dotCircuit struct {
	Context [32]frontend.Variable `gnark:",public"`
	Digest  [32]frontend.Variable `gnark:",public"`
	Result  frontend.Variable     `gnark:",public"`
	Words   [4]frontend.Variable
}

func (c *dotCircuit) Define(api frontend.API) error {
	bapi, err := uints.NewBytes(api)
	if err != nil {
		return err
	}
	h, err := sha2.New(api)
	if err != nil {
		return err
	}
	h.Write(uints.NewU8Array([]byte(domain)))
	for _, b := range c.Context {
		h.Write([]uints.U8{bapi.ValueOf(b)})
	}
	var sum frontend.Variable = 0
	for i, w := range c.Words {
		// The word witness is its unsigned 32-bit encoding. Reuse the exact
		// same 32 bits for both the big-endian byte digest and signed math.
		bits := api.ToBinary(w, 32)
		for offset := 24; offset >= 0; offset -= 8 {
			h.Write([]uints.U8{bapi.ValueOf(api.FromBinary(bits[offset : offset+8]...))})
		}
		signed := api.Sub(w, api.Mul(bits[31], uint64(1)<<32))
		sum = api.Add(sum, api.Mul([4]int{1, -2, 3, -4}[i], signed))
	}
	api.AssertIsEqual(c.Result, sum)
	for i, b := range h.Sum() {
		api.AssertIsEqual(c.Digest[i], bapi.Value(b))
	}
	return nil
}

func compile() (constraint.ConstraintSystem, error) {
	return frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &dotCircuit{})
}

func statement(context, digest [32]byte, result int64) *dotCircuit {
	c := &dotCircuit{Result: result}
	for i := range digest {
		c.Context[i], c.Digest[i] = context[i], digest[i]
	}
	return c
}
