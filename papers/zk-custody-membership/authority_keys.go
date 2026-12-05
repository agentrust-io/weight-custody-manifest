package main

import (
	"bytes"
	"filippo.io/edwards25519"
	"math/big"
)

// Trust anchors must be canonical, non-identity points in the prime-order subgroup.
// Cofactor clearing followed by multiplication by inverse(8) mod l returns P
// exactly iff P has no torsion component. All point arithmetic is library code.
func validAuthorityKey(key []byte) bool {
	p, e := new(edwards25519.Point).SetBytes(key)
	if e != nil || !bytes.Equal(p.Bytes(), key) || p.Equal(edwards25519.NewIdentityPoint()) == 1 {
		return false
	}
	order, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
	inverse := new(big.Int).ModInverse(big.NewInt(8), order)
	bigEndian := inverse.FillBytes(make([]byte, 32))
	littleEndian := make([]byte, 32)
	for i := range bigEndian {
		littleEndian[31-i] = bigEndian[i]
	}
	scalar, e := new(edwards25519.Scalar).SetCanonicalBytes(littleEndian)
	if e != nil {
		return false
	}
	cleared := new(edwards25519.Point).MultByCofactor(p)
	restored := new(edwards25519.Point).ScalarMult(scalar, cleared)
	return restored.Equal(p) == 1
}
