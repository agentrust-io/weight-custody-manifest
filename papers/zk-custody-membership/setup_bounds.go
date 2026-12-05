package main

import (
	"encoding/binary"
	"errors"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr/fft"
	"github.com/consensys/gnark/constraint"
)

// The pinned setup serializer can encode counts that allocate independently of
// file size. Inspect its layout without invoking a dependency decoder first.
// These additional ceilings require explicit review if the fixed relation grows.
const maxSetupElements = 1 << 20
const maxSetupBytes = 64 * 1024 * 1024

var errProvingKeyShape = errors.New("proving key does not match bounded pinned shape")

type setupShapeReader struct {
	raw []byte
	pos int
}

func (r *setupShapeReader) take(n int) ([]byte, error) {
	if n < 0 || n > len(r.raw)-r.pos {
		return nil, errProvingKeyShape
	}
	out := r.raw[r.pos : r.pos+n]
	r.pos += n
	return out, nil
}

func (r *setupShapeReader) u32() (uint64, error) {
	raw, err := r.take(4)
	if err != nil {
		return 0, err
	}
	return uint64(binary.BigEndian.Uint32(raw)), nil
}

func (r *setupShapeReader) u64() (uint64, error) {
	raw, err := r.take(8)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(raw), nil
}

func (r *setupShapeReader) point(width int) error {
	raw, err := r.take(width)
	if err != nil {
		return err
	}
	// Only compressed canonical-shape points are admitted. Curve/subgroup
	// validation is still performed by the normal decoder after this preflight.
	switch raw[0] & 0xe0 {
	case 0x80, 0xa0:
		return nil
	case 0xc0:
		if raw[0] != 0xc0 {
			return errProvingKeyShape
		}
		for _, b := range raw[1:] {
			if b != 0 {
				return errProvingKeyShape
			}
		}
		return nil
	default:
		return errProvingKeyShape
	}
}

func (r *setupShapeReader) points(width int, maxCount uint64) (uint64, error) {
	count, err := r.u32()
	if err != nil || count > maxCount || count > uint64((len(r.raw)-r.pos)/width) {
		return 0, errProvingKeyShape
	}
	for i := uint64(0); i < count; i++ {
		if err := r.point(width); err != nil {
			return 0, err
		}
	}
	return count, nil
}

func (r *setupShapeReader) booleans(count, expectedTrue uint64) error {
	if count > maxSetupElements || count > uint64(len(r.raw)-r.pos) {
		return errProvingKeyShape
	}
	raw, err := r.take(int(count))
	if err != nil {
		return err
	}
	var actualTrue uint64
	for _, b := range raw {
		if b > 1 {
			return errProvingKeyShape
		}
		actualTrue += uint64(b)
	}
	if actualTrue != expectedTrue {
		return errProvingKeyShape
	}
	return nil
}

// validateProvingKeyShape accepts only the pinned gnark compressed PK layout for
// this compiled, no-BSB22-commitment circuit. It establishes allocation bounds and
// structural consistency, not setup trust or mathematical key correctness.
func validateProvingKeyShape(raw []byte, cs constraint.ConstraintSystem) error {
	if cs == nil || len(raw) == 0 || len(raw) > maxSetupBytes {
		return errProvingKeyShape
	}
	constraints := cs.GetNbConstraints()
	internal, secret, public := cs.GetNbVariables()
	if constraints < 1 || constraints > maxSetupElements || internal < 0 ||
		secret < 0 || public < 1 || internal > maxSetupElements ||
		secret > maxSetupElements || public > maxSetupElements {
		return errProvingKeyShape
	}
	wires := uint64(internal) + uint64(secret) + uint64(public)
	privateWires := uint64(internal) + uint64(secret)
	if wires > maxSetupElements {
		return errProvingKeyShape
	}
	cardinality := uint64(1)
	for cardinality < uint64(constraints) {
		cardinality <<= 1
	}

	r := setupShapeReader{raw: raw}
	observedCardinality, err := r.u64()
	if err != nil || observedCardinality != cardinality {
		return errProvingKeyShape
	}
	// The domain header is exactly 8 + 5*32 + 1 bytes. Scalar parsing is
	// fixed-size and does not invoke FFT precomputation or variable allocation.
	var domain [5]fr.Element
	for i := range domain {
		encoded, err := r.take(fr.Bytes)
		if err != nil || domain[i].SetBytesCanonical(encoded) != nil {
			return errProvingKeyShape
		}
	}
	generator, err := fft.Generator(cardinality)
	if err != nil || !domain[1].Equal(&generator) {
		return errProvingKeyShape
	}
	var check fr.Element
	if !check.SetUint64(cardinality).Mul(&check, &domain[0]).IsOne() ||
		!check.Mul(&domain[1], &domain[2]).IsOne() ||
		!check.Mul(&domain[3], &domain[4]).IsOne() {
		return errProvingKeyShape
	}
	precompute, err := r.take(1)
	if err != nil || precompute[0] > 1 {
		return errProvingKeyShape
	}

	// G1 alpha, beta, delta; then A, B, Z and K point vectors.
	for i := 0; i < 3; i++ {
		if err := r.point(48); err != nil {
			return err
		}
	}
	aCount, err := r.points(48, wires)
	if err != nil {
		return err
	}
	bCount, err := r.points(48, wires)
	if err != nil {
		return err
	}
	zCount, err := r.points(48, cardinality-1)
	if err != nil || zCount != cardinality-1 {
		return errProvingKeyShape
	}
	kCount, err := r.points(48, privateWires)
	if err != nil || kCount != privateWires {
		return errProvingKeyShape
	}
	// G2 beta, delta; then B, which has the same point count as G1.B.
	for i := 0; i < 2; i++ {
		if err := r.point(96); err != nil {
			return err
		}
	}
	b2Count, err := r.points(96, wires)
	if err != nil || b2Count != bCount {
		return errProvingKeyShape
	}
	storedWires, err := r.u64()
	if err != nil || storedWires != wires {
		return errProvingKeyShape
	}
	infinityA, err := r.u64()
	if err != nil || infinityA > wires || aCount != wires-infinityA {
		return errProvingKeyShape
	}
	infinityB, err := r.u64()
	if err != nil || infinityB > wires || bCount != wires-infinityB {
		return errProvingKeyShape
	}
	// bool slices have no length prefix: decoder allocates both from nbWires.
	if err := r.booleans(wires, infinityA); err != nil {
		return err
	}
	if err := r.booleans(wires, infinityB); err != nil {
		return err
	}
	commitments, err := r.u32()
	if err != nil || commitments != 0 || r.pos != len(raw) {
		return errProvingKeyShape
	}
	return nil
}
