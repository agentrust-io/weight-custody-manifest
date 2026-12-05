package main

import (
	"encoding/binary"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16"
)

// This layout helper examines only a genuine freshly generated key. Mutated
// bytes are passed to the preflight, never to a dependency allocation decoder.
func generatedPKOffsets(t *testing.T, raw []byte) map[string]int {
	t.Helper()
	offsets := map[string]int{"domain": 0, "precompute": 168, "alpha": 169}
	pos := 169 + 3*48
	for _, name := range []string{"a", "b", "z", "k"} {
		offsets[name] = pos
		count := int(binary.BigEndian.Uint32(raw[pos : pos+4]))
		pos += 4 + count*48
	}
	offsets["g2beta"] = pos
	pos += 2 * 96
	offsets["b2"] = pos
	count := int(binary.BigEndian.Uint32(raw[pos : pos+4]))
	pos += 4 + count*96
	offsets["wires"] = pos
	wires := int(binary.BigEndian.Uint64(raw[pos : pos+8]))
	offsets["infinityA"] = pos + 8
	offsets["infinityB"] = pos + 16
	pos += 24
	offsets["boolA"] = pos
	pos += wires
	offsets["boolB"] = pos
	pos += wires
	offsets["commitments"] = pos
	if pos+4 != len(raw) {
		t.Fatal("unexpected generated-key layout")
	}
	return offsets
}

func TestProvingKeyPreflightBounds(t *testing.T) {
	cs, err := CompileCircuit()
	if err != nil {
		t.Fatal(err)
	}
	pk, _, err := groth16.Setup(cs)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := serialize(pk)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateProvingKeyShape(raw, cs); err != nil {
		t.Fatalf("genuine fresh setup refused: %v", err)
	}
	offsets := generatedPKOffsets(t, raw)
	t.Logf("bounded genuine PK: %d bytes, domain %d, wires %d", len(raw),
		binary.BigEndian.Uint64(raw[:8]), binary.BigEndian.Uint64(raw[offsets["wires"]:]))

	cases := []struct {
		name   string
		mutate func([]byte)
	}{
		{"huge-domain", func(b []byte) { binary.BigEndian.PutUint64(b[:8], 1<<32) }},
		{"zero-domain", func(b []byte) { binary.BigEndian.PutUint64(b[:8], 0) }},
		{"wrong-bounded-domain", func(b []byte) { binary.BigEndian.PutUint64(b[:8], binary.BigEndian.Uint64(b[:8])*2) }},
		{"noncanonical-field", func(b []byte) { fr.Modulus().FillBytes(b[8:40]) }},
		{"inconsistent-inverse", func(b []byte) { clear(b[8:40]) }},
		{"wrong-domain-generator", func(b []byte) { clear(b[40:72]) }},
		{"inconsistent-shift", func(b []byte) { clear(b[104:136]) }},
		{"noncanonical-domain-bool", func(b []byte) { b[168] = 2 }},
		{"uncompressed-g1", func(b []byte) { b[offsets["alpha"]] &= 0x1f }},
		{"invalid-g1-marker", func(b []byte) { b[offsets["alpha"]] |= 0xe0 }},
		{"noncanonical-infinity", func(b []byte) { b[offsets["alpha"]] = 0xc0; b[offsets["alpha"]+1] = 1 }},
		{"uncompressed-g2", func(b []byte) { b[offsets["g2beta"]] &= 0x1f }},
		{"huge-wire-count", func(b []byte) { binary.BigEndian.PutUint64(b[offsets["wires"]:], 1<<60) }},
		{"wrong-wire-count", func(b []byte) { binary.BigEndian.PutUint64(b[offsets["wires"]:], 1) }},
		{"huge-infinity-a", func(b []byte) { binary.BigEndian.PutUint64(b[offsets["infinityA"]:], ^uint64(0)) }},
		{"huge-infinity-b", func(b []byte) { binary.BigEndian.PutUint64(b[offsets["infinityB"]:], ^uint64(0)) }},
		{"noncanonical-bool-a", func(b []byte) { b[offsets["boolA"]] = 2 }},
		{"noncanonical-bool-b", func(b []byte) { b[offsets["boolB"]] = 255 }},
		{"inconsistent-infinity-flags", func(b []byte) { b[offsets["boolA"]] ^= 1 }},
		{"unexpected-commitment", func(b []byte) { binary.BigEndian.PutUint32(b[offsets["commitments"]:], 1) }},
		{"huge-commitment-count", func(b []byte) { binary.BigEndian.PutUint32(b[offsets["commitments"]:], ^uint32(0)) }},
	}
	for _, name := range []string{"a", "b", "z", "k", "b2"} {
		position := offsets[name]
		cases = append(cases, struct {
			name   string
			mutate func([]byte)
		}{
			"huge-" + name + "-vector",
			func(b []byte) { binary.BigEndian.PutUint32(b[position:], ^uint32(0)) },
		})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			damaged := append([]byte(nil), raw...)
			tc.mutate(damaged)
			if err := validateProvingKeyShape(damaged, cs); err == nil {
				t.Fatal("unsafe or inconsistent key shape accepted")
			}
		})
	}
	for name, end := range offsets {
		t.Run("truncated-at-"+name, func(t *testing.T) {
			if err := validateProvingKeyShape(raw[:end], cs); err == nil {
				t.Fatal("truncated key accepted")
			}
		})
	}
	t.Run("truncated-last-byte", func(t *testing.T) {
		if err := validateProvingKeyShape(raw[:len(raw)-1], cs); err == nil {
			t.Fatal("truncated key accepted")
		}
	})
	t.Run("trailing-byte", func(t *testing.T) {
		if err := validateProvingKeyShape(append(append([]byte(nil), raw...), 0), cs); err == nil {
			t.Fatal("trailing data accepted")
		}
	})
	t.Run("no-precomputation", func(t *testing.T) {
		ordinary := append([]byte(nil), raw...)
		ordinary[168] = 0
		if err := validateProvingKeyShape(ordinary, cs); err != nil {
			t.Fatal("bounded domain without precomputation refused", err)
		}
	})
	t.Run("missing-compiled-relation", func(t *testing.T) {
		if err := validateProvingKeyShape(raw, nil); err == nil {
			t.Fatal("missing compiled relation accepted")
		}
	})
}
