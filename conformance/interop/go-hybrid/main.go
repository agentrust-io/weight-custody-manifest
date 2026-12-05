// Command go-hybrid is a test-only reader for the public WCM opening corpus.
// It is not a release service: it authenticates envelopes, not sender permission,
// freshness, hardware, or a model's execution. Only public test keys belong here.
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
)

const (
	format           = "wcm/hybrid-envelope-open-v1"
	profile          = "mlkem768-x25519-sha3-256-aes256gcm-v1"
	prefix           = "WCMH\x02"
	privatePrefix    = "WCMK\x02"
	info             = "wcm/sealed-key/mlkem768-x25519-sha3-256-aes256gcm/v1\x00"
	kemCiphertextLen = 1088
	encapsulationLen = kemCiphertextLen + 32
	headerLen        = len(prefix) + encapsulationLen + 12
	descriptorLen    = len(prefix) + 1184 + 32
	maxPayload       = 65536
	maxCorpusBytes   = 8 * 1024 * 1024
	maxCases         = 256
)

var caseID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,127}$`)
var errRefused = errors.New("envelope refused")

type fixture struct {
	id                      string
	aad, envelope, expected []byte
	expectRefusal           bool
}

type corpus struct {
	receiver *receiver
	cases    []fixture
}

type receiver struct {
	kem        *mlkem.DecapsulationKey768
	x          *ecdh.PrivateKey
	descriptor []byte
}

// checkJSON rejects duplicate members before encoding/json can overwrite them.
// Schema checks below additionally require exact (case-sensitive) member names.
func checkJSON(dec *json.Decoder, depth int) error {
	if depth > 8 {
		return errors.New("JSON nesting exceeds corpus limit")
	}
	token, err := dec.Token()
	if err != nil {
		return err
	}
	delim, isDelim := token.(json.Delim)
	if !isDelim {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]bool)
		for dec.More() {
			keyToken, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok || seen[key] {
				return errors.New("duplicate or invalid JSON member")
			}
			seen[key] = true
			if err := checkJSON(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim('}') {
			return errors.New("unclosed JSON object")
		}
	case '[':
		for dec.More() {
			if err := checkJSON(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return errors.New("unclosed JSON array")
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	return nil
}

func object(raw []byte, keys ...string) (map[string]json.RawMessage, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || len(obj) != len(keys) {
		return nil, errors.New("corpus object has missing or unknown members")
	}
	for _, key := range keys {
		if _, ok := obj[key]; !ok {
			return nil, errors.New("corpus member missing or misnamed")
		}
	}
	return obj, nil
}

func stringValue(raw json.RawMessage) (string, error) {
	var value string
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return "", errors.New("string required")
	}
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", errors.New("string required")
	}
	return value, nil
}

func hexValue(raw json.RawMessage, maxBytes int) ([]byte, error) {
	value, err := stringValue(raw)
	if err != nil {
		return nil, err
	}
	if len(value) > maxBytes*2 || len(value)%2 != 0 {
		return nil, errors.New("invalid hex length")
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || hex.EncodeToString(decoded) != value {
		return nil, errors.New("canonical lowercase hex required")
	}
	return decoded, nil
}

func newReceiver(encoded []byte) (*receiver, error) {
	if len(encoded) != len(privatePrefix)+64+32 || !bytes.HasPrefix(encoded, []byte(privatePrefix)) {
		return nil, errors.New("invalid public test receiver encoding")
	}
	kem, err := mlkem.NewDecapsulationKey768(encoded[5:69])
	if err != nil {
		return nil, errors.New("invalid ML-KEM test seed")
	}
	x, err := ecdh.X25519().NewPrivateKey(encoded[69:])
	if err != nil {
		return nil, errors.New("invalid X25519 test key")
	}
	descriptor := make([]byte, 0, descriptorLen)
	descriptor = append(descriptor, prefix...)
	descriptor = append(descriptor, kem.EncapsulationKey().Bytes()...)
	descriptor = append(descriptor, x.PublicKey().Bytes()...)
	return &receiver{kem: kem, x: x, descriptor: descriptor}, nil
}

func parseCorpus(raw []byte) (*corpus, error) {
	if len(raw) > maxCorpusBytes {
		return nil, errors.New("corpus too large")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := checkJSON(decoder, 0); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errors.New("trailing JSON content")
	}
	obj, err := object(raw, "format", "profile", "public_test_receiver_hex", "descriptor_hex", "cases")
	if err != nil {
		return nil, err
	}
	f, err := stringValue(obj["format"])
	if err != nil || f != format {
		return nil, errors.New("unsupported corpus format")
	}
	p, err := stringValue(obj["profile"])
	if err != nil || p != profile {
		return nil, errors.New("unsupported transport profile")
	}
	private, err := hexValue(obj["public_test_receiver_hex"], 101)
	if err != nil {
		return nil, err
	}
	r, err := newReceiver(private)
	if err != nil {
		return nil, err
	}
	descriptor, err := hexValue(obj["descriptor_hex"], descriptorLen)
	if err != nil || !bytes.Equal(descriptor, r.descriptor) {
		return nil, errors.New("public descriptor does not match the test receiver")
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(obj["cases"], &entries); err != nil || len(entries) < 1 || len(entries) > maxCases {
		return nil, errors.New("cases must be a nonempty bounded array")
	}
	c := &corpus{receiver: r}
	ids := make(map[string]bool)
	for _, entry := range entries {
		fields, err := object(entry, "id", "aad_hex", "envelope_hex", "expected_plaintext_hex")
		if err != nil {
			return nil, err
		}
		id, err := stringValue(fields["id"])
		if err != nil || !caseID.MatchString(id) || ids[id] {
			return nil, errors.New("invalid or repeated case id")
		}
		ids[id] = true
		aad, err := hexValue(fields["aad_hex"], maxPayload)
		if err != nil {
			return nil, err
		}
		envelope, err := hexValue(fields["envelope_hex"], headerLen+16+maxPayload)
		if err != nil {
			return nil, err
		}
		ref := bytes.Equal(bytes.TrimSpace(fields["expected_plaintext_hex"]), []byte("null"))
		var expected []byte
		if !ref {
			expected, err = hexValue(fields["expected_plaintext_hex"], maxPayload)
			if err != nil {
				return nil, err
			}
		}
		c.cases = append(c.cases, fixture{id, aad, envelope, expected, ref})
	}
	return c, nil
}

func openEnvelope(r *receiver, envelope, aad []byte) ([]byte, error) {
	if r == nil || len(aad) > maxPayload || len(envelope) < headerLen+16 ||
		len(envelope) > headerLen+16+maxPayload || !bytes.HasPrefix(envelope, []byte(prefix)) {
		return nil, errRefused
	}
	encapsulation := envelope[5 : 5+encapsulationLen]
	sharedM, err := r.kem.Decapsulate(encapsulation[:kemCiphertextLen])
	if err != nil {
		return nil, errRefused
	}
	peer, err := ecdh.X25519().NewPublicKey(encapsulation[kemCiphertextLen:])
	if err != nil {
		return nil, errRefused
	}
	sharedX, err := r.x.ECDH(peer)
	if err != nil {
		return nil, errRefused
	}

	// SP 800-56C one-step SHA3-256: counter || Z || FixedInfo.
	// Preserve the WCM wire order; ML-KEM precedes X25519 in both Z and ct.
	h := sha3.New256()
	for _, part := range [][]byte{{0, 0, 0, 1}, sharedM, sharedX, encapsulation,
		r.descriptor, []byte(info), {0, 0, 1, 0}} {
		_, _ = h.Write(part)
	}
	block, err := aes.NewCipher(h.Sum(nil))
	if err != nil {
		return nil, errRefused
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errRefused
	}
	authenticated := make([]byte, 0, headerLen+len(r.descriptor)+len(aad))
	authenticated = append(authenticated, envelope[:headerLen]...)
	authenticated = append(authenticated, r.descriptor...)
	authenticated = append(authenticated, aad...)
	plaintext, err := aead.Open(nil, envelope[headerLen-12:headerLen], envelope[headerLen:], authenticated)
	if err != nil {
		return nil, errRefused
	}
	return plaintext, nil
}

type verdict struct {
	ID      string `json:"id"`
	Actual  string `json:"actual"`
	Matched bool   `json:"matched"`
}

type summary struct {
	Cases    int  `json:"cases"`
	Accepted int  `json:"accepted"`
	Refused  int  `json:"refused"`
	OK       bool `json:"ok"`
}

func evaluate(c *corpus, out io.Writer) (bool, error) {
	encoder := json.NewEncoder(out)
	total := summary{Cases: len(c.cases), OK: true}
	for _, f := range c.cases {
		plaintext, err := openEnvelope(c.receiver, f.envelope, f.aad)
		v := verdict{ID: f.id, Actual: "refused"}
		if err != nil {
			total.Refused++
			v.Matched = f.expectRefusal && len(plaintext) == 0
		} else {
			total.Accepted++
			v.Actual = "accepted"
			v.Matched = !f.expectRefusal && bytes.Equal(plaintext, f.expected)
		}
		total.OK = total.OK && v.Matched
		// No private bytes, plaintext or decrypted-byte hashes enter the report.
		if err := encoder.Encode(v); err != nil {
			return false, err
		}
	}
	if err := encoder.Encode(total); err != nil {
		return false, err
	}
	return total.OK, nil
}

func readCorpus(path string) (*corpus, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot open corpus file")
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxCorpusBytes+1))
	if err != nil {
		return nil, errors.New("cannot read corpus file")
	}
	return parseCorpus(raw)
}

func run(args []string, out, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "usage: wcm-hybrid-reader CORPUS.json (public synthetic keys only)")
		return 2
	}
	c, err := readCorpus(args[0])
	if err != nil {
		fmt.Fprintln(stderr, "invalid corpus:", err)
		return 2
	}
	ok, err := evaluate(c, out)
	if err != nil {
		fmt.Fprintln(stderr, "cannot write verdicts")
		return 2
	}
	if !ok {
		return 1
	}
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
