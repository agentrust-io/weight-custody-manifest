package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func frozen(t testing.TB) []byte {
	t.Helper()
	raw, err := os.ReadFile("../hybrid-seal-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func loaded(t testing.TB) *corpus {
	t.Helper()
	c, err := parseCorpus(frozen(t))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func changed(t *testing.T, change func(map[string]any)) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(frozen(t), &doc); err != nil {
		t.Fatal(err)
	}
	change(doc)
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func first(doc map[string]any) map[string]any {
	return doc["cases"].([]any)[0].(map[string]any)
}

func TestFrozenCorpus(t *testing.T) {
	c := loaded(t)
	if len(c.cases) != 10 {
		t.Fatal("frozen corpus count changed: review expectations")
	}
	accepted, refused := 0, 0
	for _, f := range c.cases {
		t.Run(f.id, func(t *testing.T) {
			got, err := openEnvelope(c.receiver, f.envelope, f.aad)
			if f.expectRefusal {
				refused++
				if err == nil || len(got) != 0 {
					t.Fatal("expected refusal with no plaintext")
				}
			} else {
				accepted++
				if err != nil || !bytes.Equal(got, f.expected) {
					t.Fatal("wrong plaintext or unexpected refusal")
				}
			}
		})
	}
	if accepted != 2 || refused != 8 {
		t.Fatal("unexpected frozen verdict counts")
	}
}

func TestEnvelopeMutationRefusals(t *testing.T) {
	c := loaded(t)
	f := c.cases[0]
	for _, offset := range []int{0, 4, 5, 1092, 1093, 1124, 1125, 1136, 1137, len(f.envelope) - 1} {
		blob := bytes.Clone(f.envelope)
		blob[offset] ^= 1
		got, err := openEnvelope(c.receiver, blob, f.aad)
		if err == nil || len(got) != 0 {
			t.Fatalf("mutation at %d was not refused", offset)
		}
	}
	for size := 0; size < len(f.envelope); size++ {
		got, err := openEnvelope(c.receiver, f.envelope[:size], f.aad)
		if err == nil || len(got) != 0 {
			t.Fatalf("truncation to %d was not refused", size)
		}
	}
	for name, blob := range map[string][]byte{
		"oversized": make([]byte, headerLen+16+maxPayload+1),
		"appended":  append(bytes.Clone(f.envelope), 0),
	} {
		t.Run(name, func(t *testing.T) {
			got, err := openEnvelope(c.receiver, blob, f.aad)
			if err == nil || len(got) != 0 {
				t.Fatal("expected refusal")
			}
		})
	}
	for _, aad := range [][]byte{nil, append(bytes.Clone(f.aad), 0), make([]byte, maxPayload+1)} {
		if got, err := openEnvelope(c.receiver, f.envelope, aad); err == nil || len(got) != 0 {
			t.Fatal("changed context was not refused")
		}
	}
	if got, err := openEnvelope(nil, f.envelope, f.aad); err == nil || len(got) != 0 {
		t.Fatal("nil receiver")
	}
	altered := *c.receiver
	altered.descriptor = bytes.Clone(altered.descriptor)
	altered.descriptor[10] ^= 1
	if got, err := openEnvelope(&altered, f.envelope, f.aad); err == nil || len(got) != 0 {
		t.Fatal("changed descriptor was not refused")
	}
}

func TestMalformedCorpus(t *testing.T) {
	mutations := map[string]func(map[string]any){
		"wrong-format":     func(d map[string]any) { d["format"] = "unknown" },
		"wrong-profile":    func(d map[string]any) { d["profile"] = "X25519" },
		"unknown-member":   func(d map[string]any) { d["extra"] = true },
		"casefold-member":  func(d map[string]any) { d["Format"] = d["format"]; delete(d, "format") },
		"missing-member":   func(d map[string]any) { delete(d, "descriptor_hex") },
		"null-format":      func(d map[string]any) { d["format"] = nil },
		"numeric-profile":  func(d map[string]any) { d["profile"] = 1 },
		"invalid-receiver": func(d map[string]any) { d["public_test_receiver_hex"] = "00" },
		"receiver-version": func(d map[string]any) {
			d["public_test_receiver_hex"] = "00" + d["public_test_receiver_hex"].(string)[2:]
		},
		"upper-descriptor":    func(d map[string]any) { d["descriptor_hex"] = strings.ToUpper(d["descriptor_hex"].(string)) },
		"wrong-descriptor":    func(d map[string]any) { d["descriptor_hex"] = "00" + d["descriptor_hex"].(string)[2:] },
		"null-cases":          func(d map[string]any) { d["cases"] = nil },
		"empty-cases":         func(d map[string]any) { d["cases"] = []any{} },
		"too-many-cases":      func(d map[string]any) { d["cases"] = make([]any, maxCases+1) },
		"object-cases":        func(d map[string]any) { d["cases"] = map[string]any{} },
		"repeated-id":         func(d map[string]any) { d["cases"] = append(d["cases"].([]any), first(d)) },
		"empty-id":            func(d map[string]any) { first(d)["id"] = "" },
		"whitespace-id":       func(d map[string]any) { first(d)["id"] = " binary-share" },
		"wrong-id-type":       func(d map[string]any) { first(d)["id"] = 9 },
		"unknown-case-field":  func(d map[string]any) { first(d)["extra"] = 0 },
		"missing-expectation": func(d map[string]any) { delete(first(d), "expected_plaintext_hex") },
		"null-envelope":       func(d map[string]any) { first(d)["envelope_hex"] = nil },
		"odd-hex":             func(d map[string]any) { first(d)["aad_hex"] = "0" },
		"invalid-hex":         func(d map[string]any) { first(d)["aad_hex"] = "gg" },
		"oversized-aad":       func(d map[string]any) { first(d)["aad_hex"] = strings.Repeat("00", maxPayload+1) },
		"oversized-envelope":  func(d map[string]any) { first(d)["envelope_hex"] = strings.Repeat("00", headerLen+16+maxPayload+1) },
		"oversized-expected":  func(d map[string]any) { first(d)["expected_plaintext_hex"] = strings.Repeat("00", maxPayload+1) },
		"numeric-expected":    func(d map[string]any) { first(d)["expected_plaintext_hex"] = 1 },
	}
	for name, mutation := range mutations {
		t.Run(name, func(t *testing.T) {
			if _, err := parseCorpus(changed(t, mutation)); err == nil {
				t.Fatal("malformed corpus accepted")
			}
		})
	}
	valid := frozen(t)
	malformed := map[string][]byte{
		"non-object": []byte(`[]`), "null": []byte(`null`), "incomplete": []byte(`{"format":`),
		"duplicate-top":    bytes.Replace(valid, []byte(`"format":`), []byte(`"format":"x","format":`), 1),
		"duplicate-case":   bytes.Replace(valid, []byte(`"id":`), []byte(`"id":"x","id":`), 1),
		"trailing":         append(bytes.Clone(valid), []byte(` {}`)...),
		"trailing-garbage": append(bytes.Clone(valid), 'x'),
		"deep":             []byte(strings.Repeat("[", 10) + strings.Repeat("]", 10)),
		"oversized":        make([]byte, maxCorpusBytes+1),
	}
	for name, data := range malformed {
		t.Run(name, func(t *testing.T) {
			if _, err := parseCorpus(data); err == nil {
				t.Fatal("malformed corpus accepted")
			}
		})
	}
}

func tempCorpus(t *testing.T, raw []byte) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "corpus.json")
	if err := os.WriteFile(name, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return name
}

func TestCLIReportsVerdictsWithoutPlaintext(t *testing.T) {
	var out, diagnostic bytes.Buffer
	if code := run([]string{tempCorpus(t, frozen(t))}, &out, &diagnostic); code != 0 {
		t.Fatalf("code %d: %s", code, diagnostic.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 11 {
		t.Fatal("expected ten verdicts and a summary")
	}
	for _, line := range lines[:10] {
		var v map[string]any
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			t.Fatal(err)
		}
		if len(v) != 3 || v["matched"] != true || v["id"] == nil || v["actual"] == nil {
			t.Fatal("unexpected verdict shape")
		}
	}
	var total summary
	if err := json.Unmarshal([]byte(lines[10]), &total); err != nil {
		t.Fatal(err)
	}
	if total.Cases != 10 || total.Accepted != 2 || total.Refused != 8 || !total.OK {
		t.Fatal("wrong summary")
	}
	if diagnostic.Len() != 0 || strings.Contains(out.String(), "plaintext") || strings.Contains(out.String(), "private") {
		t.Fatal("unexpected disclosure")
	}
}

func TestCLIWrongExpectationsFailWithoutPlaintext(t *testing.T) {
	for _, value := range []any{nil, "00"} {
		raw := changed(t, func(d map[string]any) { first(d)["expected_plaintext_hex"] = value })
		var out, diagnostic bytes.Buffer
		if code := run([]string{tempCorpus(t, raw)}, &out, &diagnostic); code != 1 {
			t.Fatalf("code %d", code)
		}
		if !strings.Contains(out.String(), `"matched":false`) {
			t.Fatal("failure not reported")
		}
		if strings.Contains(out.String(), "0001020304050607") {
			t.Fatal("plaintext disclosed")
		}
	}
	raw := changed(t, func(d map[string]any) { d["cases"].([]any)[2].(map[string]any)["expected_plaintext_hex"] = "" })
	var out, diagnostic bytes.Buffer
	if code := run([]string{tempCorpus(t, raw)}, &out, &diagnostic); code != 1 {
		t.Fatalf("false acceptance expectation: %d", code)
	}
}

func TestCLIInputErrorsHaveNoVerdicts(t *testing.T) {
	for _, args := range [][]string{nil, {"a", "b"}, {filepath.Join(t.TempDir(), "missing")}, {tempCorpus(t, []byte(`{"broken":true}`))}, {tempCorpus(t, make([]byte, maxCorpusBytes+1))}} {
		var out, diagnostic bytes.Buffer
		if code := run(args, &out, &diagnostic); code != 2 || out.Len() != 0 || diagnostic.Len() == 0 {
			t.Fatal("expected input error with no verdict")
		}
	}
}

type badWriter struct{}

func (badWriter) Write([]byte) (int, error) { return 0, errors.New("test write failure") }
func TestOutputFailureIsNonzero(t *testing.T) {
	var diagnostic bytes.Buffer
	if code := run([]string{tempCorpus(t, frozen(t))}, badWriter{}, &diagnostic); code != 2 {
		t.Fatal(code)
	}
}

func FuzzCorpus(f *testing.F) {
	f.Add(frozen(f))
	f.Add([]byte(`[]`))
	f.Add([]byte(`{"id":"x","id":"y"}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		c, err := parseCorpus(raw)
		if err != nil {
			return
		}
		for _, fixture := range c.cases {
			plaintext, err := openEnvelope(c.receiver, fixture.envelope, fixture.aad)
			if err != nil && len(plaintext) != 0 {
				t.Fatal("plaintext on refusal")
			}
		}
	})
}
