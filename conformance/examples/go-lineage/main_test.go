package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAllCorpusOutcomesAndExpectationIndependence(t *testing.T) {
	paths, _ := filepath.Glob("../../vectors/lineage/*.json")
	if len(paths) != 10 {
		t.Fatalf("expected 10 vectors; got %d", len(paths))
	}
	for _, path := range paths {
		data, _ := os.ReadFile(path)
		v, err := parse(data)
		if err != nil {
			t.Fatal(err)
		}
		actual := evaluate(v)
		var expected struct {
			Expect string
			Code   string
		}
		if err := json.Unmarshal(data, &expected); err != nil {
			t.Fatal(err)
		}
		if actual.Verdict != expected.Expect || actual.Code != expected.Code {
			t.Fatalf("%s: %#v", path, actual)
		}
		var object map[string]any
		json.Unmarshal(data, &object)
		object["expect"] = "opposite"
		object["code"] = "WCM-L4-9999"
		object["reject_reason"] = "do not trust me"
		changed, _ := json.Marshal(object)
		vv, err := parse(changed)
		if err != nil || evaluate(vv) != actual {
			t.Fatal("expectation affected evaluator")
		}
	}
}

func TestKnownMutations(t *testing.T) {
	data, _ := os.ReadFile("../../vectors/lineage/accept-two-generation-chain.json")
	baseline, err := parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if evaluate(baseline).Verdict != "accept" {
		t.Fatal("baseline refused")
	}
	tests := []struct {
		name   string
		mutate func(*vector)
		code   string
	}{
		{"missing", func(v *vector) { v.Manifests = v.Manifests[:1] }, "WCM-L4-0001"},
		{"cycle", func(v *vector) { h := v.Leaf; v.Manifests[len(v.Manifests)-1].Parent = &h }, "WCM-L4-0002"},
		{"forbidden", func(v *vector) { s := "none"; v.Manifests[1].Terms.Derivatives = &s }, "WCM-L4-0003"},
		{"environment", func(v *vector) { v.Manifests[0].Terms.Environments = []string{"unapproved"} }, "WCM-L4-0004"},
		{"not logged", func(v *vector) { v.Logged = &[]string{} }, "WCM-L4-0005"},
		{"revoked parent", func(v *vector) { v.Revoked = []string{v.Manifests[1].Hash} }, "WCM-L4-0006"},
		{"revocation precedence", func(v *vector) { v.Logged = &[]string{}; v.Revoked = []string{v.Leaf} }, "WCM-L4-0006"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v, _ := parse(data)
			tc.mutate(&v)
			if got := evaluate(v); got.Code != tc.code {
				t.Fatalf("%#v", got)
			}
		})
	}
}

func TestMalformedAndBoundedInput(t *testing.T) {
	for _, data := range []string{`{"id":"a","id":"b"}`, `{} {}`, `[]`, strings.Repeat("[", 70) + strings.Repeat("]", 70), strings.Repeat(" ", maxInput+1)} {
		if _, err := parse([]byte(data)); err == nil {
			t.Fatal("accepted malformed input")
		}
	}
	data, _ := os.ReadFile("../../vectors/lineage/accept-root-only.json")
	v, _ := parse(data)
	v.Manifests = append(v.Manifests, v.Manifests[0])
	modified, _ := json.Marshal(v)
	if _, err := parse(modified); err == nil {
		t.Fatal("duplicate manifest accepted")
	}
}

func TestMachineReadableResultAndMissingCorpus(t *testing.T) {
	var out bytes.Buffer
	if err := run("../../vectors/lineage", &out); err != nil {
		t.Fatal(err)
	}
	var report struct {
		Results        []result
		Implementation string
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || len(report.Results) != 10 || report.Implementation == "" {
		t.Fatal("bad report")
	}
	if err := run(t.TempDir(), &out); err == nil {
		t.Fatal("empty corpus accepted")
	}
}
