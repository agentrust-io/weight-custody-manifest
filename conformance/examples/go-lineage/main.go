// SPDX-License-Identifier: Apache-2.0
// Independent structural L4 reader. This is not signature or log verification.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
)

const maxInput = 4 << 20

var hashPattern = regexp.MustCompile(`^(sha256|shake256):[0-9a-f]{64}$`)
var rank = map[string]int{"none": 0, "fine-tune-only": 1, "unrestricted": 2}

type terms struct {
	Derivatives  *string  `json:"derivatives"`
	Environments []string `json:"permitted_environments"`
}
type manifest struct {
	Hash   string  `json:"weights_hash"`
	Parent *string `json:"derived_from"`
	Terms  *terms  `json:"release_terms"`
}
type vector struct {
	ID        string     `json:"id"`
	Level     string     `json:"level"`
	Kind      string     `json:"kind"`
	Leaf      string     `json:"leaf"`
	Manifests []manifest `json:"manifests"`
	Logged    *[]string  `json:"logged"`
	Revoked   []string   `json:"revoked"`
	// expect, code and reject_reason intentionally do not enter the evaluator.
}
type result struct {
	ID      string `json:"id"`
	Verdict string `json:"verdict"`
	Code    string `json:"code,omitempty"`
}

func uniqueJSON(dec *json.Decoder, depth int) error {
	if depth > 64 {
		return errors.New("JSON nesting exceeds 64")
	}
	token, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	if delim != '{' && delim != '[' {
		return errors.New("unexpected closing delimiter")
	}
	keys := map[string]bool{}
	for dec.More() {
		if delim == '{' {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok || keys[name] {
				return errors.New("duplicate or invalid member")
			}
			keys[name] = true
		}
		if err := uniqueJSON(dec, depth+1); err != nil {
			return err
		}
	}
	_, err = dec.Token()
	return err
}

func parse(data []byte) (vector, error) {
	var v vector
	if len(data) > maxInput {
		return v, errors.New("vector exceeds 4 MiB")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := uniqueJSON(dec, 0); err != nil {
		return v, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return v, errors.New("trailing JSON data")
	}
	if err := json.Unmarshal(data, &v); err != nil {
		return v, err
	}
	if v.ID == "" || v.Level != "L4" || v.Kind != "lineage" || !hashPattern.MatchString(v.Leaf) || len(v.Manifests) == 0 || len(v.Manifests) > 4096 {
		return v, errors.New("invalid structural L4 input")
	}
	seen := map[string]bool{}
	for _, m := range v.Manifests {
		if !hashPattern.MatchString(m.Hash) || seen[m.Hash] || m.Terms == nil || len(m.Terms.Environments) == 0 {
			return v, errors.New("invalid or duplicate manifest")
		}
		seen[m.Hash] = true
		if m.Parent != nil && !hashPattern.MatchString(*m.Parent) {
			return v, errors.New("invalid parent")
		}
		if m.Terms.Derivatives != nil {
			if _, ok := rank[*m.Terms.Derivatives]; !ok {
				return v, errors.New("invalid derivative policy")
			}
		}
		for _, env := range m.Terms.Environments {
			if env == "" {
				return v, errors.New("empty environment")
			}
		}
	}
	checkHashes := append([]string{}, v.Revoked...)
	if v.Logged != nil {
		checkHashes = append(checkHashes, (*v.Logged)...)
	}
	for _, h := range checkHashes {
		if !hashPattern.MatchString(h) {
			return v, errors.New("invalid log/revocation hash")
		}
	}
	return v, nil
}

func set(items []string) map[string]bool {
	out := map[string]bool{}
	for _, item := range items {
		out[item] = true
	}
	return out
}

func evaluate(v vector) result {
	manifests := map[string]manifest{}
	for _, m := range v.Manifests {
		manifests[m.Hash] = m
	}
	violations := map[int]bool{}
	seen := map[string]bool{}
	chain := []string{}
	current := v.Leaf
	for {
		if seen[current] {
			violations[2] = true
			break
		}
		m, ok := manifests[current]
		if !ok {
			violations[1] = true
			break
		}
		seen[current] = true
		chain = append(chain, current)
		if m.Parent == nil {
			break
		}
		parent, ok := manifests[*m.Parent]
		if !ok {
			violations[1] = true
			break
		}
		pd, cd := parent.Terms.Derivatives, m.Terms.Derivatives
		if pd != nil && *pd == "none" {
			violations[3] = true
		}
		if pd != nil && *pd != "none" && cd != nil && rank[*cd] > rank[*pd] {
			violations[4] = true
		}
		allowed := set(parent.Terms.Environments)
		for _, env := range m.Terms.Environments {
			if !allowed[env] {
				violations[4] = true
			}
		}
		current = *m.Parent
	}
	revoked := set(v.Revoked)
	logged := map[string]bool{}
	if v.Logged != nil {
		logged = set(*v.Logged)
	}
	for _, h := range chain {
		if revoked[h] {
			violations[6] = true
		}
		if v.Logged != nil && !logged[h] {
			violations[5] = true
		}
	}
	// Corpus precedence: cycle, unresolved, forbidden, widened, revoked, unlogged.
	for _, code := range []int{2, 1, 3, 4, 6, 5} {
		if violations[code] {
			return result{v.ID, "reject", fmt.Sprintf("WCM-L4-%04d", code)}
		}
	}
	return result{ID: v.ID, Verdict: "accept"}
}

func run(directory string, out io.Writer) error {
	paths, err := filepath.Glob(filepath.Join(directory, "*.json"))
	if err != nil || len(paths) == 0 {
		return errors.New("no vector files found")
	}
	sort.Strings(paths)
	results := []result{}
	ids := map[string]bool{}
	for _, path := range paths {
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		data, readErr := io.ReadAll(io.LimitReader(file, maxInput+1))
		closeErr := file.Close()
		if readErr != nil {
			return readErr
		}
		if closeErr != nil {
			return closeErr
		}
		v, err := parse(data)
		if err != nil {
			return fmt.Errorf("%s: %w", filepath.Base(path), err)
		}
		if ids[v.ID] {
			return errors.New("duplicate vector ID")
		}
		ids[v.ID] = true
		results = append(results, evaluate(v))
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		Implementation string   `json:"implementation"`
		Results        []result `json:"results"`
	}{"wcm-independent-go-lineage/v1", results})
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: go-lineage PATH_TO_L4_VECTOR_DIRECTORY")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
