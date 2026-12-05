// CPU-only optional research command. No network, runtime key release or model execution.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/consensys/gnark/logger"
)

var errDemoVerification = errors.New("fresh demonstration proof did not verify")

func emit(out io.Writer, v any) int {
	if e := json.NewEncoder(out).Encode(v); e != nil {
		return 2
	}
	return 0
}
func run(args []string, out, errOut io.Writer) (code int) {
	logger.Disable()
	defer func() {
		if recover() != nil {
			fmt.Fprintln(errOut, "proof operation failed")
			code = 2
		}
	}()
	if len(args) == 0 {
		fmt.Fprintln(errOut, "usage: wcm-custody-proof setup|prove|verify|demo [options]")
		return 2
	}
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(errOut)
	switch args[0] {
	case "setup", "demo":
		dir := flags.String("out", "", "new output directory")
		if flags.Parse(args[1:]) != nil || *dir == "" || flags.NArg() != 0 {
			return 2
		}
		if args[0] == "setup" {
			r, e := setupLocal(*dir)
			if e != nil {
				fmt.Fprintln(errOut, "setup failed:", e)
				return 2
			}
			return emit(out, r)
		}
		r, e := runDemo(*dir)
		if e != nil {
			fmt.Fprintln(errOut, "demo failed:", e)
			return 2
		}
		return emit(out, r)
	case "prove":
		dir := flags.String("setup", "", "local setup directory")
		s := flags.String("statement", "", "approved statement")
		w := flags.String("witness", "", "private witness file")
		o := flags.String("out", "", "new binary proof file")
		if flags.Parse(args[1:]) != nil || *dir == "" || *s == "" || *w == "" || *o == "" || flags.NArg() != 0 {
			return 2
		}
		var statement Statement
		var witness PrivateWitness
		for _, input := range []struct {
			path   string
			target any
		}{{*s, &statement}, {*w, &witness}} {
			b, e := readBounded(input.path, MaxDocument)
			if e != nil || decodeCanonical(b, input.target) != nil {
				fmt.Fprintln(errOut, "invalid bounded proving input")
				return 2
			}
		}
		raw, e := proveFromSetup(*dir, statement, witness)
		if e != nil {
			fmt.Fprintln(errOut, "proof generation refused")
			return 1
		}
		if e = writeNew(*o, raw, 0600); e != nil {
			fmt.Fprintln(errOut, "cannot create proof output")
			return 2
		}
		return emit(out, map[string]any{"status": "proof-generated", "proof_bytes": len(raw), "proof_sha256": digest(raw)})
	case "verify":
		b := flags.String("bundle", "", "public bundle")
		s := flags.String("expected", "", "independently trusted expected statement")
		t := flags.String("trust", "", "independently supplied trust anchors")
		v := flags.String("vk", "", "pinned local verifying key")
		if flags.Parse(args[1:]) != nil || *b == "" || *s == "" || *t == "" || *v == "" || flags.NArg() != 0 {
			return 2
		}
		verdict, e := verifyFiles(*b, *s, *t, *v)
		if e != nil {
			_ = emit(out, verdict)
			return 2
		}
		if emit(out, verdict) != 0 {
			return 2
		}
		if !verdict.ProofValid {
			return 1
		}
		return 0
	default:
		fmt.Fprintln(errOut, "unknown command")
		return 2
	}
}
func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
