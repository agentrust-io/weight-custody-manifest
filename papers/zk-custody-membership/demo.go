package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16"
)

func randomScalar() (*big.Int, error) {
	for {
		x, e := rand.Int(rand.Reader, fr.Modulus())
		if e != nil {
			return nil, e
		}
		if x.Sign() != 0 {
			return x, nil
		}
	}
}
func freshSalts() (*big.Int, *big.Int, error) {
	a, e := randomScalar()
	if e != nil {
		return nil, nil, e
	}
	for {
		b, e := randomScalar()
		if e != nil {
			return nil, nil, e
		}
		if a.Cmp(b) != 0 {
			return a, b, nil
		}
	}
}
func committedStatement(base Statement, descriptor string, rs, cs *big.Int) (Statement, error) {
	d, e := splitDigest(descriptor)
	if e != nil {
		return Statement{}, e
	}
	r, e := NativeHash(TagRelease, d[0], d[1], rs)
	if e != nil {
		return Statement{}, e
	}
	base.ReleaseCommitment = fieldString(r)
	request, e := splitDigest(base.RequestDigest)
	if e != nil {
		return Statement{}, e
	}
	ctx, e := contextDigest(base)
	if e != nil {
		return Statement{}, e
	}
	c, e := NativeHash(TagClaim, d[0], d[1], request[0], request[1], ctx[0], ctx[1], cs)
	if e != nil {
		return Statement{}, e
	}
	base.ClaimCommitment = fieldString(c)
	return base, nil
}

type DemoMetrics struct {
	Format             string  `json:"format"`
	ProofSystem        string  `json:"proof_system"`
	ProgramDigest      string  `json:"program_digest"`
	SetupMilliseconds  int64   `json:"setup_milliseconds"`
	ProveMilliseconds  []int64 `json:"prove_milliseconds"`
	VerifyMilliseconds []int64 `json:"verify_milliseconds"`
	ProofBytes         []int   `json:"proof_bytes"`
	VerifyingKeyBytes  int     `json:"verifying_key_bytes"`
	Constraints        int     `json:"constraints"`
	Cases              int     `json:"accepted_cases"`
	Scope              string  `json:"scope"`
}

func runDemo(dir string) (DemoMetrics, error) {
	metrics := DemoMetrics{Format: "wcm/zk-demo-metrics/v1", ProofSystem: ProofSystem, Scope: "two fresh synthetic membership proofs; single-party setup; not model execution or current permission"}
	if e := os.Mkdir(dir, 0700); e != nil {
		return metrics, e
	}
	publicDir := filepath.Join(dir, "public")
	privateDir := filepath.Join(dir, "private")
	if e := os.Mkdir(publicDir, 0755); e != nil {
		return metrics, e
	}
	if e := os.Mkdir(privateDir, 0700); e != nil {
		return metrics, e
	}
	cs, e := CompileCircuit()
	if e != nil {
		return metrics, e
	}
	program, e := programDigest(cs)
	if e != nil {
		return metrics, e
	}
	metrics.ProgramDigest = program
	metrics.Constraints = cs.GetNbConstraints()
	start := time.Now()
	pk, vk, e := groth16.Setup(cs)
	if e != nil {
		return metrics, e
	}
	metrics.SetupMilliseconds = time.Since(start).Milliseconds()
	pkRaw, e := serialize(pk)
	if e != nil {
		return metrics, e
	}
	vkRaw, e := serialize(vk)
	if e != nil {
		return metrics, e
	}
	metrics.VerifyingKeyBytes = len(vkRaw)
	setupDir := filepath.Join(privateDir, "setup")
	if e = os.Mkdir(setupDir, 0700); e != nil {
		return metrics, e
	}
	setup := SetupRecord{Format: "wcm/zk-setup/experimental-v1", ProgramDigest: program, ProofSystem: ProofSystem, ProvingKeyDigest: digest(pkRaw), VerificationKeyDigest: digest(vkRaw), Provenance: "fresh local single-party experimental setup; not a production ceremony"}
	if e = writeNew(filepath.Join(setupDir, "proving-key.bin"), pkRaw, 0600); e != nil {
		return metrics, e
	}
	if e = writeNew(filepath.Join(setupDir, "verifying-key.bin"), vkRaw, 0600); e != nil {
		return metrics, e
	}
	if e = writeJSON(filepath.Join(setupDir, "setup.json"), setup, 0600); e != nil {
		return metrics, e
	}
	if e = writeNew(filepath.Join(publicDir, "verifying-key.bin"), vkRaw, 0644); e != nil {
		return metrics, e
	}
	var descriptors [4]string
	var leaves [4]*big.Int
	for i := 0; i < 4; i++ {
		descriptors[i] = digest([]byte("WCM public synthetic artifact inventory fixture " + string(rune('A'+i))))
		d, _ := splitDigest(descriptors[i])
		leaves[i], e = NativeHash(TagLeaf, d[0], d[1])
		if e != nil {
			return metrics, e
		}
	}
	left, e := NativeHash(TagNode, leaves[0], leaves[1])
	if e != nil {
		return metrics, e
	}
	right, e := NativeHash(TagNode, leaves[2], leaves[3])
	if e != nil {
		return metrics, e
	}
	root, e := NativeHash(TagNode, left, right)
	if e != nil {
		return metrics, e
	}
	var keys [2]ed25519.PrivateKey
	authorities := make([]Authority, 2)
	roles := []string{"model-owner", "deploying-customer"}
	for i, role := range roles {
		pub, priv, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			return metrics, e
		}
		keys[i] = priv
		authorities[i] = Authority{Role: role, SignerID: "demo-" + role, PublicKeyHex: hex.EncodeToString(pub)}
	}
	challenge := make([]byte, 32)
	if _, e = rand.Read(challenge); e != nil {
		return metrics, e
	}
	base := Statement{Profile: Profile, ProofSystem: ProofSystem, CommitmentProfile: CommitmentProfile, VerifierProgramDigest: program, VerificationKeyDigest: digest(vkRaw), ApprovedSetRoot: fieldString(root), Audience: "demo-recipient", Epoch: "1", PolicyDigest: digest([]byte("synthetic approved-release membership policy v1")), RequestDigest: digest([]byte("synthetic request: demonstrate approved release membership")), Challenge: hex.EncodeToString(challenge)}
	trust := Trust{Format: TrustFormat, VerifierProgramDigest: program, VerificationKeyDigest: digest(vkRaw), ApprovedSetRoot: base.ApprovedSetRoot, PolicyDigest: base.PolicyDigest, Audience: base.Audience, Epoch: base.Epoch, Authorities: authorities}
	if e = trust.Validate(); e != nil {
		return metrics, e
	}
	if e = writeJSON(filepath.Join(publicDir, "trust.json"), trust, 0644); e != nil {
		return metrics, e
	}
	selected := make([]int, 0, 2)
	for len(selected) < 2 {
		n, err := rand.Int(rand.Reader, big.NewInt(4))
		if err != nil {
			return metrics, err
		}
		index := int(n.Int64())
		if len(selected) == 0 || selected[0] != index {
			selected = append(selected, index)
		}
	}
	for i, index := range selected {
		rs, ss, e := freshSalts()
		if e != nil {
			return metrics, e
		}
		statement, e := committedStatement(base, descriptors[index], rs, ss)
		if e != nil {
			return metrics, e
		}
		siblingParent := right
		if index >= 2 {
			siblingParent = left
		}
		witness := PrivateWitness{DescriptorSHA256: descriptors[index], ReleaseSalt: fieldString(rs), ClaimSalt: fieldString(ss), Path: [2]string{fieldString(leaves[index^1]), fieldString(siblingParent)}, Index: [2]string{string(rune('0' + (index & 1))), string(rune('0' + (index >> 1)))}}
		start = time.Now()
		proof, e := proveBytes(cs, pk, statement, witness)
		if e != nil {
			return metrics, e
		}
		metrics.ProveMilliseconds = append(metrics.ProveMilliseconds, time.Since(start).Milliseconds())
		metrics.ProofBytes = append(metrics.ProofBytes, len(proof))
		msg, _ := approvalMessage(statement)
		approvals := make([]Approval, 2)
		for j, a := range authorities {
			approvals[j] = Approval{Role: a.Role, SignerID: a.SignerID, SignatureHex: hex.EncodeToString(ed25519.Sign(keys[j], msg))}
		}
		bundle := Bundle{Format: BundleFormat, Statement: statement, Approvals: approvals, ProofHex: hex.EncodeToString(proof)}
		start = time.Now()
		verdict := verifyBundle(bundle, statement, trust, vkRaw)
		metrics.VerifyMilliseconds = append(metrics.VerifyMilliseconds, time.Since(start).Milliseconds())
		if !verdict.ProofValid {
			return metrics, errDemoVerification
		}
		id := string(rune('1' + i))
		for _, out := range []struct {
			name  string
			value any
			dir   string
			mode  os.FileMode
		}{{"bundle-0" + id + ".json", bundle, publicDir, 0644}, {"expected-0" + id + ".json", statement, publicDir, 0644}, {"witness-0" + id + ".json", witness, privateDir, 0600}, {"verdict-0" + id + ".json", verdict, publicDir, 0644}} {
			if e = writeJSON(filepath.Join(out.dir, out.name), out.value, out.mode); e != nil {
				return metrics, e
			}
		}
		metrics.Cases++
	}
	if e = writeJSON(filepath.Join(dir, "metrics.json"), metrics, 0644); e != nil {
		return metrics, e
	}
	return metrics, nil
}
