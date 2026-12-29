package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func iPtr(v int) *int { return &v }

const testPolicyYAML = `
risk_levels: [critical, high, medium, low, safe]
default:
  risk: medium
  reason: "unknown default"
  replacement: "review"
aliases:
  SHA1: SHA-1
  SHA256: SHA-256
  TRIPLEDES: 3DES
  DESEDE: 3DES
  TDES: 3DES
  ECDHE: ECDH
  DHE: DH
  ED25519: Ed25519
  MLKEM: ML-KEM
rules:
  - name: password-hash
    match:
      algorithm: [MD5, SHA-1]
      location_regex: '(?i)(^|[/\\._-])(password|passwd|pwd|auth|login)($|[/\\._:-])'
    risk: high
    reason: "password hashing ke liye unsafe"
    replacement: "Password hashing ke liye Argon2id ya bcrypt use karo, sirf SHA-256 nahi"
  - name: des
    match: { algorithm: [DES] }
    risk: critical
    reason: "DES weak hai"
    replacement: "AES-256-GCM"
  - name: rsa-short
    match: { algorithm: [RSA], key_size_lt: 2048 }
    risk: critical
    reason: "RSA key 2048 bits se chhoti hai"
    replacement: "Abhi RSA-3072; aage ML-KEM / ML-DSA"
  - name: weak-hash
    match: { algorithm: [MD5, SHA-1] }
    risk: high
    reason: "collision attacks"
    replacement: "SHA-256 ya SHA-3"
  - name: 3des
    match: { algorithm: [3DES] }
    risk: high
    reason: "Sweet32"
    replacement: "AES-256-GCM"
  - name: old-tls
    match: { algorithm: [TLSv1.0, TLSv1.1] }
    risk: high
    reason: "deprecated TLS"
    replacement: "TLS 1.3"
  - name: rsa-ok
    match: { algorithm: [RSA], key_size_gte: 2048 }
    risk: medium
    reason: "quantum vulnerable"
    replacement: "ML-KEM / ML-DSA"
  - name: rsa-null
    match: { algorithm: [RSA], key_size_null: true }
    risk: medium
    reason: "quantum vulnerable unknown size"
    replacement: "ML-KEM / ML-DSA"
  - name: ecc-kex
    match: { algorithm: [ECDSA, ECDH, DH, Ed25519] }
    risk: medium
    reason: "quantum vulnerable"
    replacement: "ML-KEM / ML-DSA"
  - name: aes-short
    match: { algorithm: [AES], key_size_lt: 256 }
    risk: low
    reason: "lower quantum margin"
    replacement: "AES-256"
  - name: aes-null
    match: { algorithm: [AES], key_size_null: true }
    risk: low
    reason: "unknown AES size"
    replacement: "AES-256"
  - name: safe-aes
    match: { algorithm: [AES], key_size_gte: 256 }
    risk: safe
    reason: "safe"
    replacement: "Koi change nahi"
  - name: safe-other
    match: { algorithm: [SHA-256, SHA-384, SHA-512, CHACHA20, ML-KEM, ML-DSA, TLSv1.2, TLSv1.3] }
    risk: safe
    reason: "safe"
    replacement: "Koi change nahi"
`

func TestScoreTable(t *testing.T) {
	policy, err := ParsePolicy([]byte(testPolicyYAML))
	if err != nil {
		t.Fatalf("ParsePolicy failed: %v", err)
	}

	cases := []struct {
		name     string
		alg      string
		keySize  *int
		location string
		wantRisk string
	}{
		{"RSA 1024", "RSA", iPtr(1024), "srv:443", "critical"},
		{"RSA 2048", "RSA", iPtr(2048), "srv:443", "medium"},
		{"RSA 4096", "RSA", iPtr(4096), "srv:443", "medium"},
		{"RSA null", "RSA", nil, "bin/app", "medium"},
		{"DES", "DES", iPtr(56), "srv:443", "critical"},
		{"MD5", "MD5", nil, "utils/hash.py:12", "high"},
		{"SHA-1", "SHA-1", nil, "utils/hash.py:20", "high"},
		{"3DES", "3DES", iPtr(168), "srv:443", "high"},
		{"TLSv1.0", "TLSv1.0", nil, "srv:443", "high"},
		{"TLSv1.1", "TLSv1.1", nil, "srv:443", "high"},
		{"ECDSA", "ECDSA", iPtr(256), "srv:443", "medium"},
		{"ECDH", "ECDH", iPtr(256), "srv:443", "medium"},
		{"AES 128", "AES", iPtr(128), "srv:443", "low"},
		{"AES null", "AES", nil, "bin/app", "low"},
		{"AES 256", "AES", iPtr(256), "srv:443", "safe"},
		{"SHA-256", "SHA-256", nil, "utils/hash.py:30", "safe"},
		{"ML-KEM", "ML-KEM", nil, "srv:443", "safe"},
		{"unknown", "MYSTERY-CIPHER", nil, "app.c:9", "medium"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := policy.Score(InputFinding{
				Source:     "tls",
				Algorithm:  tc.alg,
				KeySize:    tc.keySize,
				Location:   tc.location,
				Confidence: "high",
			})
			if got.Risk != tc.wantRisk {
				t.Errorf("%s: got risk %q, want %q (reason=%q)", tc.name, got.Risk, tc.wantRisk, got.Reason)
			}
		})
	}
}

func TestAliasesMatchCanonical(t *testing.T) {
	policy, err := ParsePolicy([]byte(testPolicyYAML))
	if err != nil {
		t.Fatalf("ParsePolicy failed: %v", err)
	}

	base := policy.Score(InputFinding{Algorithm: "SHA-1", Location: "x.py:1"})
	for _, variant := range []string{"SHA1", "sha-1", "sha_1", " sha1 "} {
		got := policy.Score(InputFinding{Algorithm: variant, Location: "x.py:1"})
		if got.Risk != base.Risk || got.Replacement != base.Replacement {
			t.Errorf("alias %q scored (%s, %s), want (%s, %s)", variant, got.Risk, got.Replacement, base.Risk, base.Replacement)
		}
	}
}

func TestPasswordRuleTakesPriority(t *testing.T) {
	policy, err := LoadPolicy(filepath.Join("..", "..", "policy.yaml"))
	if err != nil {
		t.Fatalf("LoadPolicy failed: %v", err)
	}

	positive := []string{
		"auth/login.py:10",
		"auth/handler.py:5",
		"login.py:12",
		"user_password.py:42",
		"src/auth/hash.py:8",
		"api/passwd.py:3",
		"pkg/pwd_store.py:7",
	}
	for _, loc := range positive {
		got := policy.Score(InputFinding{
			Source:     "ast",
			Algorithm:  "SHA-1",
			Location:   loc,
			Confidence: "high",
		})
		if got.Risk != "high" {
			t.Errorf("positive %q: expected risk high, got %q", loc, got.Risk)
		}
		if !strings.Contains(got.Replacement, "Argon2id") || !strings.Contains(got.Replacement, "bcrypt") {
			t.Errorf("positive %q: expected Argon2id/bcrypt replacement, got %q", loc, got.Replacement)
		}
	}

	negative := []string{
		"authors.py:10",
		"src/authors/bio.py:4",
		"authority/util.py:12",
		"oauth2/token.py:8",
		"utils/checksum.py:42",
		"catalogin.py:3",
	}
	for _, loc := range negative {
		got := policy.Score(InputFinding{
			Source:     "ast",
			Algorithm:  "SHA-1",
			Location:   loc,
			Confidence: "high",
		})
		if got.Risk != "high" {
			t.Errorf("negative %q: expected risk high (generic weak hash), got %q", loc, got.Risk)
		}
		if strings.Contains(got.Replacement, "Argon2id") || strings.Contains(got.Replacement, "bcrypt") {
			t.Errorf("negative %q: should NOT trigger password rule, got %q", loc, got.Replacement)
		}
	}
}

// TestPolicyChangeChangesResultWithoutCodeChange proves that scoring behavior
// changes purely from editing policy.yaml with zero Go code changes.
func TestPolicyChangeChangesResultWithoutCodeChange(t *testing.T) {
	tmp := t.TempDir()
	p2048 := filepath.Join(tmp, "policy_2048.yaml")
	p3072 := filepath.Join(tmp, "policy_3072.yaml")

	yaml3072 := strings.ReplaceAll(testPolicyYAML, "2048", "3072")
	if err := os.WriteFile(p2048, []byte(testPolicyYAML), 0o644); err != nil {
		t.Fatalf("write p2048: %v", err)
	}
	if err := os.WriteFile(p3072, []byte(yaml3072), 0o644); err != nil {
		t.Fatalf("write p3072: %v", err)
	}

	pol2048, err := LoadPolicy(p2048)
	if err != nil {
		t.Fatalf("LoadPolicy p2048: %v", err)
	}
	pol3072, err := LoadPolicy(p3072)
	if err != nil {
		t.Fatalf("LoadPolicy p3072: %v", err)
	}

	f := InputFinding{Source: "tls", Algorithm: "RSA", KeySize: iPtr(2048), Location: "api:443"}
	r1 := pol2048.Score(f)
	r2 := pol3072.Score(f)

	if r1.Risk != "medium" {
		t.Fatalf("with 2048 threshold expected medium, got %q", r1.Risk)
	}
	if r2.Risk != "critical" {
		t.Fatalf("with 3072 threshold expected critical, got %q", r2.Risk)
	}
}

func TestPolicyValidationErrors(t *testing.T) {
	if _, err := LoadPolicy(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Error("expected error for missing policy file")
	}

	badRisk := `
risk_levels: [critical, safe]
default: { risk: safe, reason: "ok", replacement: "none" }
rules:
  - name: bad
    match: { algorithm: [DES] }
    risk: catastrophic
    reason: "oops"
    replacement: "fix"
`
	if _, err := ParsePolicy([]byte(badRisk)); err == nil {
		t.Error("expected error for unknown risk level")
	}

	badRegex := `
risk_levels: [critical, safe]
default: { risk: safe, reason: "ok", replacement: "none" }
rules:
  - name: badre
    match: { algorithm: [MD5], location_regex: "[unclosed" }
    risk: critical
    reason: "oops"
    replacement: "fix"
`
	if _, err := ParsePolicy([]byte(badRegex)); err == nil {
		t.Error("expected error for invalid regex")
	}

	badYAML := "risk_levels: [critical\n  broken: ::"
	if _, err := ParsePolicy([]byte(badYAML)); err == nil {
		t.Error("expected error for malformed YAML")
	}

	unquotedNull := `
risk_levels: [critical, safe]
default: { risk: safe, reason: "ok", replacement: "none" }
rules:
  - name: broken-null
    match: { algorithm: [NULL] }
    risk: critical
    reason: "null cipher"
    replacement: "AES-256-GCM"
`
	if _, err := ParsePolicy([]byte(unquotedNull)); err == nil {
		t.Error("expected error for unquoted YAML [NULL] algorithm entry")
	}

	emptyAlgList := `
risk_levels: [critical, safe]
default: { risk: safe, reason: "ok", replacement: "none" }
rules:
  - name: empty-list
    match: { algorithm: [] }
    risk: critical
    reason: "oops"
    replacement: "fix"
`
	if _, err := ParsePolicy([]byte(emptyAlgList)); err == nil {
		t.Error("expected error for empty algorithm list")
	}

	emptyAlgItem := `
risk_levels: [critical, safe]
default: { risk: safe, reason: "ok", replacement: "none" }
rules:
  - name: empty-item
    match: { algorithm: [""] }
    risk: critical
    reason: "oops"
    replacement: "fix"
`
	if _, err := ParsePolicy([]byte(emptyAlgItem)); err == nil {
		t.Error("expected error for empty string algorithm entry")
	}

	noMatch := `
risk_levels: [critical, safe]
default: { risk: safe, reason: "ok", replacement: "none" }
rules:
  - name: catch-all
    match: {}
    risk: critical
    reason: "oops"
    replacement: "fix"
`
	if _, err := ParsePolicy([]byte(noMatch)); err == nil {
		t.Error("expected error for rule with no effective match condition")
	}
}

func TestRealPolicyAgainstSampleFindings(t *testing.T) {
	policyPath := filepath.Join("..", "..", "policy.yaml")
	samplePath := filepath.Join("..", "..", "testdata", "sample_findings.json")

	policy, err := LoadPolicy(policyPath)
	if err != nil {
		t.Fatalf("LoadPolicy(%q) failed: %v", policyPath, err)
	}

	raw, err := os.ReadFile(samplePath)
	if err != nil {
		t.Fatalf("ReadFile(%q) failed: %v", samplePath, err)
	}

	var inputs []InputFinding
	if err := json.Unmarshal(raw, &inputs); err != nil {
		t.Fatalf("json.Unmarshal failed: %v", err)
	}

	scored := policy.ScoreAll(inputs)
	byID := make(map[string]ScoredFinding, len(scored))
	for _, s := range scored {
		byID[s.ID] = s
	}

	want := map[string]string{
		"F-001": "high",     // SHA-1 in auth/login.py:10 (password rule)
		"F-002": "high",     // MD5
		"F-003": "critical", // DES
		"F-004": "critical", // RSA 1024
		"F-005": "high",     // TLSv1.0
		"F-006": "medium",   // ECDH
		"F-007": "low",      // AES 128
		"F-008": "safe",     // AES 256
		"F-009": "safe",     // ML-KEM
		"F-010": "high",     // SHA1 alias -> SHA-1
		"F-011": "safe",     // TLSv1.3
	}

	for id, wantRisk := range want {
		got, ok := byID[id]
		if !ok {
			t.Errorf("missing finding %s in scored output", id)
			continue
		}
		if got.Risk != wantRisk {
			t.Errorf("%s (%s): got risk %q, want %q (reason=%q)", id, got.Algorithm, got.Risk, wantRisk, got.Reason)
		}
	}

	if got := byID["F-001"]; !strings.Contains(got.Replacement, "Argon2id") || !strings.Contains(got.Replacement, "bcrypt") {
		t.Errorf("F-001 expected Argon2id/bcrypt replacement, got %q", got.Replacement)
	}
}

func TestExistingIDRiskAndExtraFields(t *testing.T) {
	policy, err := ParsePolicy([]byte(testPolicyYAML))
	if err != nil {
		t.Fatalf("ParsePolicy failed: %v", err)
	}

	raw := `[{
		"id": "F-042",
		"source": "binary",
		"algorithm": "DES",
		"key_size": 56,
		"location": "testbed/app",
		"service": "payment",
		"confidence": "high",
		"risk": "low",
		"extra_unknown_field": 123
	}]`

	var inputs []InputFinding
	if err := json.Unmarshal([]byte(raw), &inputs); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	scored := policy.ScoreAll(inputs)
	if len(scored) != 1 || scored[0].ID != "F-042" || scored[0].Risk != "critical" {
		t.Fatalf("unexpected scored output: %+v", scored)
	}
}

func TestParseArgsBothOrders(t *testing.T) {
	in, pol, out, err := parseArgs([]string{"findings.json", "--policy", "p.yaml", "-o", "s.json"})
	if err != nil || in != "findings.json" || pol != "p.yaml" || out != "s.json" {
		t.Fatalf("positional-first failed: in=%q pol=%q out=%q err=%v", in, pol, out, err)
	}

	in, pol, out, err = parseArgs([]string{"--policy=p2.yaml", "-o=s2.json", "f2.json"})
	if err != nil || in != "f2.json" || pol != "p2.yaml" || out != "s2.json" {
		t.Fatalf("flags-first failed: in=%q pol=%q out=%q err=%v", in, pol, out, err)
	}
}

func TestCompositeAlgorithmNamesWithEmbeddedKeySize(t *testing.T) {
	policy, err := LoadPolicy(filepath.Join("..", "..", "policy.yaml"))
	if err != nil {
		t.Fatalf("LoadPolicy failed: %v", err)
	}

	cases := []struct {
		alg      string
		keySize  *int
		wantRisk string
	}{
		{"AES-128-GCM", nil, "low"},
		{"AES-128-CBC", nil, "low"},
		{"AES_128_CTR", nil, "low"},
		{"AES128", nil, "low"},
		{"AES-192-GCM", nil, "low"},
		{"AES-256-CBC", nil, "safe"},
		{"AES-256-GCM", nil, "safe"},
		{"AES_256_ECB", nil, "safe"},
		{"AES256", nil, "safe"},
		{"AES-GCM", nil, "low"},
		{"RSA-1024", nil, "critical"},
		{"RSA-2048", nil, "medium"},
		{"RSA-4096", nil, "medium"},
		{"DES-CBC", nil, "critical"},
		{"3DES-CBC", nil, "high"},
		// Ensure hash names with trailing bit lengths are not misclassified.
		{"SHA-1", nil, "high"},
		{"SHA-256", nil, "safe"},
		{"SHA-384", nil, "safe"},
		{"SHA-512", nil, "safe"},
	}

	for _, tc := range cases {
		got := policy.Score(InputFinding{
			Source:     "ast",
			Algorithm:  tc.alg,
			KeySize:    tc.keySize,
			Location:   "app/crypto.py:12",
			Confidence: "high",
		})
		if got.Risk != tc.wantRisk {
			t.Errorf("%s (key_size=%v): got risk %q, want %q (reason=%q)", tc.alg, tc.keySize, got.Risk, tc.wantRisk, got.Reason)
		}
		// Original algorithm field must remain unchanged in output.
		if got.Algorithm != tc.alg {
			t.Errorf("%s: output algorithm mutated to %q", tc.alg, got.Algorithm)
		}
	}
}
