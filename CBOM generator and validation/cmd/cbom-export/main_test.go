package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func iPtr(v int) *int       { return &v }
func sPtr(s string) *string { return &s }

func TestMergeFindingsAndBuildCBOM(t *testing.T) {
	astList := []Finding{
		{
			Source:     "ast",
			Algorithm:  "sha1",
			KeySize:    nil,
			Location:   "auth/login.py:10",
			Service:    nil,
			Confidence: "medium",
		},
		{
			// Duplicate with higher confidence should replace medium.
			Source:     "ast",
			Algorithm:  "SHA-1",
			KeySize:    nil,
			Location:   "auth/login.py:10",
			Service:    nil,
			Confidence: "high",
		},
		{
			Source:     "ast",
			Algorithm:  "MD5",
			KeySize:    nil,
			Location:   "utils/hash.py:4",
			Service:    nil,
			Confidence: "high",
		},
	}

	tlsList := []Finding{
		{
			Source:     "tls",
			Algorithm:  "TLSv1.3",
			KeySize:    nil,
			Location:   "127.0.0.1:4433",
			Service:    sPtr("alpha.local"),
			Confidence: "high",
		},
		{
			// Same server, different SNI must survive as a separate component.
			Source:     "tls",
			Algorithm:  "TLSv1.3",
			KeySize:    nil,
			Location:   "127.0.0.1:4433",
			Service:    sPtr("beta.local"),
			Confidence: "high",
		},
		{
			Source:     "tls",
			Algorithm:  "AES",
			KeySize:    iPtr(256),
			Location:   "127.0.0.1:4433",
			Service:    sPtr("alpha.local"),
			Confidence: "high",
			Risk:       "safe",
		},
	}

	merged, dupes := MergeFindings(astList, tlsList)
	if dupes != 1 {
		t.Fatalf("expected 1 duplicate removed, got %d", dupes)
	}
	if len(merged) != 5 {
		t.Fatalf("expected 5 merged findings, got %d", len(merged))
	}
	if merged[0].ID != "F-001" || merged[4].ID != "F-005" {
		t.Fatalf("expected deterministic IDs F-001..F-005, got %s..%s", merged[0].ID, merged[4].ID)
	}
	if merged[0].Confidence != "high" {
		t.Fatalf("expected merged SHA-1 confidence to be high, got %q", merged[0].Confidence)
	}

	fixedTime := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	cbom, err := BuildCBOM(merged, fixedTime)
	if err != nil {
		t.Fatalf("BuildCBOM failed: %v", err)
	}
	if cbom.BOMFormat != "CycloneDX" || cbom.SpecVersion != "1.6" || cbom.Version != 1 {
		t.Fatalf("unexpected CBOM header: %+v", cbom)
	}
	if !strings.HasPrefix(cbom.SerialNumber, "urn:uuid:") {
		t.Fatalf("expected urn:uuid serialNumber, got %q", cbom.SerialNumber)
	}
	if len(cbom.Components) != 5 {
		t.Fatalf("expected 5 components, got %d", len(cbom.Components))
	}

	// Verify file:line occurrence extraction for AST finding.
	occ := cbom.Components[0].Evidence.Occurrences[0]
	if occ.Location != "auth/login.py" || occ.Line == nil || *occ.Line != 10 {
		t.Fatalf("expected occurrence auth/login.py:10, got %+v", occ)
	}

	// Verify TLS ip:port is NOT split into location/line.
	var sawProtocol, sawAES256 bool
	for _, c := range cbom.Components {
		if c.CryptoProperties.AssetType == "protocol" {
			sawProtocol = true
			if c.CryptoProperties.ProtocolProperties.Type != "tls" || c.CryptoProperties.ProtocolProperties.Version != "1.3" {
				t.Fatalf("unexpected protocolProperties: %+v", c.CryptoProperties.ProtocolProperties)
			}
			if c.Evidence.Occurrences[0].Line != nil || c.Evidence.Occurrences[0].Location != "127.0.0.1:4433" {
				t.Fatalf("TLS ip:port should not be split into line: %+v", c.Evidence.Occurrences[0])
			}
		}
		if c.Name == "AES-256" {
			sawAES256 = true
			if c.CryptoProperties.AlgorithmProperties.Primitive != "block-cipher" ||
				c.CryptoProperties.AlgorithmProperties.ParameterSetIdentifier != "256" {
				t.Fatalf("unexpected AES-256 algorithmProperties: %+v", c.CryptoProperties.AlgorithmProperties)
			}
		}
	}
	if !sawProtocol || !sawAES256 {
		t.Fatalf("missing expected components (sawProtocol=%v sawAES256=%v)", sawProtocol, sawAES256)
	}

	// Ensure CBOM marshals cleanly to valid JSON.
	if _, err := json.MarshalIndent(cbom, "", "  "); err != nil {
		t.Fatalf("json.MarshalIndent failed: %v", err)
	}
}

func TestCLIGenerateValidateOnlyAndErrors(t *testing.T) {
	dir := t.TempDir()
	astPath := filepath.Join(dir, "ast.json")
	if err := os.WriteFile(astPath, []byte(`[{"source":"ast","algorithm":"SHA-1","key_size":null,"location":"auth/login.py:10","service":"auth","confidence":"high"}]`), 0o644); err != nil {
		t.Fatalf("write ast fixture: %v", err)
	}
	outPath := filepath.Join(dir, "out", "cbom.json")
	repPath := filepath.Join(dir, "out", "validation_report.json")
	logPath := filepath.Join(dir, "out", "validation.log")
	sumPath := filepath.Join(dir, "out", "summary.json")

	if code := run([]string{"--help"}); code != 0 {
		t.Fatalf("expected exit 0 for --help, got %d", code)
	}
	if code := run([]string{}); code == 0 {
		t.Fatal("expected non-zero exit code when no inputs provided")
	}
	if code := run([]string{"--ast", astPath, "--require-all-sources"}); code == 0 {
		t.Fatal("expected non-zero exit code when --require-all-sources missing binary/tls")
	}

	code := run([]string{
		"--ast", astPath,
		"--run-id", "CLI-001",
		"--validate",
		"-o", outPath,
		"--report", repPath,
		"--log", logPath,
		"--summary", sumPath,
	})
	if code != 0 {
		t.Fatalf("expected exit 0 for valid generate, got %d", code)
	}

	// Validate-only succeeds on generated CBOM.
	if code := run([]string{"--validate-only", outPath, "--run-id", "CLI-001"}); code != 0 {
		t.Fatalf("expected exit 0 for --validate-only on valid CBOM, got %d", code)
	}

	// Strict mode fails when unmapped owner warning exists.
	if code := run([]string{"--ast", astPath, "--strict", "-o", filepath.Join(dir, "strict.json")}); code == 0 {
		t.Fatal("expected non-zero exit code in --strict mode with unmapped owner warning")
	}

	// Validate-only fails on invalid CBOM fixture.
	invalidPath := filepath.Join("..", "..", "samples", "invalid_cbom.json")
	if code := run([]string{"--validate-only", invalidPath, "--report", filepath.Join(dir, "invalid_report.json")}); code == 0 {
		t.Fatal("expected non-zero exit code for invalid_cbom.json")
	}
}
