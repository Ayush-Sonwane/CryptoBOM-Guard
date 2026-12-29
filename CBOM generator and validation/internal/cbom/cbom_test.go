package cbom

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func iPtr(v int) *int       { return &v }
func sPtr(s string) *string { return &s }
func bPtr(v bool) *bool     { return &v }
func fPtr(v float64) *float64 {
	return &v
}

func fixedNow() time.Time {
	return time.Date(2026, 12, 29, 4, 0, 0, 0, time.UTC)
}

func writeTempJSON(t *testing.T, dir, name string, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

// 1, 2, 3: Valid AST, Binary, TLS loading & team adapters.
func TestLoadFindingsAllSourcesAndAdapters(t *testing.T) {
	dir := t.TempDir()

	astFile := writeTempJSON(t, dir, "ast.json", `[
		{"source":"ast","algorithm":"sha1","key_size":null,"location":"auth/login.py:10","service":"auth","confidence":"medium"}
	]`)
	binFile := writeTempJSON(t, dir, "bin.json", `{
		"file": "testbed/app",
		"is_elf": true,
		"run_id": "RUN-BIN",
		"findings": [
			{"category":"symbol","algorithm":"MD5","indicator":"MD5_Init","confidence":"high","offset":4608}
		]
	}`)
	tlsFile := writeTempJSON(t, dir, "tls.json", `[
		{"source":"tls","algorithm":"TLSv1.3","key_size":null,"location":"127.0.0.1:4433","service":"api.local","confidence":"high"}
	]`)
	m1File := writeTempJSON(t, dir, "m1.json", `[
		{"file":"/tmp/demo/Signer.java","service":"billing","line":8,"category":"jca","algorithm":"SHA1withRSA","mode":null,"padding":null,"key_size":null,"indicator":"Signature.getInstance(\"SHA1withRSA\")"}
	]`)
	m2File := writeTempJSON(t, dir, "m2.json", `{
		"run": {"run_id": "RUN-M2"},
		"findings": [
			{"finding_id":"finding-1","asset":"payment-auth","owner":"payments-team","source_type":"code","evidence_location":"app.py:6","algorithm":"MD5","key_size":null,"confidence":0.95,"risk_level":"HIGH","risk_score":80,"readiness_score":20,"fix_status":"open","data_sensitivity":"high"}
		]
	}`)

	ast, metaA, err := LoadFindings(astFile, "ast")
	if err != nil || len(ast) != 1 || metaA.Format != "standard" {
		t.Fatalf("ast load failed: len=%d meta=%+v err=%v", len(ast), metaA, err)
	}
	bin, metaB, err := LoadFindings(binFile, "binary")
	if err != nil || len(bin) != 1 || metaB.Format != "binary-scan-report" || bin[0].Offset == nil || *bin[0].Offset != 4608 {
		t.Fatalf("bin load failed: bin=%+v meta=%+v err=%v", bin, metaB, err)
	}
	tls, _, err := LoadFindings(tlsFile, "tls")
	if err != nil || len(tls) != 1 || tls[0].Source != "tls" {
		t.Fatalf("tls load failed: len=%d err=%v", len(tls), err)
	}
	m1, meta1, err := LoadFindings(m1File, "ast")
	if err != nil || len(m1) != 1 || meta1.Format != "ast-baseline" || m1[0].Algorithm != "SHA1withRSA" {
		t.Fatalf("m1 load failed: m1=%+v meta=%+v err=%v", m1, meta1, err)
	}
	m2, meta2, err := LoadFindings(m2File, "ast")
	if err != nil || len(m2) != 1 || meta2.Format != "run-envelope" || m2[0].RunID != "RUN-M2" || m2[0].Confidence != "high" || m2[0].Owner != "payments-team" {
		t.Fatalf("m2 load failed: m2=%+v meta=%+v err=%v", m2, meta2, err)
	}
}

// 10, 11, 12, 13, 27: Missing files, malformed JSON, null, empty valid array, invalid field types & confidence.
func TestLoadFindingsValidationAndErrors(t *testing.T) {
	dir := t.TempDir()

	// Empty valid array succeeds.
	emptyFile := writeTempJSON(t, dir, "empty.json", `[]`)
	got, meta, err := LoadFindings(emptyFile, "ast")
	if err != nil || len(got) != 0 || meta.Count != 0 {
		t.Fatalf("expected valid empty array, got len=%d err=%v", len(got), err)
	}

	// Missing explicitly provided file fails.
	if _, _, err := LoadFindings(filepath.Join(dir, "does_not_exist.json"), "ast"); err == nil {
		t.Fatal("expected error for missing input file")
	}

	badCases := map[string]string{
		"empty-content":        ``,
		"null-root":            `null`,
		"malformed":            `[{"source": "ast"`,
		"trailing":             `[] {}`,
		"non-object-element":   `["bad"]`,
		"wrong-key-size-type":  `[{"source":"ast","algorithm":"RSA","key_size":"2048","location":"a.py:1","service":null,"confidence":"high"}]`,
		"float-key-size":       `[{"source":"ast","algorithm":"RSA","key_size":2048.5,"location":"a.py:1","service":null,"confidence":"high"}]`,
		"negative-key-size":    `[{"source":"ast","algorithm":"RSA","key_size":-1,"location":"a.py:1","service":null,"confidence":"high"}]`,
		"invalid-confidence":   `[{"source":"ast","algorithm":"MD5","key_size":null,"location":"a.py:1","service":null,"confidence":"super-high"}]`,
		"out-of-range-numconf": `[{"source":"ast","algorithm":"MD5","key_size":null,"location":"a.py:1","service":null,"confidence":1.5}]`,
		"wrong-service-type":   `[{"source":"ast","algorithm":"MD5","key_size":null,"location":"a.py:1","service":123,"confidence":"high"}]`,
		"missing-algorithm":    `[{"source":"ast","key_size":null,"location":"a.py:1","service":null,"confidence":"high"}]`,
		"wrong-deps-type":      `[{"source":"ast","algorithm":"MD5","key_size":null,"location":"a.py:1","service":null,"confidence":"high","dependencies":"not-an-array"}]`,
		"unsupported-object":   `{"hello":"world"}`,
		"wrong-tier0-type":     `[{"source":"ast","algorithm":"MD5","key_size":null,"location":"a.py:1","service":null,"confidence":"high","tier0":"yes"}]`,
		"wrong-risk-score":     `[{"source":"ast","algorithm":"MD5","key_size":null,"location":"a.py:1","service":null,"confidence":"high","risk_score":"high"}]`,
	}

	for name, content := range badCases {
		t.Run(name, func(t *testing.T) {
			p := writeTempJSON(t, dir, name+".json", content)
			if _, _, err := LoadFindings(p, "ast"); err == nil {
				t.Fatalf("case %s: expected error for %s", name, content)
			}
		})
	}
}

// 7, 20, 21: Algorithm normalization, modes/parameters, Windows paths, IPv6, hostname:port.
func TestNormalizationAndLocationParsing(t *testing.T) {
	algCases := []struct {
		raw      string
		wantAlg  string
		wantKey  *int
		wantMode string
	}{
		{"SHA1", "SHA-1", nil, ""},
		{"sha256", "SHA-256", nil, ""},
		{"TripleDES", "3DES", nil, ""},
		{"DESede", "3DES", nil, ""},
		{"AES-128-GCM", "AES", iPtr(128), "gcm"},
		{"AES_256_CBC", "AES", iPtr(256), "cbc"},
		{"RSA-2048", "RSA", iPtr(2048), ""},
		{"RSA-OAEP", "RSA", nil, ""},
		{"DES-CBC", "DES", nil, "cbc"},
		{"HMAC-SHA256", "HMAC-SHA-256", nil, ""},
		{"SHA1withRSA", "SHA-1withRSA", nil, ""},
		{"ChaCha20-Poly1305", "CHACHA20", nil, "poly1305"},
		{"X25519MLKEM768", "ML-KEM", nil, ""},
		{"TLSv1_2", "TLSv1.2", nil, ""},
		{"SSLv3", "SSLv3", nil, ""},
		{"ML-DSA-65", "ML-DSA", nil, ""},
		{"CustomCipherX", "CustomCipherX", nil, ""},
	}
	for _, tc := range algCases {
		got := NormalizeAlgorithmDetails(tc.raw, nil, "", "")
		if got.Algorithm != tc.wantAlg {
			t.Errorf("Normalize(%q) alg = %q, want %q", tc.raw, got.Algorithm, tc.wantAlg)
		}
		if (got.KeySize == nil) != (tc.wantKey == nil) || (tc.wantKey != nil && *got.KeySize != *tc.wantKey) {
			t.Errorf("Normalize(%q) key = %v, want %v", tc.raw, got.KeySize, tc.wantKey)
		}
		if got.Mode != tc.wantMode {
			t.Errorf("Normalize(%q) mode = %q, want %q", tc.raw, got.Mode, tc.wantMode)
		}
	}

	// Confidence helpers.
	if c, err := NumericConfidenceToLabel(0.9); err != nil || c != "high" {
		t.Fatalf("expected high, got %q err=%v", c, err)
	}
	if c, err := NumericConfidenceToLabel(0.6); err != nil || c != "medium" {
		t.Fatalf("expected medium, got %q err=%v", c, err)
	}
	if c, err := NumericConfidenceToLabel(0.2); err != nil || c != "low" {
		t.Fatalf("expected low, got %q err=%v", c, err)
	}

	// Locations: Windows, Linux, IPv4:port, [IPv6]:port, bare IPv6, hostname:port, Docker layer, binary offset.
	locCases := []struct {
		raw      string
		source   string
		wantLoc  string
		wantLine *int
		wantEP   bool
	}{
		{`C:\app\src\crypto.py:42`, "ast", `C:\app\src\crypto.py`, iPtr(42), false},
		{`C:\app\src\crypto.py`, "ast", `C:\app\src\crypto.py`, nil, false},
		{`auth/login.py:10`, "ast", `auth/login.py`, iPtr(10), false},
		{`127.0.0.1:4433`, "tls", `127.0.0.1:4433`, nil, true},
		{`[2001:db8::1]:4434`, "tls", `[2001:db8::1]:4434`, nil, true},
		{`2001:db8::1`, "tls", `2001:db8::1`, nil, true},
		{`api.internal.local:8443`, "tls", `api.internal.local:8443`, nil, true},
		{`api.internal.local:8443`, "binary", `api.internal.local:8443`, nil, true},
		{`docker://sha256:abc123/libcrypto.so`, "binary", `docker://sha256:abc123/libcrypto.so`, nil, false},
		{`bin/app:0x1200`, "binary", `bin/app:0x1200`, nil, false},
	}
	for _, tc := range locCases {
		pl := ParseLocation(tc.raw, tc.source, nil)
		if pl.Location != tc.wantLoc {
			t.Errorf("ParseLocation(%q, %q) loc=%q, want %q", tc.raw, tc.source, pl.Location, tc.wantLoc)
		}
		if (pl.Line == nil) != (tc.wantLine == nil) || (tc.wantLine != nil && *pl.Line != *tc.wantLine) {
			t.Errorf("ParseLocation(%q, %q) line=%v, want %v", tc.raw, tc.source, pl.Line, tc.wantLine)
		}
		if pl.IsEndpoint != tc.wantEP {
			t.Errorf("ParseLocation(%q, %q) isEP=%v, want %v", tc.raw, tc.source, pl.IsEndpoint, tc.wantEP)
		}
	}
}

// 5, 6, 18, 19, 23: Scored/raw merge, dedupe, conflicts, mixed run IDs, multi-service same IP, deterministic order.
func TestMergeFindingsDedupeConflictsAndRunIDs(t *testing.T) {
	raw := []Finding{
		{FindingID: "AST-1", RunID: "RUN-1", Source: "ast", Algorithm: "sha1", Location: "auth/login.py:10", Service: sPtr("auth"), Confidence: "medium"},
		{FindingID: "TLS-1", RunID: "RUN-1", Source: "tls", Algorithm: "TLSv1.3", Location: "127.0.0.1:4433", Service: sPtr("alpha.local"), Confidence: "high"},
		{FindingID: "TLS-2", RunID: "RUN-1", Source: "tls", Algorithm: "TLSv1.3", Location: "127.0.0.1:4433", Service: sPtr("beta.local"), Confidence: "high"},
		// Distinct mode must NOT merge.
		{FindingID: "AST-2", RunID: "RUN-1", Source: "ast", Algorithm: "AES", KeySize: iPtr(256), Mode: "cbc", Location: "crypto.py:5", Confidence: "high"},
		{FindingID: "AST-3", RunID: "RUN-1", Source: "ast", Algorithm: "AES", KeySize: iPtr(256), Mode: "gcm", Location: "crypto.py:5", Confidence: "high"},
	}
	scored := []Finding{
		{FindingID: "SCORED-1", RunID: "RUN-1", Source: "ast", Algorithm: "SHA-1", Location: "auth/login.py:10", Service: sPtr("auth"), Confidence: "high", Risk: "high", Reason: "weak", Replacement: "Argon2id"},
		{FindingID: "SCORED-2", RunID: "RUN-1", Source: "risk-engine", Algorithm: "TLSv1.3", Location: "127.0.0.1:4433", Service: sPtr("alpha.local"), Confidence: "high", Risk: "safe"},
	}

	mr, err := MergeFindings("RUN-1", raw, scored)
	if err != nil {
		t.Fatalf("MergeFindings failed: %v", err)
	}
	if mr.DuplicatesRemoved != 2 {
		t.Fatalf("expected 2 duplicates removed, got %d", mr.DuplicatesRemoved)
	}
	if len(mr.Findings) != 5 {
		t.Fatalf("expected 5 unique findings, got %d", len(mr.Findings))
	}
	if len(mr.Conflicts) != 1 || mr.Conflicts[0].Field != "confidence" || mr.Conflicts[0].Existing != "medium" || mr.Conflicts[0].Kept != "high" {
		t.Fatalf("unexpected conflicts: %+v", mr.Conflicts)
	}

	// Verify deterministic ordering across repeated runs with reversed input order.
	mr2, err := MergeFindings("RUN-1", scored, raw)
	if err != nil {
		t.Fatalf("MergeFindings reverse failed: %v", err)
	}
	for i := range mr.Findings {
		if mr.Findings[i].ComponentBOMRef != mr2.Findings[i].ComponentBOMRef {
			t.Fatalf("non-deterministic order/ref at %d: %s vs %s", i, mr.Findings[i].ComponentBOMRef, mr2.Findings[i].ComponentBOMRef)
		}
	}

	// Mixed run IDs must be rejected.
	mixedA := []Finding{{RunID: "RUN-A", Source: "ast", Algorithm: "MD5", Location: "a.py:1", Confidence: "high"}}
	mixedB := []Finding{{RunID: "RUN-B", Source: "tls", Algorithm: "TLSv1.3", Location: "1.2.3.4:443", Confidence: "high"}}
	if _, err := MergeFindings("", mixedA, mixedB); err == nil {
		t.Fatal("expected error when merging conflicting run IDs")
	}
	if _, err := MergeFindings("RUN-X", mixedA); err == nil {
		t.Fatal("expected error when run_id mismatches --run-id")
	}
}

// 4, 8, 9, 22, 24, 28: Full pipeline, unknown key size, missing owner, Unicode, certs, crypto material, redaction, Tier-0, offline schema validation.
func TestFullPipelineGenerateAndValidate(t *testing.T) {
	dir := t.TempDir()
	outDir := filepath.Join(dir, "out")

	astPath := writeTempJSON(t, dir, "ast.json", `[
		{"finding_id":"A1","run_id":"RUN-T1","source":"ast","algorithm":"SHA1","key_size":null,"location":"auth/लॉगिन.py:12","service":"auth-svc","confidence":"high","synthetic":true},
		{"finding_id":"A2","run_id":"RUN-T1","source":"ast","algorithm":"AES-256-GCM","key_size":null,"location":"C:\\src\\pay\\cipher.py:8","service":"pay-svc","confidence":"high","context":"password='supersecretvalue'","synthetic":true}
	]`)
	binPath := writeTempJSON(t, dir, "bin.json", `[
		{"finding_id":"B1","run_id":"RUN-T1","source":"binary","algorithm":"RSA","key_size":2048,"location":"bin/keymgr","service":"unmapped-svc","confidence":"high","asset_type":"related-crypto-material","crypto_material":{"type":"private-key","state":"active","size":2048,"format":"PEM"},"context":"-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----","synthetic":true}
	]`)
	tlsPath := writeTempJSON(t, dir, "tls.json", `[
		{"finding_id":"T1","run_id":"RUN-T1","source":"tls","algorithm":"TLSv1.3","key_size":null,"location":"[2001:db8::10]:443","service":"api.local","confidence":"high","synthetic":true},
		{"finding_id":"T2","run_id":"RUN-T1","source":"tls","algorithm":"X25519","key_size":256,"location":"[2001:db8::10]:443","service":"api.local","confidence":"high","asset_type":"certificate","certificate":{"subject_name":"CN=api.local","issuer_name":"CN=CA","certificate_format":"X.509","certificate_extension":"pem"},"synthetic":true}
	]`)
	assetsPath := writeTempJSON(t, dir, "assets.json", `{
		"run_id": "RUN-T1",
		"assets": [
			{"asset_id":"app-core","asset_name":"Core App","type":"application","owner":"platform","tier0":true,"dependencies":["svc-auth","svc-pay","missing-dep"]},
			{"asset_id":"svc-auth","asset_name":"auth-svc","type":"service","service":"auth-svc","owner":"identity","criticality":"critical","tier0":true},
			{"asset_id":"svc-pay","asset_name":"pay-svc","type":"service","service":"pay-svc","owner":"payments","criticality":"high","location_prefixes":["C:/src/pay/"]},
			{"asset_id":"svc-api","asset_name":"api.local","type":"service","service":"api.local","owner":"netops","endpoints":["[2001:db8::10]:443"]}
		]
	}`)

	cbomPath := filepath.Join(outDir, "cbom.json")
	reportPath := filepath.Join(outDir, "validation_report.json")
	logPath := filepath.Join(outDir, "validation.log")
	summaryPath := filepath.Join(outDir, "summary.json")

	res, err := RunGenerate(GenerateOptions{
		ASTPath:           astPath,
		BinaryPath:        binPath,
		TLSPath:           tlsPath,
		AssetsPath:        assetsPath,
		RunID:             "RUN-T1",
		OutputPath:        cbomPath,
		ReportPath:        reportPath,
		LogPath:           logPath,
		SummaryPath:       summaryPath,
		Validate:          true,
		RequireAllSources: true,
		Now:               fixedNow,
	})
	if err != nil {
		t.Fatalf("RunGenerate failed: %v (errors=%+v)", err, res.Report.Errors)
	}
	if res.Report.OverallStatus != StatusPass || res.Report.SchemaValidationStatus != StatusPass {
		t.Fatalf("expected PASS, got %+v", res.Report)
	}
	if res.Report.UnmappedAssetCount != 1 {
		t.Fatalf("expected 1 unmapped asset (unmapped-svc), got %d", res.Report.UnmappedAssetCount)
	}
	if len(res.Summary.Tier0AssetRefs) == 0 {
		t.Fatal("expected Tier-0 asset refs in summary")
	}

	// Verify private key and inline password were redacted.
	rawBytes, err := os.ReadFile(cbomPath)
	if err != nil {
		t.Fatalf("read cbom: %v", err)
	}
	rawStr := string(rawBytes)
	if strings.Contains(rawStr, "BEGIN PRIVATE KEY") || strings.Contains(rawStr, "supersecretvalue") {
		t.Fatal("CBOM leaked unredacted secret material!")
	}
	if !strings.Contains(rawStr, "auth/लॉगिन.py") {
		t.Fatal("CBOM did not preserve Unicode file path")
	}

	// Validate-only must pass without changing file bytes.
	valRes, err := RunValidateOnly(ValidateOptions{
		CBOMPath:   cbomPath,
		ReportPath: filepath.Join(outDir, "vo_report.json"),
		LogPath:    filepath.Join(outDir, "vo.log"),
		Now:        fixedNow,
	})
	if err != nil || valRes.Report.OverallStatus != StatusPass {
		t.Fatalf("RunValidateOnly failed: status=%s err=%v", valRes.Report.OverallStatus, err)
	}
	afterBytes, _ := os.ReadFile(cbomPath)
	if !bytes.Equal(rawBytes, afterBytes) {
		t.Fatal("validate-only modified CBOM file")
	}

	// Verify summary and validation log were created.
	for _, p := range []string{reportPath, logPath, summaryPath} {
		if info, err := os.Stat(p); err != nil || info.Size() == 0 {
			t.Fatalf("expected non-empty output file %s", p)
		}
	}
}

// 14, 15, 16, 17, 29: Invalid CycloneDX structure, invalid enum, duplicate bom-ref, dangling dep, missing schema.
func TestValidateCBOMNegativeAndMissingSchema(t *testing.T) {
	invalidDoc := `{
		"$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
		"bomFormat": "CycloneDX",
		"specVersion": "1.6",
		"serialNumber": "bad-serial",
		"version": 0,
		"metadata": {"timestamp": "not-a-time"},
		"components": [
			{"type": "cryptographic-asset", "bom-ref": "dup", "name": "BAD", "cryptoProperties": {"assetType": "bogus-type"}},
			{"type": "cryptographic-asset", "bom-ref": "dup", "name": "BAD2", "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": "private-key", "value": "-----BEGIN PRIVATE KEY-----abc"}}}
		],
		"dependencies": [
			{"ref": "dup", "dependsOn": ["dup", "ghost-ref"]}
		]
	}`

	res := ValidateCBOM([]byte(invalidDoc), "", nil, false, false)
	if res.OverallStatus != StatusFail || res.SchemaStatus != StatusFail || res.SemanticStatus != StatusFail {
		t.Fatalf("expected FAIL across schema and semantic checks, got %+v", res)
	}
	if len(res.SchemaErrors) == 0 || len(res.SemanticErrors) == 0 {
		t.Fatalf("expected separate schema & semantic errors, got schema=%d semantic=%d", len(res.SchemaErrors), len(res.SemanticErrors))
	}

	// Missing referenced schema must report UNAVAILABLE / FAIL (never PASS).
	emptySchemaDir := t.TempDir()
	resMissing := ValidateCBOM([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1}`), emptySchemaDir, nil, false, false)
	if resMissing.OverallStatus == StatusPass || resMissing.SchemaStatus != StatusUnavailable {
		t.Fatalf("expected UNAVAILABLE/FAIL for missing schema, got %+v", resMissing)
	}

	// Only bom-1.6.schema.json present without spdx/jsf companion schemas must also fail.
	partialSchemaDir := t.TempDir()
	srcBytes, err := os.ReadFile(filepath.Join("..", "..", "schemas", bomSchemaFile))
	if err != nil {
		t.Fatalf("read bundled schema: %v", err)
	}
	if err := os.WriteFile(filepath.Join(partialSchemaDir, bomSchemaFile), srcBytes, 0o644); err != nil {
		t.Fatalf("write partial schema: %v", err)
	}
	resPartial := ValidateCBOM([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1}`), partialSchemaDir, nil, false, false)
	if resPartial.OverallStatus == StatusPass || resPartial.SchemaStatus != StatusUnavailable {
		t.Fatalf("expected UNAVAILABLE/FAIL for missing referenced companion schemas, got %+v", resPartial)
	}
}

// 26: Previous valid CBOM must NOT be overwritten when a subsequent run fails.
func TestPreservePreviousValidExportOnFailure(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "cbom.json")
	sentinel := `{"sentinel":"keep-me"}` + "\n"
	if err := os.WriteFile(outPath, []byte(sentinel), 0o644); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}

	badInput := writeTempJSON(t, dir, "bad.json", `[{"source":"ast","algorithm":"MD5"`)
	reportPath := filepath.Join(dir, "fail_report.json")
	logPath := filepath.Join(dir, "fail.log")

	_, err := RunGenerate(GenerateOptions{
		ASTPath:    badInput,
		OutputPath: outPath,
		ReportPath: reportPath,
		LogPath:    logPath,
		Validate:   true,
	})
	if err == nil {
		t.Fatal("expected failure on malformed input")
	}

	after, _ := os.ReadFile(outPath)
	if string(after) != sentinel {
		t.Fatalf("previous valid CBOM was overwritten! got %q", string(after))
	}
	if _, err := os.Stat(reportPath); err != nil {
		t.Fatal("expected failure report to be saved")
	}
	if _, err := os.Stat(logPath); err != nil {
		t.Fatal("expected failure log to be saved")
	}
}

// Test --validate=false reports SKIPPED (never PASS).
func TestExplicitlyDisabledValidationIsSkippedNotPass(t *testing.T) {
	dir := t.TempDir()
	in := writeTempJSON(t, dir, "ast.json", `[{"source":"ast","algorithm":"MD5","key_size":null,"location":"a.py:1","service":null,"confidence":"high"}]`)
	res, err := RunGenerate(GenerateOptions{
		ASTPath:    in,
		OutputPath: filepath.Join(dir, "cbom.json"),
		Validate:   false,
		Now:        fixedNow,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Report.OverallStatus != StatusSkipped || res.Report.SchemaValidationStatus != StatusSkipped {
		t.Fatalf("expected SKIPPED (never PASS), got overall=%s schema=%s", res.Report.OverallStatus, res.Report.SchemaValidationStatus)
	}
}

// Test LoadAssetInventory errors and array form.
func TestLoadAssetInventory(t *testing.T) {
	dir := t.TempDir()
	arrFile := writeTempJSON(t, dir, "assets_arr.json", `[{"asset_id":"svc-1","asset_name":"Svc 1","owner":"team-a"}]`)
	inv, err := LoadAssetInventory(arrFile)
	if err != nil || len(inv.Assets) != 1 || inv.Assets[0].Type != "application" {
		t.Fatalf("unexpected array inventory result: %+v err=%v", inv, err)
	}

	dupFile := writeTempJSON(t, dir, "dup.json", `{"assets":[{"asset_id":"a"},{"asset_id":"a"}]}`)
	if _, err := LoadAssetInventory(dupFile); err == nil {
		t.Fatal("expected error for duplicate asset_id")
	}

	badFile := writeTempJSON(t, dir, "bad.json", `{"unknown_field":1}`)
	if _, err := LoadAssetInventory(badFile); err == nil {
		t.Fatal("expected error for unknown inventory field")
	}
}

// 30: Large synthetic input with 10,000 findings.
func TestLargeSynthetic10000Findings(t *testing.T) {
	const total = 10000
	findings := make([]Finding, 0, total)
	algs := []string{"AES", "RSA", "SHA-256", "MD5", "ECDH", "TLSv1.3", "CHACHA20", "ML-KEM"}
	for i := 0; i < total; i++ {
		alg := algs[i%len(algs)]
		var ks *int
		if alg == "AES" || alg == "RSA" {
			ks = iPtr(256)
			if alg == "RSA" {
				ks = iPtr(2048)
			}
		}
		findings = append(findings, Finding{
			RunID:      "RUN-10K",
			Source:     []string{"ast", "binary", "tls"}[i%3],
			Algorithm:  alg,
			KeySize:    ks,
			Location:   fmt.Sprintf("pkg/mod_%d/file_%d.py:%d", i%50, i, (i%200)+1),
			Service:    sPtr(fmt.Sprintf("svc-%d", i%20)),
			Confidence: "high",
			Synthetic:  true,
		})
	}

	mr, err := MergeFindings("RUN-10K", findings)
	if err != nil {
		t.Fatalf("MergeFindings 10K failed: %v", err)
	}
	if len(mr.Findings) != total || mr.DuplicatesRemoved != 0 {
		t.Fatalf("expected %d unique findings, got %d (dupes=%d)", total, len(mr.Findings), mr.DuplicatesRemoved)
	}

	MapAssets(mr.Findings, nil)
	graph := BuildDependencies(mr.Findings, nil)
	doc, err := GenerateCBOM(mr.Findings, graph, "RUN-10K", fixedNow())
	if err != nil {
		t.Fatalf("GenerateCBOM 10K failed: %v", err)
	}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal 10K failed: %v", err)
	}

	valRes := ValidateCBOM(data, "", &ExpectedCounts{
		ExpectedRunID: "RUN-10K",
		CryptoAssets:  total,
		Components:    total,
		Services:      20,
	}, false, false)
	if valRes.OverallStatus != StatusPass {
		t.Fatalf("10K CBOM validation failed: %+v (schema=%v semantic=%v)", valRes.OverallStatus, valRes.SchemaErrors, valRes.SemanticErrors)
	}
}

func TestAdditionalCoverageScenarios(t *testing.T) {
	dir := t.TempDir()

	// Test ExportCBOM + WriteAtomic overwrite path.
	doc, err := GenerateCBOM(NormalizeFindings([]Finding{
		{
			ID:                "F-1",
			Source:            "code",
			Algorithm:         "AES-256-CBC",
			Padding:           "pkcs1",
			Location:          "app/file.py",
			Line:              iPtr(12),
			Service:           sPtr("svc-a"),
			Confidence:        "high",
			Risk:              "safe",
			RiskScore:         fPtr(10),
			ReadinessScore:    fPtr(90),
			Reason:            "strong cipher",
			Replacement:       "none",
			RemediationStatus: "not-applicable",
			Criticality:       "high",
			Tier0:             bPtr(true),
			Environment:       "prod",
			Application:       "demo-app",
			AssetID:           "asset-1",
			AssetName:         "Asset One",
			Owner:             "team-sec",
			Parameters:        "iv=random",
			RunID:             "RUN-COV",
			Synthetic:         true,
			Dependencies:      []string{"asset-2"},
		},
		{Source: "bin", Algorithm: "PBKDF2", Location: "app/kdf.c:3", Confidence: "medium"},
		{Source: "tls-sniffer", Algorithm: "ChaCha20-Poly1305", Location: "10.0.0.1:443", Service: sPtr("s2"), Confidence: "low"},
		{Source: "ast", Algorithm: "RC4", Location: "app/rc4.py:4", Confidence: "low"},
		{Source: "ast", Algorithm: "NULL", Location: "app/null.py:5", Confidence: "low"},
		{Source: "ast", Algorithm: "HMAC-SHA-256", Location: "app/mac.py:6", Confidence: "high"},
		{Source: "ast", Algorithm: "SHA-256withRSA", Location: "app/sig.py:7", Confidence: "high"},
		{Source: "ast", Algorithm: "Argon2id", Location: "app/pwd.py:8", Confidence: "high"},
		{Source: "ast", Algorithm: "ML-DSA-65", Location: "app/pq.py:9", Confidence: "high"},
		{Source: "ast", Algorithm: "UNKNOWN-CUSTOM", Padding: "pss", Mode: "custommode", Location: "app/unk.py:10", Confidence: "low"},
		{Source: "ast", Algorithm: "DES", Location: "app/des.py:11", Confidence: "high", AssetType: "related-crypto-material", CryptoMaterial: &CryptoMaterialMeta{Type: "bogus", State: "bogus"}},
		{Source: "tls", Algorithm: "SSHv2", Location: "2001:db8::2", Service: sPtr("ssh-svc"), Confidence: "high", AssetType: "protocol", ProtocolType: "ssh", ProtocolVer: "2.0"},
		{Source: "tls", Algorithm: "TLSv1.2", Location: "api.local:8443", Service: sPtr("tls-svc"), Confidence: "high", AssetType: "protocol", ProtocolType: "bogus"},
	}), GraphResult{}, "RUN-COV", fixedNow())
	if err != nil {
		t.Fatalf("GenerateCBOM failed: %v", err)
	}
	exportPath := filepath.Join(dir, "exp.json")
	if _, err := ExportCBOM(exportPath, doc); err != nil {
		t.Fatalf("ExportCBOM first write failed: %v", err)
	}
	// Overwrite existing file atomically.
	if _, err := ExportCBOM(exportPath, doc); err != nil {
		t.Fatalf("ExportCBOM overwrite failed: %v", err)
	}

	// Test toEndpointIRI edge cases.
	if got := toEndpointIRI(""); got != "" {
		t.Fatalf("expected empty IRI, got %q", got)
	}
	if got := toEndpointIRI("https://api.local:443"); got != "https://api.local:443" {
		t.Fatalf("expected preserved scheme, got %q", got)
	}
	if got := toEndpointIRI("2001:db8::1"); got != "tls://[2001:db8::1]" {
		t.Fatalf("expected bracketed IPv6 IRI, got %q", got)
	}

	// Test normalizeSchemaURI.
	if got := normalizeSchemaURI("https://cyclonedx.org/schema/spdx.schema.json#defs"); got != spdxSchemaURI {
		t.Fatalf("unexpected normalizeSchemaURI: %q", got)
	}

	// Test ConfidenceRank unknown, NormalizeSource, mapInventoryComponentType, mergeStringField conflicts.
	if ConfidenceRank("invalid") != 0 {
		t.Fatal("expected rank 0 for invalid confidence")
	}
	if NormalizeSource("ast-scanner") != "ast" || NormalizeSource("binary-scanner") != "binary" {
		t.Fatal("unexpected NormalizeSource result")
	}
	if mapInventoryComponentType("library") != "library" || mapInventoryComponentType("unknown-type") != "application" {
		t.Fatal("unexpected mapInventoryComponentType result")
	}
	if mapSchemaPadding("oaep") != "oaep" || mapSchemaPadding("custom") != "other" {
		t.Fatal("unexpected mapSchemaPadding result")
	}
	if mapSchemaMode("custom") != "other" || mapSchemaMode("") != "" {
		t.Fatal("unexpected mapSchemaMode result")
	}
	if !ContainsSensitiveMaterial("Bearer eyJhbGciOiJIUzI1NiJ9.abcdefgh") {
		t.Fatal("expected bearer token detection")
	}
	if ClassifyAlgorithmCategory("UNKNOWN") != "other" || ClassifyAlgorithmCategory("SHA-256withECDSA") != "asymmetric-signature" || ClassifyAlgorithmCategory("HMAC-SHA-1") != "mac" {
		t.Fatal("unexpected ClassifyAlgorithmCategory results")
	}

	// Test merge conflicts across owner, risk, criticality, asset_id, remediation_status, occurrences, cert, material.
	m1 := []Finding{{
		FindingID: "M1", RunID: "R1", Source: "ast", Algorithm: "AES", KeySize: iPtr(256), Location: "a.py:1",
		Confidence: "low", Risk: "low", Owner: "team-a", AssetID: "a1", Criticality: "low", RemediationStatus: "open",
		Line: iPtr(1), Symbol: "sym1", Context: "ctx1", Dependencies: []string{"d1"},
	}}
	m2 := []Finding{{
		FindingID: "M2", RunID: "R1", Source: "ast", Algorithm: "AES", KeySize: iPtr(256), Location: "a.py:1",
		Confidence: "high", Risk: "high", Owner: "team-b", AssetID: "a1", Criticality: "high", RemediationStatus: "closed",
		Line: iPtr(2), Offset: iPtr(10), Symbol: "sym2", Context: "ctx2", Dependencies: []string{"d2"},
		Certificate:    &CertificateMeta{SubjectName: "CN=test"},
		CryptoMaterial: &CryptoMaterialMeta{Type: "secret-key"},
		RiskScore:      fPtr(75), ReadinessScore: fPtr(25), Reason: "r2", Replacement: "rep2",
		Tier0: bPtr(true), Synthetic: true,
	}}
	mr, err := MergeFindings("R1", m1, m2)
	if err != nil || mr.DuplicatesRemoved != 1 || len(mr.Conflicts) < 4 {
		t.Fatalf("expected merge conflicts, got dupes=%d conflicts=%+v err=%v", mr.DuplicatesRemoved, mr.Conflicts, err)
	}

	// Test matchAsset paths (AssetID, AssetName, Services, Locations, Endpoints with scheme, LocationPrefixes).
	inv := &AssetInventory{Assets: []AssetEntry{
		{AssetID: "id-1", AssetName: "Name One", Owner: "o1"},
		{AssetID: "id-2", AssetName: "Name Two", Services: []string{"alt-svc"}, Owner: "o2"},
		{AssetID: "id-3", AssetName: "Name Three", Locations: []string{"exact/path.py"}, Owner: "o3"},
		{AssetID: "id-4", AssetName: "Name Four", Endpoints: []string{"tls://10.1.1.1:443"}, Owner: "o4"},
		{AssetID: "id-5", AssetName: "Name Five", LocationPrefixes: []string{"pref/", "pref/sub/"}, Owner: "o5"},
	}}
	matchList := NormalizeFindings([]Finding{
		{Source: "ast", Algorithm: "MD5", Location: "x.py:1", AssetID: "id-1", Confidence: "high"},
		{Source: "ast", Algorithm: "MD5", Location: "x.py:2", AssetName: "Name Two", Confidence: "high"},
		{Source: "ast", Algorithm: "MD5", Location: "x.py:3", Service: sPtr("alt-svc"), Confidence: "high"},
		{Source: "ast", Algorithm: "MD5", Location: "exact/path.py", Confidence: "high"},
		{Source: "tls", Algorithm: "TLSv1.3", Location: "10.1.1.1:443", Confidence: "high"},
		{Source: "ast", Algorithm: "MD5", Location: "pref/sub/a.py", Confidence: "high"},
	})
	own := MapAssets(matchList, inv)
	if own.MappedFindingCount != 6 || own.UnmappedFindingCount != 0 {
		t.Fatalf("expected all 6 mapped, got mapped=%d unmapped=%d", own.MappedFindingCount, own.UnmappedFindingCount)
	}

	// Test ValidateCBOM edge cases: empty, bad syntax, trailing, non-object, missing/bad metadata,
	// dangling refs, duplicate dep ref/target, non-UTC timestamp, mixed run IDs, count mismatches, CLI cross-check.
	for name, payload := range map[string]string{
		"empty":        "",
		"bad-syntax":   "{",
		"trailing":     `{} {}`,
		"array-root":   `[]`,
		"bad-metadata": `{"bomFormat":"Wrong","specVersion":"1.4","version":0,"serialNumber":"bad","metadata":{"timestamp":"2026-01-01T00:00:00+05:30","tools":{"components":[{"type":"application","name":"","version":""}]}},"components":[{"type":"cryptographic-asset","bom-ref":"c1","name":"cert","cryptoProperties":{"assetType":"certificate","certificateProperties":{"signatureAlgorithmRef":"ghost-sig","subjectPublicKeyRef":"ghost-key"}},"properties":[{"name":"cryptobom:run-id","value":"R1"}]},{"type":"cryptographic-asset","bom-ref":"c2","name":"mat","cryptoProperties":{"assetType":"related-crypto-material","relatedCryptoMaterialProperties":{"type":"key","algorithmRef":"ghost-alg"}},"properties":[{"name":"cryptobom:run-id","value":"R2"}]},{"type":"cryptographic-asset","bom-ref":"c3","name":"nocrypto"}],"dependencies":[{"ref":"ghost-dep","dependsOn":["c1","c1"]},{"ref":"c1","dependsOn":["c2"]},{"ref":"c1","dependsOn":["c3"]}]}`,
	} {
		r := ValidateCBOM([]byte(payload), "", &ExpectedCounts{ExpectedRunID: "R9", CryptoAssets: 99, Components: 99, Services: 99}, false, name == "bad-metadata")
		if r.OverallStatus != StatusFail {
			t.Fatalf("case %s expected FAIL, got %s", name, r.OverallStatus)
		}
	}

	// Missing CBOM file in ValidateCBOMFile.
	if vr, verr := ValidateCBOMFile(filepath.Join(dir, "nope.json"), "", nil, false, false); verr == nil || vr.OverallStatus != StatusFail {
		t.Fatal("expected error from ValidateCBOMFile on missing file")
	}

	// RunGenerate with assets run_id mismatch.
	astP := writeTempJSON(t, dir, "g_ast.json", `[{"source":"ast","algorithm":"MD5","key_size":null,"location":"a.py:1","service":null,"confidence":"high"}]`)
	badAssets := writeTempJSON(t, dir, "g_assets.json", `{"run_id":"OTHER","assets":[{"asset_id":"a1"}]}`)
	if _, err := RunGenerate(GenerateOptions{ASTPath: astP, AssetsPath: badAssets, RunID: "WANT", Validate: true}); err == nil {
		t.Fatal("expected error for assets run_id mismatch")
	}

	// LoadAssetInventory empty/null/invalid.
	for name, content := range map[string]string{"empty": "", "null": "null", "scalar": "123", "no-id": `{"assets":[{"owner":"x"}]}`} {
		p := writeTempJSON(t, dir, "inv_"+name+".json", content)
		if _, err := LoadAssetInventory(p); err == nil {
			t.Fatalf("inventory %s expected error", name)
		}
	}

	// LoadFindings envelope with run_id string, M1 baseline explicit confidence, M2 fallback risk.
	envP := writeTempJSON(t, dir, "env.json", `{"run_id":"ENV-1","findings":[{"source_type":"binary","evidence_location":"bin/x","algorithm":"DES","key_size":56,"risk":"critical"}]}`)
	if fs, meta, err := LoadFindings(envP, "binary"); err != nil || len(fs) != 1 || meta.RunIDs[0] != "ENV-1" || fs[0].Risk != "critical" {
		t.Fatalf("envelope load failed: %+v %+v %v", fs, meta, err)
	}
	m1P := writeTempJSON(t, dir, "m1_conf.json", `[{"file":"x.py","line":4,"algorithm":"MD5","key_size":null,"confidence":"high"}]`)
	if fs, _, err := LoadFindings(m1P, "ast"); err != nil || len(fs) != 1 || fs[0].Confidence != "high" {
		t.Fatalf("m1 load with confidence failed: %+v %v", fs, err)
	}

	// Check summary risk distribution & FormatValidationLog with errors and warnings.
	rep := GenerateValidationReport("R1", "generate", "cbom.json", map[string]int{"ast": 1}, &mr, &own, nil, ValidationResult{
		OverallStatus:   StatusFail,
		SyntaxStatus:    StatusPass,
		SchemaStatus:    StatusFail,
		SemanticStatus:  StatusFail,
		SchemaVersion:   "1.6",
		SchemaErrors:    []ValidationIssue{{Category: "schema", Severity: "error", Code: "E1", Path: "$", Message: "schema err"}},
		SemanticErrors:  []ValidationIssue{{Category: "semantic", Severity: "error", Code: "E2", Path: "$", Message: "sem err"}},
		Warnings:        []ValidationIssue{{Category: "ownership", Severity: "warning", Code: "W1", Path: "$", Message: "warn"}},
		SchemaChecksums: []SchemaChecksum{{Name: bomSchemaFile, SHA256: "abc"}},
	}, 5*time.Millisecond, fixedNow())
	sum := BuildSummary("R1", "cbom.json", mr.Findings, &doc, own, rep, fixedNow())
	if sum.RiskDistribution["low"] != 1 || !sum.SyntheticDataPresent {
		t.Fatalf("unexpected summary: %+v", sum)
	}
	logText := FormatValidationLog(rep)
	if !strings.Contains(logText, "Schema Validation Errors") || !strings.Contains(logText, "Semantic Validation Errors") || !strings.Contains(logText, "Warnings") {
		t.Fatalf("unexpected log text: %s", logText)
	}
}

func TestExtraEdgeCasesAndErrorPaths(t *testing.T) {
	dir := t.TempDir()

	// Asset properties with missing owner (unmapped), environment, criticality, tier0.
	props := buildAssetProperties(AssetEntry{AssetID: "a-unmapped", Environment: "dev", Criticality: "high", Tier0: true})
	var sawUnmapped, sawTier0 bool
	for _, p := range props {
		if p.Name == "cryptobom:ownership-status" && p.Value == OwnerUnmapped {
			sawUnmapped = true
		}
		if p.Name == "cryptobom:tier0" && p.Value == "true" {
			sawTier0 = true
		}
	}
	if !sawUnmapped || !sawTier0 {
		t.Fatalf("expected unmapped and tier0 properties, got %+v", props)
	}

	// buildOccurrences fallback when EvidenceOccs is empty and when location is empty.
	if got := buildOccurrences(Finding{Source: "ast", NormalizedLocation: "x.py:5"}); len(got) != 1 || got[0].Line == nil || *got[0].Line != 5 {
		t.Fatalf("unexpected fallback occurrences: %+v", got)
	}
	if got := buildOccurrences(Finding{}); got != nil {
		t.Fatalf("expected nil occurrences for empty location, got %+v", got)
	}
	if ContainsSensitiveMaterial("") {
		t.Fatal("empty string should not match sensitive material")
	}

	// hasOccurrence with matching and differing offset/symbol/line.
	o1 := Occurrence{Location: "a", Line: iPtr(1), Offset: iPtr(10), Symbol: "s1"}
	o2 := Occurrence{Location: "a", Line: iPtr(2), Offset: iPtr(10), Symbol: "s1"}
	o3 := Occurrence{Location: "a", Line: iPtr(1), Offset: iPtr(20), Symbol: "s1"}
	if !hasOccurrence([]Occurrence{o1}, o1) || hasOccurrence([]Occurrence{o1}, o2) || hasOccurrence([]Occurrence{o1}, o3) {
		t.Fatal("unexpected hasOccurrence comparison")
	}

	// WriteAtomic error paths.
	if err := WriteAtomic("", []byte("x")); err == nil {
		t.Fatal("expected error for empty target path")
	}
	if _, err := ExportJSON(filepath.Join(dir, "bad.json"), make(chan int)); err == nil {
		t.Fatal("expected marshal error for channel")
	}

	// Extra NormalizeAlgorithmDetails aliases.
	for in, want := range map[string]string{
		"AES-GCM":  "AES",
		"SHA-384":  "SHA-384",
		"SHA-512":  "SHA-512",
		"SHA3-256": "SHA3-256",
		"SHA3-384": "SHA3-384",
		"SHA3-512": "SHA3-512",
		"ECDSA":    "ECDSA",
		"Ed25519":  "Ed25519",
		"DH":       "DH",
		"bcrypt":   "bcrypt",
		"TLSv1.1":  "TLSv1.1",
		"TLSv1.0":  "TLSv1.0",
		"3DES-CBC": "3DES",
		"   ":      "",
	} {
		if got := NormalizeAlgorithm(in); got != want {
			t.Errorf("NormalizeAlgorithm(%q) = %q, want %q", in, got, want)
		}
	}

	// Extra ParseLocation edge cases.
	if !isNetworkEndpoint("127.0.0.1:443", "ast") || !isNetworkEndpoint("[::1]:443", "ast") || !isNetworkEndpoint("::1", "ast") {
		t.Fatal("expected network endpoint detection")
	}
	if pl := ParseLocation("localhost:8443", "binary", nil); !pl.IsEndpoint || pl.Line != nil {
		t.Fatalf("expected localhost:8443 as endpoint, got %+v", pl)
	}
	if pl := ParseLocation("app.py:12", "ast", iPtr(12)); pl.Location != "app.py" || pl.Line == nil || *pl.Line != 12 {
		t.Fatalf("unexpected explicit-line parse: %+v", pl)
	}
	if pl := ParseLocation("docker://sha256:abcd", "binary", iPtr(0)); !pl.IsDocker || pl.Line == nil {
		t.Fatalf("unexpected docker parse: %+v", pl)
	}
	if pl := ParseLocation("a:b", "ast", nil); pl.Line != nil {
		t.Fatalf("non-numeric suffix should not parse line: %+v", pl)
	}

	// Extra loader error paths across standard, baseline, M2 API, binary report, envelope.
	loaderBad := map[string]string{
		"empty_path":     "",
		"std_bad_cert":   `[{"source":"ast","algorithm":"RSA","key_size":null,"location":"a.py:1","service":null,"confidence":"high","certificate":"bad"}]`,
		"std_bad_mat":    `[{"source":"ast","algorithm":"RSA","key_size":null,"location":"a.py:1","service":null,"confidence":"high","crypto_material":"bad"}]`,
		"std_bad_risk":   `[{"source":"ast","algorithm":"RSA","key_size":null,"location":"a.py:1","service":null,"confidence":"high","risk":123}]`,
		"std_bad_owner":  `[{"source":"ast","algorithm":"RSA","key_size":null,"location":"a.py:1","service":null,"confidence":"high","owner":123}]`,
		"std_bad_runid":  `[{"source":"ast","algorithm":"RSA","key_size":null,"location":"a.py:1","service":null,"confidence":"high","run_id":123}]`,
		"std_bad_id":     `[{"source":"ast","algorithm":"RSA","key_size":null,"location":"a.py:1","service":null,"confidence":"high","id":123}]`,
		"std_bad_fid":    `[{"source":"ast","algorithm":"RSA","key_size":null,"location":"a.py:1","service":null,"confidence":"high","finding_id":123}]`,
		"std_bad_aid":    `[{"source":"ast","algorithm":"RSA","key_size":null,"location":"a.py:1","service":null,"confidence":"high","asset_id":123}]`,
		"std_bad_aname":  `[{"source":"ast","algorithm":"RSA","key_size":null,"location":"a.py:1","service":null,"confidence":"high","asset_name":123}]`,
		"std_bad_app":    `[{"source":"ast","algorithm":"RSA","key_size":null,"location":"a.py:1","service":null,"confidence":"high","application":123}]`,
		"std_bad_env":    `[{"source":"ast","algorithm":"RSA","key_size":null,"location":"a.py:1","service":null,"confidence":"high","environment":123}]`,
		"std_bad_reason": `[{"source":"ast","algorithm":"RSA","key_size":null,"location":"a.py:1","service":null,"confidence":"high","reason":123}]`,
		"std_bad_repl":   `[{"source":"ast","algorithm":"RSA","key_size":null,"location":"a.py:1","service":null,"confidence":"high","replacement":123}]`,
		"std_bad_rem":    `[{"source":"ast","algorithm":"RSA","key_size":null,"location":"a.py:1","service":null,"confidence":"high","remediation_status":123}]`,
		"std_bad_crit":   `[{"source":"ast","algorithm":"RSA","key_size":null,"location":"a.py:1","service":null,"confidence":"high","criticality":123}]`,
		"std_bad_mode":   `[{"source":"ast","algorithm":"RSA","key_size":null,"location":"a.py:1","service":null,"confidence":"high","mode":123}]`,
		"std_bad_pad":    `[{"source":"ast","algorithm":"RSA","key_size":null,"location":"a.py:1","service":null,"confidence":"high","padding":123}]`,
		"std_bad_params": `[{"source":"ast","algorithm":"RSA","key_size":null,"location":"a.py:1","service":null,"confidence":"high","parameters":123}]`,
		"std_bad_curve":  `[{"source":"ast","algorithm":"RSA","key_size":null,"location":"a.py:1","service":null,"confidence":"high","curve":123}]`,
		"std_bad_oid":    `[{"source":"ast","algorithm":"RSA","key_size":null,"location":"a.py:1","service":null,"confidence":"high","oid":123}]`,
		"std_bad_ptype":  `[{"source":"ast","algorithm":"RSA","key_size":null,"location":"a.py:1","service":null,"confidence":"high","protocol_type":123}]`,
		"std_bad_pver":   `[{"source":"ast","algorithm":"RSA","key_size":null,"location":"a.py:1","service":null,"confidence":"high","protocol_version":123}]`,
		"std_bad_line":   `[{"source":"ast","algorithm":"RSA","key_size":null,"location":"a.py:1","service":null,"confidence":"high","line":"bad"}]`,
		"std_bad_off":    `[{"source":"ast","algorithm":"RSA","key_size":null,"location":"a.py:1","service":null,"confidence":"high","offset":"bad"}]`,
		"std_bad_sym":    `[{"source":"ast","algorithm":"RSA","key_size":null,"location":"a.py:1","service":null,"confidence":"high","symbol":123}]`,
		"std_bad_ctx":    `[{"source":"ast","algorithm":"RSA","key_size":null,"location":"a.py:1","service":null,"confidence":"high","context":123}]`,
		"std_bad_syn":    `[{"source":"ast","algorithm":"RSA","key_size":null,"location":"a.py:1","service":null,"confidence":"high","synthetic":"yes"}]`,
		"std_bad_read":   `[{"source":"ast","algorithm":"RSA","key_size":null,"location":"a.py:1","service":null,"confidence":"high","readiness_score":"bad"}]`,
		"m1_no_alg":      `[{"file":"x.py","line":1,"key_size":null}]`,
		"m1_bad_line":    `[{"file":"x.py","line":"bad","algorithm":"MD5","key_size":null}]`,
		"m1_bad_conf":    `[{"file":"x.py","line":1,"algorithm":"MD5","key_size":null,"confidence":"nope"}]`,
		"m2_no_loc":      `[{"source_type":"tls","algorithm":"TLSv1.3","key_size":null}]`,
		"m2_bad_src":     `[{"source_type":123,"evidence_location":"x","algorithm":"MD5","key_size":null}]`,
		"m2_bad_conf":    `[{"source_type":"tls","evidence_location":"x","algorithm":"MD5","key_size":null,"confidence":"bad"}]`,
		"bin_no_alg":     `{"file":"bin/x","is_elf":true,"findings":[{"category":"sym","indicator":"X","confidence":"high"}]}`,
		"bin_bad_conf":   `{"file":"bin/x","is_elf":true,"findings":[{"category":"sym","algorithm":"MD5","indicator":"X","confidence":"bad"}]}`,
		"env_bad_run":    `{"run":"bad","findings":[]}`,
		"env_bad_runid":  `{"run_id":123,"findings":[]}`,
		"env_bad_list":   `{"run_id":"R1","findings":"bad"}`,
	}
	for name, content := range loaderBad {
		if name == "empty_path" {
			if _, _, err := LoadFindings("", "ast"); err == nil {
				t.Fatal("expected error for empty path")
			}
			continue
		}
		p := writeTempJSON(t, dir, name+".json", content)
		if _, _, err := LoadFindings(p, "ast"); err == nil {
			t.Errorf("case %s: expected error", name)
		}
	}

	// RunGenerate RequireAllSources + Strict + conflicting run IDs.
	if _, err := RunGenerate(GenerateOptions{RequireAllSources: true, OutputPath: filepath.Join(dir, "req.json")}); err == nil {
		t.Fatal("expected RequireAllSources error")
	}
	rA := writeTempJSON(t, dir, "ra.json", `[{"run_id":"A","source":"ast","algorithm":"MD5","key_size":null,"location":"a.py:1","service":null,"confidence":"high"}]`)
	rB := writeTempJSON(t, dir, "rb.json", `[{"run_id":"B","source":"tls","algorithm":"TLSv1.3","key_size":null,"location":"1.2.3.4:443","service":null,"confidence":"high"}]`)
	if _, err := RunGenerate(GenerateOptions{ASTPath: rA, TLSPath: rB, Validate: true}); err == nil {
		t.Fatal("expected RunGenerate error on mixed run IDs")
	}
	if _, err := RunGenerate(GenerateOptions{ASTPath: rA, Strict: true, Validate: true, OutputPath: filepath.Join(dir, "strict_out.json")}); err == nil {
		t.Fatal("expected strict mode failure due to unmapped owner warning")
	}
	if _, err := RunValidateOnly(ValidateOptions{CBOMPath: filepath.Join(dir, "missing_cbom.json")}); err == nil {
		t.Fatal("expected RunValidateOnly error for missing file")
	}
	// Resolve schema dir error when explicit path does not exist.
	if _, err := resolveSchemaDir(filepath.Join(dir, "no-such-dir")); err == nil {
		t.Fatal("expected error for nonexistent schema dir")
	}

	// Verify duplicate occurrence bom-ref detection and RunGenerate with empty-file path.
	dupOccDoc := `{"$schema":"http://cyclonedx.org/schema/bom-1.6.schema.json","bomFormat":"CycloneDX","specVersion":"1.6","serialNumber":"urn:uuid:00000000-0000-4000-8000-000000000001","version":1,"metadata":{"timestamp":"2026-12-29T00:00:00Z","tools":{"components":[{"type":"application","name":"CryptoBOM-Guard","version":"1.0.0"}]}},"components":[{"type":"cryptographic-asset","bom-ref":"c-1","name":"MD5","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"hash"}},"evidence":{"occurrences":[{"bom-ref":"occ-1","location":"a.py"},{"bom-ref":"occ-1","location":"b.py"}]}}]}`
	if vr := ValidateCBOM([]byte(dupOccDoc), "", nil, false, false); vr.SemanticStatus != StatusFail {
		t.Fatalf("expected semantic FAIL for duplicate occurrence bom-ref, got %+v", vr)
	}

	// Verify mergeStringField fills empty target without recording a conflict.
	mA := []Finding{{RunID: "RF", Source: "ast", AssetID: "a-new", AssetName: "Asset X", Algorithm: "AES", KeySize: iPtr(128), Location: "m.py:1", Confidence: "high"}}
	mB := []Finding{{RunID: "RF", Source: "ast", AssetID: "a-new", AssetName: "Asset X", Algorithm: "AES", KeySize: iPtr(128), Location: "m.py:1", Confidence: "high", Owner: "new-owner", Environment: "staging", Criticality: "medium", RemediationStatus: "planned", Application: "app-x"}}
	mRes, err := MergeFindings("RF", mA, mB)
	if err != nil || len(mRes.Conflicts) != 0 || mRes.DuplicatesRemoved != 1 || mRes.Findings[0].Owner != "new-owner" || mRes.Findings[0].Environment != "staging" {
		t.Fatalf("expected clean fill without conflicts, got %+v err=%v", mRes, err)
	}
	if _, _, err := LoadFindings(writeTempJSON(t, dir, "m2_no_risk.json", `[{"source_type":"binary","evidence_location":"b","algorithm":"DES","key_size":56,"risk":123}]`), "binary"); err == nil {
		t.Fatal("expected error for non-string risk in M2 adapter")
	}
	if _, _, err := LoadFindings(writeTempJSON(t, dir, "m2_bad_fix.json", `[{"source_type":"binary","evidence_location":"b","algorithm":"DES","key_size":56,"fix_status":123}]`), "binary"); err == nil {
		t.Fatal("expected error for non-string fix_status in M2 adapter")
	}
	if _, _, err := LoadFindings(writeTempJSON(t, dir, "m2_bad_sens.json", `[{"source_type":"binary","evidence_location":"b","algorithm":"DES","key_size":56,"data_sensitivity":123}]`), "binary"); err == nil {
		t.Fatal("expected error for non-string data_sensitivity in M2 adapter")
	}
	if _, _, err := LoadFindings(writeTempJSON(t, dir, "m2_bad_rlev.json", `[{"source_type":"binary","evidence_location":"b","algorithm":"DES","key_size":56,"risk_level":123}]`), "binary"); err == nil {
		t.Fatal("expected error for non-string risk_level in M2 adapter")
	}
	if _, _, err := LoadFindings(writeTempJSON(t, dir, "m2_bad_owner.json", `[{"source_type":"binary","evidence_location":"b","algorithm":"DES","key_size":56,"owner":123}]`), "binary"); err == nil {
		t.Fatal("expected error for non-string owner in M2 adapter")
	}
	if _, _, err := LoadFindings(writeTempJSON(t, dir, "m2_bad_asset.json", `[{"source_type":"binary","evidence_location":"b","algorithm":"DES","key_size":56,"asset":123}]`), "binary"); err == nil {
		t.Fatal("expected error for non-string asset in M2 adapter")
	}
	if _, _, err := LoadFindings(writeTempJSON(t, dir, "m1_bad_mode.json", `[{"file":"a.py","line":1,"algorithm":"AES","mode":123}]`), "ast"); err == nil {
		t.Fatal("expected error for non-string mode in M1 adapter")
	}
	if _, _, err := LoadFindings(writeTempJSON(t, dir, "m1_bad_pad.json", `[{"file":"a.py","line":1,"algorithm":"RSA","padding":123}]`), "ast"); err == nil {
		t.Fatal("expected error for non-string padding in M1 adapter")
	}
	if _, _, err := LoadFindings(writeTempJSON(t, dir, "m1_bad_ind.json", `[{"file":"a.py","line":1,"algorithm":"MD5","indicator":123}]`), "ast"); err == nil {
		t.Fatal("expected error for non-string indicator in M1 adapter")
	}
	if _, _, err := LoadFindings(writeTempJSON(t, dir, "m1_bad_svc.json", `[{"file":"a.py","line":1,"algorithm":"MD5","service":123}]`), "ast"); err == nil {
		t.Fatal("expected error for non-string service in M1 adapter")
	}
	if _, _, err := LoadFindings(writeTempJSON(t, dir, "m1_bad_ks.json", `[{"file":"a.py","line":1,"algorithm":"RSA","key_size":"bad"}]`), "ast"); err == nil {
		t.Fatal("expected error for non-int key_size in M1 adapter")
	}
	if _, _, err := LoadFindings(writeTempJSON(t, dir, "m1_bad_file.json", `[{"file":123,"line":1,"algorithm":"MD5"}]`), "ast"); err == nil {
		t.Fatal("expected error for non-string file in M1 adapter")
	}
}
