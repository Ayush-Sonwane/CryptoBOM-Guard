package cbom

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// LoadFindings loads, strictly validates, and decodes a findings JSON file into canonical Findings.
// It supports:
//   - Standard CryptoBOM-Guard JSON arrays (frozen 6-field schema + optional enriched fields)
//   - Member 2 binary-scanner ScanReport objects ({file, is_elf, findings: [...]})
//   - Member 1 ast-scanner baseline arrays ({file, line, algorithm, mode, padding, key_size, indicator})
//   - Member 2 API run response objects ({run, findings: [...]})
//
// Explicit missing files, malformed JSON, JSON null, and invalid field types are rejected.
// A valid empty JSON array `[]` succeeds with 0 findings.
func LoadFindings(path string, defaultSource string) ([]Finding, SourceLoadResult, error) {
	res := SourceLoadResult{
		SourceName: defaultSource,
		Path:       path,
	}
	if strings.TrimSpace(path) == "" {
		return nil, res, fmt.Errorf("input path is empty")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, res, fmt.Errorf("read findings file %q: %w", path, err)
	}
	return ParseFindingsBytes(raw, path, defaultSource)
}

// ParseFindingsBytes parses findings JSON bytes with strict validation and format detection.
func ParseFindingsBytes(raw []byte, path string, defaultSource string) ([]Finding, SourceLoadResult, error) {
	res := SourceLoadResult{
		SourceName: defaultSource,
		Path:       path,
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, res, fmt.Errorf("empty JSON content in %q", path)
	}
	// Reject bare null or non-array/non-object JSON roots.
	if bytes.Equal(trimmed, []byte("null")) {
		return nil, res, fmt.Errorf("invalid findings payload in %q: expected JSON array or object, got null", path)
	}

	var rawItems []json.RawMessage
	switch trimmed[0] {
	case '[':
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		if err := dec.Decode(&rawItems); err != nil {
			return nil, res, fmt.Errorf("malformed JSON array in %q: %w", path, err)
		}
		if err := ensureEOF(dec); err != nil {
			return nil, res, fmt.Errorf("trailing data in JSON file %q: %w", path, err)
		}
		if len(rawItems) == 0 {
			res.Format = "findings-array"
			res.Count = 0
			return []Finding{}, res, nil
		}
		return decodeFindingArray(rawItems, defaultSource, path, res)

	case '{':
		// Check whether this is Member 2's binary-scanner ScanReport or API run envelope.
		var obj map[string]json.RawMessage
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		if err := dec.Decode(&obj); err != nil {
			return nil, res, fmt.Errorf("malformed JSON object in %q: %w", path, err)
		}
		if err := ensureEOF(dec); err != nil {
			return nil, res, fmt.Errorf("trailing data in JSON file %q: %w", path, err)
		}
		if _, hasFile := obj["file"]; hasFile {
			if _, hasFindings := obj["findings"]; hasFindings {
				return decodeBinaryScanReport(trimmed, defaultSource, path, res)
			}
		}
		if _, hasFindings := obj["findings"]; hasFindings {
			return decodeRunEnvelope(obj, defaultSource, path, res)
		}
		return nil, res, fmt.Errorf("unsupported JSON object format in %q: expected array of findings, binary scan report, or run envelope", path)

	default:
		return nil, res, fmt.Errorf("invalid findings JSON in %q: expected array or object", path)
	}
}

func ensureEOF(dec *json.Decoder) error {
	var extra interface{}
	err := dec.Decode(&extra)
	if err == io.EOF {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("unexpected trailing JSON token")
}

func decodeFindingArray(items []json.RawMessage, defaultSource, path string, res SourceLoadResult) ([]Finding, SourceLoadResult, error) {
	findings := make([]Finding, 0, len(items))
	runIDSet := make(map[string]bool)
	formatSeen := "standard"

	for i, item := range items {
		trimmed := bytes.TrimSpace(item)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return nil, res, fmt.Errorf("%s[%d]: expected JSON object", path, i)
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return nil, res, fmt.Errorf("%s[%d]: malformed JSON object: %w", path, i, err)
		}

		var f Finding
		var err error
		if isMember1BaselineObject(obj) {
			formatSeen = "ast-baseline"
			f, err = decodeMember1BaselineItem(obj, defaultSource, fmt.Sprintf("%s[%d]", path, i))
		} else if isMember2APIObject(obj) {
			formatSeen = "member2-api"
			f, err = decodeMember2APIItem(obj, defaultSource, fmt.Sprintf("%s[%d]", path, i))
		} else {
			f, err = decodeStandardItem(obj, defaultSource, fmt.Sprintf("%s[%d]", path, i))
		}
		if err != nil {
			return nil, res, err
		}
		if f.RunID != "" {
			runIDSet[f.RunID] = true
		}
		findings = append(findings, f)
	}

	res.Format = formatSeen
	res.Count = len(findings)
	res.RunIDs = sortedKeys(runIDSet)
	return findings, res, nil
}

func isMember1BaselineObject(obj map[string]json.RawMessage) bool {
	_, hasFile := obj["file"]
	_, hasSource := obj["source"]
	_, hasSourceType := obj["source_type"]
	return hasFile && !hasSource && !hasSourceType
}

func isMember2APIObject(obj map[string]json.RawMessage) bool {
	_, hasSourceType := obj["source_type"]
	_, hasEvLoc := obj["evidence_location"]
	return hasSourceType || hasEvLoc
}

func decodeStandardItem(obj map[string]json.RawMessage, defaultSource, label string) (Finding, error) {
	var f Finding
	var err error

	if f.Source, err = getString(obj, "source", label, false); err != nil {
		return f, err
	}
	if strings.TrimSpace(f.Source) == "" {
		f.Source = defaultSource
	}
	if strings.TrimSpace(f.Source) == "" {
		return f, fmt.Errorf("%s.source: required non-empty string", label)
	}
	f.Source = NormalizeSource(f.Source)

	if f.Algorithm, err = getString(obj, "algorithm", label, true); err != nil {
		return f, err
	}
	if f.KeySize, err = getNullableInt(obj, "key_size", label); err != nil {
		return f, err
	}
	if f.Location, err = getString(obj, "location", label, true); err != nil {
		return f, err
	}
	if f.Service, err = getNullableString(obj, "service", label); err != nil {
		return f, err
	}
	if f.Confidence, err = getConfidence(obj, "confidence", label, true); err != nil {
		return f, err
	}

	// Optional enriched fields.
	if f.ID, err = getString(obj, "id", label, false); err != nil {
		return f, err
	}
	if f.FindingID, err = getString(obj, "finding_id", label, false); err != nil {
		return f, err
	}
	if f.RunID, err = getString(obj, "run_id", label, false); err != nil {
		return f, err
	}
	if f.AssetID, err = getString(obj, "asset_id", label, false); err != nil {
		return f, err
	}
	if f.AssetName, err = getString(obj, "asset_name", label, false); err != nil {
		return f, err
	}
	if f.Application, err = getString(obj, "application", label, false); err != nil {
		return f, err
	}
	if f.Environment, err = getString(obj, "environment", label, false); err != nil {
		return f, err
	}
	if f.Owner, err = getString(obj, "owner", label, false); err != nil {
		return f, err
	}
	if f.Risk, err = getString(obj, "risk", label, false); err != nil {
		return f, err
	}
	if f.RiskScore, err = getNullableFloat(obj, "risk_score", label); err != nil {
		return f, err
	}
	if f.ReadinessScore, err = getNullableFloat(obj, "readiness_score", label); err != nil {
		return f, err
	}
	if f.Reason, err = getString(obj, "reason", label, false); err != nil {
		return f, err
	}
	if f.Replacement, err = getString(obj, "replacement", label, false); err != nil {
		return f, err
	}
	if f.RemediationStatus, err = getString(obj, "remediation_status", label, false); err != nil {
		return f, err
	}
	if f.Criticality, err = getString(obj, "criticality", label, false); err != nil {
		return f, err
	}
	if f.Tier0, err = getNullableBool(obj, "tier0", label); err != nil {
		return f, err
	}
	if f.Dependencies, err = getStringSlice(obj, "dependencies", label); err != nil {
		return f, err
	}
	if f.AssetType, err = getString(obj, "asset_type", label, false); err != nil {
		return f, err
	}
	if f.Mode, err = getString(obj, "mode", label, false); err != nil {
		return f, err
	}
	if f.Padding, err = getString(obj, "padding", label, false); err != nil {
		return f, err
	}
	if f.Parameters, err = getString(obj, "parameters", label, false); err != nil {
		return f, err
	}
	if f.Curve, err = getString(obj, "curve", label, false); err != nil {
		return f, err
	}
	if f.OID, err = getString(obj, "oid", label, false); err != nil {
		return f, err
	}
	if f.ProtocolType, err = getString(obj, "protocol_type", label, false); err != nil {
		return f, err
	}
	if f.ProtocolVer, err = getString(obj, "protocol_version", label, false); err != nil {
		return f, err
	}
	if f.Line, err = getNullableInt(obj, "line", label); err != nil {
		return f, err
	}
	if f.Offset, err = getNullableInt(obj, "offset", label); err != nil {
		return f, err
	}
	if f.Symbol, err = getString(obj, "symbol", label, false); err != nil {
		return f, err
	}
	if f.Context, err = getString(obj, "context", label, false); err != nil {
		return f, err
	}
	if f.Synthetic, err = getBool(obj, "synthetic", label); err != nil {
		return f, err
	}
	if rawCert, ok := obj["certificate"]; ok && !isJSONNull(rawCert) {
		var cm CertificateMeta
		if err := json.Unmarshal(rawCert, &cm); err != nil {
			return f, fmt.Errorf("%s.certificate: invalid object: %w", label, err)
		}
		f.Certificate = &cm
	}
	if rawMat, ok := obj["crypto_material"]; ok && !isJSONNull(rawMat) {
		var mm CryptoMaterialMeta
		if err := json.Unmarshal(rawMat, &mm); err != nil {
			return f, fmt.Errorf("%s.crypto_material: invalid object: %w", label, err)
		}
		f.CryptoMaterial = &mm
	}
	return f, nil
}

func decodeBinaryScanReport(raw []byte, defaultSource, path string, res SourceLoadResult) ([]Finding, SourceLoadResult, error) {
	type binFinding struct {
		Category   string `json:"category"`
		Algorithm  string `json:"algorithm"`
		Indicator  string `json:"indicator"`
		Confidence string `json:"confidence"`
		Offset     *int   `json:"offset"`
		KeySize    *int   `json:"key_size"`
	}
	type binReport struct {
		File     string       `json:"file"`
		IsELF    bool         `json:"is_elf"`
		RunID    string       `json:"run_id"`
		Findings []binFinding `json:"findings"`
	}
	var report binReport
	if err := json.Unmarshal(raw, &report); err != nil {
		return nil, res, fmt.Errorf("malformed binary scan report in %q: %w", path, err)
	}
	src := defaultSource
	if src == "" {
		src = "binary"
	}
	out := make([]Finding, 0, len(report.Findings))
	for i, bf := range report.Findings {
		if strings.TrimSpace(bf.Algorithm) == "" {
			return nil, res, fmt.Errorf("%s.findings[%d].algorithm: required non-empty string", path, i)
		}
		conf, err := NormalizeConfidence(bf.Confidence)
		if err != nil {
			return nil, res, fmt.Errorf("%s.findings[%d].confidence: %w", path, i, err)
		}
		loc := report.File
		if bf.Offset != nil {
			loc = fmt.Sprintf("%s:0x%x", report.File, *bf.Offset)
		}
		out = append(out, Finding{
			Source:     src,
			Algorithm:  bf.Algorithm,
			KeySize:    copyIntPtr(bf.KeySize),
			Location:   loc,
			Confidence: conf,
			RunID:      report.RunID,
			Offset:     copyIntPtr(bf.Offset),
			Symbol:     bf.Indicator,
			Context:    bf.Category,
		})
	}
	res.Format = "binary-scan-report"
	res.Count = len(out)
	if report.RunID != "" {
		res.RunIDs = []string{report.RunID}
	}
	return out, res, nil
}

func decodeMember1BaselineItem(obj map[string]json.RawMessage, defaultSource, label string) (Finding, error) {
	var f Finding
	var err error
	f.Source = defaultSource
	if f.Source == "" {
		f.Source = "ast"
	}
	file, err := getString(obj, "file", label, true)
	if err != nil {
		return f, err
	}
	line, err := getNullableInt(obj, "line", label)
	if err != nil {
		return f, err
	}
	if line != nil && *line > 0 {
		f.Location = fmt.Sprintf("%s:%d", file, *line)
		f.Line = line
	} else {
		f.Location = file
	}
	if f.Algorithm, err = getString(obj, "algorithm", label, true); err != nil {
		return f, err
	}
	if f.KeySize, err = getNullableInt(obj, "key_size", label); err != nil {
		return f, err
	}
	if f.Service, err = getNullableString(obj, "service", label); err != nil {
		return f, err
	}
	if f.Mode, err = getString(obj, "mode", label, false); err != nil {
		return f, err
	}
	if f.Padding, err = getString(obj, "padding", label, false); err != nil {
		return f, err
	}
	if f.Symbol, err = getString(obj, "indicator", label, false); err != nil {
		return f, err
	}
	if conf, ok := obj["confidence"]; ok && !isJSONNull(conf) {
		if f.Confidence, err = getConfidence(obj, "confidence", label, false); err != nil {
			return f, err
		}
	} else {
		// Member 1 baseline entries omit confidence; default to medium and preserve lack of explicit claim.
		f.Confidence = "medium"
	}
	return f, nil
}

func decodeMember2APIItem(obj map[string]json.RawMessage, defaultSource, label string) (Finding, error) {
	var f Finding
	var err error
	src, err := getString(obj, "source_type", label, false)
	if err != nil {
		return f, err
	}
	if src == "" {
		src, err = getString(obj, "source", label, false)
		if err != nil {
			return f, err
		}
	}
	if src == "" {
		src = defaultSource
	}
	if src == "" {
		return f, fmt.Errorf("%s.source_type: required non-empty string", label)
	}
	f.Source = NormalizeSource(src)

	if f.FindingID, err = getString(obj, "finding_id", label, false); err != nil {
		return f, err
	}
	if f.RunID, err = getString(obj, "run_id", label, false); err != nil {
		return f, err
	}
	if f.AssetName, err = getString(obj, "asset", label, false); err != nil {
		return f, err
	}
	if f.Owner, err = getString(obj, "owner", label, false); err != nil {
		return f, err
	}
	loc, err := getString(obj, "evidence_location", label, false)
	if err != nil {
		return f, err
	}
	if loc == "" {
		loc, err = getString(obj, "location", label, true)
		if err != nil {
			return f, err
		}
	}
	f.Location = loc
	if f.Algorithm, err = getString(obj, "algorithm", label, true); err != nil {
		return f, err
	}
	if f.KeySize, err = getNullableInt(obj, "key_size", label); err != nil {
		return f, err
	}
	if f.Service, err = getNullableString(obj, "service", label); err != nil {
		return f, err
	}
	if f.Confidence, err = getConfidence(obj, "confidence", label, false); err != nil {
		return f, err
	}
	if f.Confidence == "" {
		f.Confidence = "medium"
	}
	if f.Risk, err = getString(obj, "risk_level", label, false); err != nil {
		return f, err
	}
	if f.Risk == "" {
		if f.Risk, err = getString(obj, "risk", label, false); err != nil {
			return f, err
		}
	}
	if f.RiskScore, err = getNullableFloat(obj, "risk_score", label); err != nil {
		return f, err
	}
	if f.ReadinessScore, err = getNullableFloat(obj, "readiness_score", label); err != nil {
		return f, err
	}
	if f.RemediationStatus, err = getString(obj, "fix_status", label, false); err != nil {
		return f, err
	}
	if f.Criticality, err = getString(obj, "data_sensitivity", label, false); err != nil {
		return f, err
	}
	return f, nil
}

func decodeRunEnvelope(obj map[string]json.RawMessage, defaultSource, path string, res SourceLoadResult) ([]Finding, SourceLoadResult, error) {
	var runID string
	if rawRun, ok := obj["run"]; ok && !isJSONNull(rawRun) {
		var runMeta struct {
			RunID string `json:"run_id"`
		}
		if err := json.Unmarshal(rawRun, &runMeta); err != nil {
			return nil, res, fmt.Errorf("%s.run: invalid object: %w", path, err)
		}
		runID = runMeta.RunID
	}
	if rawRunID, ok := obj["run_id"]; ok && !isJSONNull(rawRunID) {
		if err := json.Unmarshal(rawRunID, &runID); err != nil {
			return nil, res, fmt.Errorf("%s.run_id: expected string", path)
		}
	}
	var items []json.RawMessage
	if err := json.Unmarshal(obj["findings"], &items); err != nil {
		return nil, res, fmt.Errorf("%s.findings: expected JSON array: %w", path, err)
	}
	findings, res, err := decodeFindingArray(items, defaultSource, path, res)
	if err != nil {
		return nil, res, err
	}
	runIDSet := make(map[string]bool)
	for _, id := range res.RunIDs {
		runIDSet[id] = true
	}
	if runID != "" {
		runIDSet[runID] = true
		for i := range findings {
			if findings[i].RunID == "" {
				findings[i].RunID = runID
			}
		}
	}
	res.Format = "run-envelope"
	res.RunIDs = sortedKeys(runIDSet)
	return findings, res, nil
}

// LoadAssetInventory strictly loads an optional assets.json inventory file.
func LoadAssetInventory(path string) (*AssetInventory, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read asset inventory %q: %w", path, err)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, fmt.Errorf("asset inventory %q is empty or null", path)
	}

	var inv AssetInventory
	switch trimmed[0] {
	case '{':
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&inv); err != nil {
			return nil, fmt.Errorf("invalid asset inventory JSON in %q: %w", path, err)
		}
		if err := ensureEOF(dec); err != nil {
			return nil, fmt.Errorf("trailing data in asset inventory %q: %w", path, err)
		}
	case '[':
		var entries []AssetEntry
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&entries); err != nil {
			return nil, fmt.Errorf("invalid asset inventory array in %q: %w", path, err)
		}
		if err := ensureEOF(dec); err != nil {
			return nil, fmt.Errorf("trailing data in asset inventory %q: %w", path, err)
		}
		inv.Assets = entries
	default:
		return nil, fmt.Errorf("invalid asset inventory %q: expected JSON object or array", path)
	}

	seenIDs := make(map[string]bool)
	for i := range inv.Assets {
		a := &inv.Assets[i]
		a.AssetID = strings.TrimSpace(a.AssetID)
		a.AssetName = strings.TrimSpace(a.AssetName)
		if a.AssetID == "" {
			return nil, fmt.Errorf("%s.assets[%d].asset_id: required non-empty string", filepath.Base(path), i)
		}
		if a.AssetName == "" {
			a.AssetName = a.AssetID
		}
		if seenIDs[a.AssetID] {
			return nil, fmt.Errorf("%s.assets[%d].asset_id: duplicate asset_id %q", filepath.Base(path), i, a.AssetID)
		}
		seenIDs[a.AssetID] = true
		if a.Type == "" {
			a.Type = "application"
		}
	}
	return &inv, nil
}

// JSON field decoders enforcing strict types.

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func getString(obj map[string]json.RawMessage, key, label string, required bool) (string, error) {
	raw, ok := obj[key]
	if !ok || isJSONNull(raw) {
		if required {
			return "", fmt.Errorf("%s.%s: required string field missing or null", label, key)
		}
		return "", nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", fmt.Errorf("%s.%s: expected string, got %s", label, key, strings.TrimSpace(string(raw)))
	}
	if required && strings.TrimSpace(s) == "" {
		return "", fmt.Errorf("%s.%s: required string field must not be empty", label, key)
	}
	return s, nil
}

func getNullableString(obj map[string]json.RawMessage, key, label string) (*string, error) {
	raw, ok := obj[key]
	if !ok || isJSONNull(raw) {
		return nil, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("%s.%s: expected string or null, got %s", label, key, strings.TrimSpace(string(raw)))
	}
	return &s, nil
}

func getNullableInt(obj map[string]json.RawMessage, key, label string) (*int, error) {
	raw, ok := obj[key]
	if !ok || isJSONNull(raw) {
		return nil, nil
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || (trimmed[0] != '-' && (trimmed[0] < '0' || trimmed[0] > '9')) || bytes.ContainsAny(trimmed, ".eE") {
		return nil, fmt.Errorf("%s.%s: expected integer or null, got %s", label, key, string(trimmed))
	}
	var v int
	if err := json.Unmarshal(trimmed, &v); err != nil {
		return nil, fmt.Errorf("%s.%s: expected integer or null, got %s", label, key, string(trimmed))
	}
	if key == "key_size" && v < 0 {
		return nil, fmt.Errorf("%s.%s: key_size must not be negative (got %d)", label, key, v)
	}
	return &v, nil
}

func getNullableFloat(obj map[string]json.RawMessage, key, label string) (*float64, error) {
	raw, ok := obj[key]
	if !ok || isJSONNull(raw) {
		return nil, nil
	}
	var v float64
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, fmt.Errorf("%s.%s: expected number or null, got %s", label, key, strings.TrimSpace(string(raw)))
	}
	return &v, nil
}

func getNullableBool(obj map[string]json.RawMessage, key, label string) (*bool, error) {
	raw, ok := obj[key]
	if !ok || isJSONNull(raw) {
		return nil, nil
	}
	var v bool
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, fmt.Errorf("%s.%s: expected boolean or null, got %s", label, key, strings.TrimSpace(string(raw)))
	}
	return &v, nil
}

func getBool(obj map[string]json.RawMessage, key, label string) (bool, error) {
	b, err := getNullableBool(obj, key, label)
	if err != nil || b == nil {
		return false, err
	}
	return *b, nil
}

func getStringSlice(obj map[string]json.RawMessage, key, label string) ([]string, error) {
	raw, ok := obj[key]
	if !ok || isJSONNull(raw) {
		return nil, nil
	}
	var out []string
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("%s.%s: expected string array, got %s", label, key, strings.TrimSpace(string(raw)))
	}
	return out, nil
}

func getConfidence(obj map[string]json.RawMessage, key, label string, required bool) (string, error) {
	raw, ok := obj[key]
	if !ok || isJSONNull(raw) {
		if required {
			return "", fmt.Errorf("%s.%s: required confidence value missing or null", label, key)
		}
		return "", nil
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return "", fmt.Errorf("%s.%s: invalid string: %w", label, key, err)
		}
		c, err := NormalizeConfidence(s)
		if err != nil {
			return "", fmt.Errorf("%s.%s: %w", label, key, err)
		}
		return c, nil
	}
	// Accept numeric 0..1 confidence from Member 2 API payloads.
	var num float64
	if err := json.Unmarshal(trimmed, &num); err == nil {
		c, cerr := NumericConfidenceToLabel(num)
		if cerr != nil {
			return "", fmt.Errorf("%s.%s: %w", label, key, cerr)
		}
		return c, nil
	}
	return "", fmt.Errorf("%s.%s: expected confidence string (high/medium/low) or number in [0,1], got %s", label, key, string(trimmed))
}

func sortedKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
