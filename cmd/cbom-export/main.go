package main

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Finding accepts the frozen 6-field scanner output plus optional merged/scored fields.
type Finding struct {
	ID          string  `json:"id,omitempty"`
	Source      string  `json:"source"`
	Algorithm   string  `json:"algorithm"`
	KeySize     *int    `json:"key_size"`
	Location    string  `json:"location"`
	Service     *string `json:"service"`
	Confidence  string  `json:"confidence"`
	Risk        string  `json:"risk,omitempty"`
	Reason      string  `json:"reason,omitempty"`
	Replacement string  `json:"replacement,omitempty"`
}

// CBOM represents a CycloneDX 1.6 JSON Cryptography Bill of Materials.
type CBOM struct {
	BOMFormat    string      `json:"bomFormat"`
	SpecVersion  string      `json:"specVersion"`
	SerialNumber string      `json:"serialNumber"`
	Version      int         `json:"version"`
	Metadata     Metadata    `json:"metadata"`
	Components   []Component `json:"components"`
}

// Metadata describes when and by what tool the CBOM was generated.
type Metadata struct {
	Timestamp string   `json:"timestamp"`
	Tools     ToolInfo `json:"tools"`
}

// ToolInfo uses the CycloneDX 1.6 tools.components representation.
type ToolInfo struct {
	Components []ToolComponent `json:"components"`
}

// ToolComponent identifies CryptoBOM-Guard inside metadata.tools.
type ToolComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Component represents a single CycloneDX cryptographic-asset component.
type Component struct {
	Type             string           `json:"type"`
	BOMRef           string           `json:"bom-ref"`
	Name             string           `json:"name"`
	CryptoProperties CryptoProperties `json:"cryptoProperties"`
	Evidence         *Evidence        `json:"evidence,omitempty"`
	Properties       []Property       `json:"properties,omitempty"`
}

// CryptoProperties holds either algorithmProperties or protocolProperties.
type CryptoProperties struct {
	AssetType           string               `json:"assetType"`
	AlgorithmProperties *AlgorithmProperties `json:"algorithmProperties,omitempty"`
	ProtocolProperties  *ProtocolProperties  `json:"protocolProperties,omitempty"`
}

// AlgorithmProperties maps canonical algorithm metadata to CycloneDX 1.6 fields.
type AlgorithmProperties struct {
	Primitive              string   `json:"primitive"`
	ParameterSetIdentifier string   `json:"parameterSetIdentifier,omitempty"`
	CryptoFunctions        []string `json:"cryptoFunctions,omitempty"`
}

// ProtocolProperties maps TLS/SSL protocol versions to CycloneDX 1.6 fields.
type ProtocolProperties struct {
	Type    string `json:"type"`
	Version string `json:"version"`
}

// Evidence records where a cryptographic asset was detected.
type Evidence struct {
	Occurrences []Occurrence `json:"occurrences"`
}

// Occurrence is a single location/line entry inside evidence.occurrences.
type Occurrence struct {
	Location string `json:"location"`
	Line     *int   `json:"line,omitempty"`
}

// Property is a CycloneDX name/value metadata pair.
type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type mergeKey struct {
	algorithm  string
	hasKeySize bool
	keySize    int
	location   string
	service    string
}

func makeMergeKey(f Finding) mergeKey {
	k := mergeKey{
		algorithm: f.Algorithm,
		location:  f.Location,
	}
	if f.KeySize != nil {
		k.hasKeySize = true
		k.keySize = *f.KeySize
	}
	if f.Service != nil {
		k.service = *f.Service
	}
	return k
}

func confidenceRank(c string) int {
	switch strings.ToLower(strings.TrimSpace(c)) {
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

// NormalizeAlgorithm maps common scanner variants to canonical team names
// without altering unknown values.
func NormalizeAlgorithm(raw string) string {
	trimmed := strings.TrimSpace(raw)
	norm := strings.ToLower(trimmed)
	norm = strings.ReplaceAll(norm, " ", "")
	norm = strings.ReplaceAll(norm, "_", "")
	norm = strings.ReplaceAll(norm, "-", "")
	switch norm {
	case "md5":
		return "MD5"
	case "sha1":
		return "SHA-1"
	case "sha256":
		return "SHA-256"
	case "sha384":
		return "SHA-384"
	case "sha512":
		return "SHA-512"
	case "des":
		return "DES"
	case "3des", "desede", "tripledes", "tdes":
		return "3DES"
	case "aes":
		return "AES"
	case "rc4":
		return "RC4"
	case "chacha20", "chacha20poly1305":
		return "CHACHA20"
	case "null":
		return "NULL"
	case "rsa":
		return "RSA"
	case "ecdsa":
		return "ECDSA"
	case "ed25519":
		return "Ed25519"
	case "ecdh", "ecdhe":
		return "ECDH"
	case "dh", "dhe":
		return "DH"
	case "mlkem":
		return "ML-KEM"
	case "mldsa":
		return "ML-DSA"
	case "tlsv10":
		return "TLSv1.0"
	case "tlsv11":
		return "TLSv1.1"
	case "tlsv12":
		return "TLSv1.2"
	case "tlsv13":
		return "TLSv1.3"
	case "sslv3":
		return "SSLv3"
	default:
		return trimmed
	}
}

// MergeFindings normalizes algorithm names, deduplicates by
// (algorithm, key_size, location, service), sorts deterministically, and
// assigns stable IDs (F-001, F-002, ...).
func MergeFindings(lists ...[]Finding) ([]Finding, int) {
	merged := make([]Finding, 0)
	index := make(map[mergeKey]int)
	duplicates := 0

	for _, list := range lists {
		for _, f := range list {
			f.Algorithm = NormalizeAlgorithm(f.Algorithm)
			key := makeMergeKey(f)
			if idx, exists := index[key]; exists {
				duplicates++
				existing := &merged[idx]
				if confidenceRank(f.Confidence) > confidenceRank(existing.Confidence) {
					existing.Confidence = f.Confidence
				}
				if existing.Risk == "" && f.Risk != "" {
					existing.Risk = f.Risk
					existing.Reason = f.Reason
					existing.Replacement = f.Replacement
				}
				continue
			}
			index[key] = len(merged)
			merged = append(merged, f)
		}
	}

	sort.Slice(merged, func(i, j int) bool {
		a, b := merged[i], merged[j]
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		if a.Location != b.Location {
			return a.Location < b.Location
		}
		if a.Algorithm != b.Algorithm {
			return a.Algorithm < b.Algorithm
		}
		sa, sb := "", ""
		if a.Service != nil {
			sa = *a.Service
		}
		if b.Service != nil {
			sb = *b.Service
		}
		if sa != sb {
			return sa < sb
		}
		ka, kb := 0, 0
		if a.KeySize != nil {
			ka = *a.KeySize
		}
		if b.KeySize != nil {
			kb = *b.KeySize
		}
		return ka < kb
	})

	for i := range merged {
		merged[i].ID = fmt.Sprintf("F-%03d", i+1)
	}
	return merged, duplicates
}

// buildCryptoProperties maps canonical algorithm and protocol names to valid
// CycloneDX 1.6 assetType/primitive/protocolProperties values.
func buildCryptoProperties(alg string, keySize *int) CryptoProperties {
	switch alg {
	case "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3":
		return CryptoProperties{
			AssetType: "protocol",
			ProtocolProperties: &ProtocolProperties{
				Type:    "tls",
				Version: strings.TrimPrefix(alg, "TLSv"),
			},
		}
	case "SSLv3":
		return CryptoProperties{
			AssetType: "protocol",
			ProtocolProperties: &ProtocolProperties{
				Type:    "tls",
				Version: "3.0",
			},
		}
	}

	primitive := "other"
	var funcs []string
	switch alg {
	case "MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512":
		primitive = "hash"
		funcs = []string{"digest"}
	case "AES", "DES", "3DES":
		primitive = "block-cipher"
		funcs = []string{"encrypt", "decrypt"}
	case "RC4", "CHACHA20":
		primitive = "stream-cipher"
		funcs = []string{"encrypt", "decrypt"}
	case "RSA":
		primitive = "pke"
		funcs = []string{"encrypt", "decrypt", "sign", "verify"}
	case "ECDSA", "Ed25519", "ML-DSA":
		primitive = "signature"
		funcs = []string{"sign", "verify"}
	case "ECDH", "DH":
		primitive = "key-agree"
		funcs = []string{"keygen"}
	case "ML-KEM":
		primitive = "kem"
		funcs = []string{"encapsulate", "decapsulate"}
	}

	ap := &AlgorithmProperties{
		Primitive:       primitive,
		CryptoFunctions: funcs,
	}
	if keySize != nil {
		ap.ParameterSetIdentifier = strconv.Itoa(*keySize)
	}
	return CryptoProperties{
		AssetType:           "algorithm",
		AlgorithmProperties: ap,
	}
}

func splitLocationLine(loc string) (string, *int) {
	idx := strings.LastIndex(loc, ":")
	if idx <= 0 || idx == len(loc)-1 {
		return loc, nil
	}
	n, err := strconv.Atoi(loc[idx+1:])
	if err != nil || n <= 0 {
		return loc, nil
	}
	// Avoid splitting IPv4:port endpoints as file:line when the left side looks like an IP.
	left := loc[:idx]
	if isIPv4(left) || strings.HasPrefix(left, "[") {
		return loc, nil
	}
	return left, &n
}

func isIPv4(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		v, err := strconv.Atoi(p)
		if err != nil || v < 0 || v > 255 {
			return false
		}
	}
	return true
}

func uuidV4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// BuildCBOM converts merged findings into a CycloneDX 1.6 JSON document.
func BuildCBOM(findings []Finding, now time.Time) (CBOM, error) {
	uid, err := uuidV4()
	if err != nil {
		return CBOM{}, fmt.Errorf("generate serialNumber UUID: %w", err)
	}

	components := make([]Component, 0, len(findings))
	for _, f := range findings {
		name := f.Algorithm
		if f.KeySize != nil {
			name = fmt.Sprintf("%s-%d", f.Algorithm, *f.KeySize)
		}

		loc, line := splitLocationLine(f.Location)
		props := []Property{
			{Name: "cryptobom:source", Value: f.Source},
			{Name: "cryptobom:confidence", Value: f.Confidence},
		}
		if f.Service != nil && *f.Service != "" {
			props = append(props, Property{Name: "cryptobom:service", Value: *f.Service})
		}
		if f.Risk != "" {
			props = append(props, Property{Name: "cryptobom:risk", Value: f.Risk})
		}
		if f.Reason != "" {
			props = append(props, Property{Name: "cryptobom:reason", Value: f.Reason})
		}
		if f.Replacement != "" {
			props = append(props, Property{Name: "cryptobom:replacement", Value: f.Replacement})
		}

		components = append(components, Component{
			Type:             "cryptographic-asset",
			BOMRef:           f.ID,
			Name:             name,
			CryptoProperties: buildCryptoProperties(f.Algorithm, f.KeySize),
			Evidence: &Evidence{
				Occurrences: []Occurrence{{Location: loc, Line: line}},
			},
			Properties: props,
		})
	}

	return CBOM{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.6",
		SerialNumber: "urn:uuid:" + uid,
		Version:      1,
		Metadata: Metadata{
			Timestamp: now.UTC().Format(time.RFC3339),
			Tools: ToolInfo{
				Components: []ToolComponent{
					{
						Type:    "application",
						Name:    "CryptoBOM-Guard",
						Version: "0.2.0",
					},
				},
			},
		},
		Components: components,
	}, nil
}

func loadFindingsOptional(path string) ([]Finding, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "warning: input file %q not found; skipping\n", path)
			return nil, nil
		}
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	var out []Finding
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("parse JSON in %q: %w", path, err)
	}
	return out, nil
}

func parseArgs(args []string) (astPath, tlsPath, binaryPath, scoredPath, outPath string, err error) {
	outPath = "cbom.json"
	for i := 0; i < len(args); i++ {
		arg := args[i]
		next := func() (string, error) {
			if i+1 >= len(args) {
				return "", fmt.Errorf("flag %s requires a value", arg)
			}
			i++
			return args[i], nil
		}
		switch {
		case arg == "-h" || arg == "--help":
			return "", "", "", "", "", fmt.Errorf("usage: cbom-export [--ast ast_findings.json] [--tls tls_findings.json] [--binary binary_findings.json] [--scored scored.json] [-o cbom.json]")
		case arg == "--ast" || arg == "-ast":
			astPath, err = next()
		case strings.HasPrefix(arg, "--ast="):
			astPath = strings.TrimPrefix(arg, "--ast=")
		case arg == "--tls" || arg == "-tls":
			tlsPath, err = next()
		case strings.HasPrefix(arg, "--tls="):
			tlsPath = strings.TrimPrefix(arg, "--tls=")
		case arg == "--binary" || arg == "-binary":
			binaryPath, err = next()
		case strings.HasPrefix(arg, "--binary="):
			binaryPath = strings.TrimPrefix(arg, "--binary=")
		case arg == "--scored" || arg == "-scored":
			scoredPath, err = next()
		case strings.HasPrefix(arg, "--scored="):
			scoredPath = strings.TrimPrefix(arg, "--scored=")
		case arg == "-o" || arg == "--output" || arg == "-output":
			outPath, err = next()
		case strings.HasPrefix(arg, "-o="):
			outPath = strings.TrimPrefix(arg, "-o=")
		case strings.HasPrefix(arg, "--output="):
			outPath = strings.TrimPrefix(arg, "--output=")
		default:
			return "", "", "", "", "", fmt.Errorf("unknown argument %q", arg)
		}
		if err != nil {
			return "", "", "", "", "", err
		}
	}
	if astPath == "" && tlsPath == "" && binaryPath == "" && scoredPath == "" {
		return "", "", "", "", "", fmt.Errorf("provide at least one of --ast, --tls, --binary, or --scored")
	}
	return astPath, tlsPath, binaryPath, scoredPath, outPath, nil
}

func main() {
	astPath, tlsPath, binaryPath, scoredPath, outPath, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	scoredFindings, err := loadFindingsOptional(scoredPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	astFindings, err := loadFindingsOptional(astPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	tlsFindings, err := loadFindingsOptional(tlsPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	binFindings, err := loadFindingsOptional(binaryPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	merged, dupes := MergeFindings(scoredFindings, astFindings, tlsFindings, binFindings)
	cbom, err := BuildCBOM(merged, time.Now())
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	data, err := json.MarshalIndent(cbom, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error marshaling CBOM JSON: %v\n", err)
		os.Exit(1)
	}
	data = append(data, '\n')

	dir := filepath.Dir(outPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "error creating output directory %q: %v\n", dir, err)
			os.Exit(1)
		}
	}
	if err := os.WriteFile(outPath, data, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "error writing %q: %v\n", outPath, err)
		os.Exit(1)
	}

	fmt.Printf("Wrote CycloneDX 1.6 CBOM (%d components, %d duplicates removed) to %s\n",
		len(cbom.Components), dupes, outPath)
}
