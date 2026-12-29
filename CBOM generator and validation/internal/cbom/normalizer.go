package cbom

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

// ParsedLocation captures structured details parsed from a raw finding location string.
type ParsedLocation struct {
	Raw        string
	Location   string
	Line       *int
	IsEndpoint bool
	IsWindows  bool
	IsDocker   bool
	Host       string
	Port       string
}

var (
	aesSizeModeRe = regexp.MustCompile(`(?i)^AES[-_ ]?(\d{3})(?:[-_ ]?(GCM|CBC|CTR|CCM|ECB|OFB|CFB))?$`)
	aesModeOnlyRe = regexp.MustCompile(`(?i)^AES[-_ ](GCM|CBC|CTR|CCM|ECB|OFB|CFB)$`)
	rsaSizeRe     = regexp.MustCompile(`(?i)^RSA[-_ ]?(\d{3,4})$`)
	rsaModeRe     = regexp.MustCompile(`(?i)^RSA[-_ ](OAEP|PKCS1(?:V15)?|PSS)$`)
	desModeRe     = regexp.MustCompile(`(?i)^(?:(3DES|DESEDE|TRIPLEDES|TDES|DES)[-_ ](CBC|ECB|OFB|CFB|EDE))$`)
	shaWithRSARe  = regexp.MustCompile(`(?i)^(SHA[-_]?1|SHA[-_]?256|SHA[-_]?384|SHA[-_]?512|MD5)WITH(RSA|ECDSA|DSA)$`)
	tlsVerRe      = regexp.MustCompile(`(?i)^TLSv?([1])[\._]([0-3])$`)
	sslVerRe      = regexp.MustCompile(`(?i)^SSLv?([23])(?:[\._]([0]))?$`)
	chachaRe      = regexp.MustCompile(`(?i)^CHACHA20(?:[-_ ]?POLY1305)?$`)
	mlkemHybridRe = regexp.MustCompile(`(?i).*(ML[-_]?KEM|KYBER).*`)
	mldsaRe       = regexp.MustCompile(`(?i)^ML[-_]?DSA(?:[-_ ]?(\d{2}))?$`)
	hmacRe        = regexp.MustCompile(`(?i)^HMAC[-_ ]?(MD5|SHA[-_]?1|SHA[-_]?256|SHA[-_]?384|SHA[-_]?512)$`)
	winDriveRe    = regexp.MustCompile(`^[A-Za-z]:[\\/]`)
	dockerRefRe   = regexp.MustCompile(`(?i)^(docker://|sha256:|layer:)`)
)

// NormalizeAlgorithmResult holds canonical algorithm details extracted from raw input.
type NormalizeAlgorithmResult struct {
	Algorithm   string
	Mode        string
	Padding     string
	KeySize     *int
	ProtocolVer string
}

// NormalizeAlgorithm maps scanner algorithm variants to canonical CryptoBOM-Guard names
// while preserving unknown values unchanged.
func NormalizeAlgorithm(raw string) string {
	return NormalizeAlgorithmDetails(raw, nil, "", "").Algorithm
}

// NormalizeAlgorithmDetails normalizes algorithm names, extracts embedded modes/padding/key sizes
// when not explicitly supplied, and preserves unknown algorithms safely.
func NormalizeAlgorithmDetails(raw string, explicitKeySize *int, explicitMode, explicitPadding string) NormalizeAlgorithmResult {
	trimmed := strings.TrimSpace(raw)
	res := NormalizeAlgorithmResult{
		Algorithm: trimmed,
		Mode:      normalizeMode(explicitMode),
		Padding:   normalizePadding(explicitPadding),
		KeySize:   copyIntPtr(explicitKeySize),
	}
	if trimmed == "" {
		return res
	}

	// Preserve composite HMAC variants distinctly from plain hashes.
	if m := hmacRe.FindStringSubmatch(trimmed); m != nil {
		inner := NormalizeAlgorithm(m[1])
		res.Algorithm = "HMAC-" + inner
		return res
	}

	// Preserve signature combinations like SHA1withRSA rather than flattening to SHA-1 or RSA.
	if m := shaWithRSARe.FindStringSubmatch(trimmed); m != nil {
		hashPart := NormalizeAlgorithm(m[1])
		sigPart := strings.ToUpper(m[2])
		res.Algorithm = hashPart + "with" + sigPart
		return res
	}

	// AES with embedded key size and/or mode (e.g., AES-128-GCM, AES_256_CBC, AES128).
	if m := aesSizeModeRe.FindStringSubmatch(trimmed); m != nil {
		res.Algorithm = "AES"
		if res.KeySize == nil {
			if bits, err := strconv.Atoi(m[1]); err == nil && bits > 0 {
				res.KeySize = &bits
			}
		}
		if res.Mode == "" && m[2] != "" {
			res.Mode = normalizeMode(m[2])
		}
		return res
	}
	if m := aesModeOnlyRe.FindStringSubmatch(trimmed); m != nil {
		res.Algorithm = "AES"
		if res.Mode == "" {
			res.Mode = normalizeMode(m[1])
		}
		return res
	}

	// RSA with embedded key size or padding.
	if m := rsaSizeRe.FindStringSubmatch(trimmed); m != nil {
		res.Algorithm = "RSA"
		if res.KeySize == nil {
			if bits, err := strconv.Atoi(m[1]); err == nil && bits > 0 {
				res.KeySize = &bits
			}
		}
		return res
	}
	if m := rsaModeRe.FindStringSubmatch(trimmed); m != nil {
		res.Algorithm = "RSA"
		if res.Padding == "" {
			res.Padding = normalizePadding(m[1])
		}
		return res
	}

	// DES / 3DES with embedded mode.
	if m := desModeRe.FindStringSubmatch(trimmed); m != nil {
		base := strings.ToUpper(m[1])
		if base == "DES" {
			res.Algorithm = "DES"
		} else {
			res.Algorithm = "3DES"
		}
		if res.Mode == "" && strings.ToUpper(m[2]) != "EDE" {
			res.Mode = normalizeMode(m[2])
		}
		return res
	}

	// TLS / SSL versions.
	if m := tlsVerRe.FindStringSubmatch(trimmed); m != nil {
		res.ProtocolVer = m[1] + "." + m[2]
		res.Algorithm = "TLSv" + res.ProtocolVer
		return res
	}
	if m := sslVerRe.FindStringSubmatch(trimmed); m != nil {
		res.ProtocolVer = m[1] + ".0"
		res.Algorithm = "SSLv" + m[1]
		return res
	}

	if chachaRe.MatchString(trimmed) {
		res.Algorithm = "CHACHA20"
		if strings.Contains(strings.ToUpper(trimmed), "POLY1305") && res.Mode == "" {
			// Retain explicit poly1305 distinction via parameters/mode only if caller didn't set it.
			res.Mode = "poly1305"
		}
		return res
	}

	// Exact compact aliases (consistent with names.go and policy.yaml).
	compact := strings.ToLower(trimmed)
	compact = strings.ReplaceAll(compact, " ", "")
	compact = strings.ReplaceAll(compact, "_", "")
	compact = strings.ReplaceAll(compact, "-", "")

	switch compact {
	case "md5":
		res.Algorithm = "MD5"
	case "sha1", "sha":
		res.Algorithm = "SHA-1"
	case "sha256":
		res.Algorithm = "SHA-256"
	case "sha384":
		res.Algorithm = "SHA-384"
	case "sha512":
		res.Algorithm = "SHA-512"
	case "sha3256":
		res.Algorithm = "SHA3-256"
	case "sha3384":
		res.Algorithm = "SHA3-384"
	case "sha3512":
		res.Algorithm = "SHA3-512"
	case "des":
		res.Algorithm = "DES"
	case "3des", "desede", "tripledes", "tdes", "des3":
		res.Algorithm = "3DES"
	case "aes":
		res.Algorithm = "AES"
	case "rc4", "arc4":
		res.Algorithm = "RC4"
	case "null":
		res.Algorithm = "NULL"
	case "rsa":
		res.Algorithm = "RSA"
	case "ecdsa":
		res.Algorithm = "ECDSA"
	case "ed25519":
		res.Algorithm = "Ed25519"
	case "x25519":
		res.Algorithm = "X25519"
	case "ecdh", "ecdhe":
		res.Algorithm = "ECDH"
	case "dh", "dhe":
		res.Algorithm = "DH"
	case "pbkdf2":
		res.Algorithm = "PBKDF2"
	case "argon2", "argon2id":
		res.Algorithm = "Argon2id"
	case "bcrypt":
		res.Algorithm = "bcrypt"
	case "mlkem":
		res.Algorithm = "ML-KEM"
	case "mldsa":
		res.Algorithm = "ML-DSA"
	case "tlsv10", "tlsv1":
		res.Algorithm = "TLSv1.0"
		res.ProtocolVer = "1.0"
	case "tlsv11":
		res.Algorithm = "TLSv1.1"
		res.ProtocolVer = "1.1"
	case "tlsv12":
		res.Algorithm = "TLSv1.2"
		res.ProtocolVer = "1.2"
	case "tlsv13":
		res.Algorithm = "TLSv1.3"
		res.ProtocolVer = "1.3"
	case "sslv3":
		res.Algorithm = "SSLv3"
		res.ProtocolVer = "3.0"
	default:
		if mlkemHybridRe.MatchString(trimmed) {
			res.Algorithm = "ML-KEM"
		} else if mldsaRe.MatchString(trimmed) {
			res.Algorithm = "ML-DSA"
		}
	}
	return res
}

func normalizeMode(raw string) string {
	m := strings.ToLower(strings.TrimSpace(raw))
	switch m {
	case "":
		return ""
	case "cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr", "poly1305", "other", "unknown":
		return m
	default:
		return m
	}
}

func normalizePadding(raw string) string {
	p := strings.ToLower(strings.TrimSpace(raw))
	p = strings.ReplaceAll(p, ".", "")
	p = strings.ReplaceAll(p, "-", "")
	p = strings.ReplaceAll(p, "_", "")
	switch p {
	case "":
		return ""
	case "pkcs5", "pkcs7", "pkcs1v15", "oaep", "raw", "other", "unknown":
		return p
	case "pkcs1":
		return "pkcs1v15"
	case "pss":
		return "other"
	default:
		return p
	}
}

// NormalizeConfidence canonicalizes confidence strings ("high", "medium", "low").
// Returns an error for unsupported values.
func NormalizeConfidence(raw string) (string, error) {
	c := strings.ToLower(strings.TrimSpace(raw))
	switch c {
	case "high", "medium", "low":
		return c, nil
	default:
		return "", fmt.Errorf("invalid confidence value %q (must be high, medium, or low)", raw)
	}
}

// NumericConfidenceToLabel maps a 0..1 numeric confidence (e.g., from Member 2 API)
// to canonical high/medium/low labels.
func NumericConfidenceToLabel(v float64) (string, error) {
	if v < 0 || v > 1 {
		return "", fmt.Errorf("numeric confidence %v out of range [0, 1]", v)
	}
	switch {
	case v >= 0.8:
		return "high", nil
	case v >= 0.5:
		return "medium", nil
	default:
		return "low", nil
	}
}

// ConfidenceRank returns a sortable rank for comparing confidence levels.
func ConfidenceRank(c string) int {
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

// NormalizeSource canonicalizes scanner source labels while preserving unknown labels.
func NormalizeSource(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "code", "ast-scanner", "ast_scanner":
		return "ast"
	case "bin", "binary-scanner", "binary_scanner":
		return "binary"
	case "tls-sniffer", "tls_sniffer":
		return "tls"
	default:
		return s
	}
}

// ParseLocation parses file:line (Linux & Windows), IPv4:port, [IPv6]:port, bare IPv6,
// hostname:port, Docker layer refs, and binary locations without ever treating a network
// port as a source-code line number.
func ParseLocation(raw string, source string, explicitLine *int) ParsedLocation {
	trimmed := strings.TrimSpace(raw)
	pl := ParsedLocation{
		Raw:      trimmed,
		Location: trimmed,
	}
	if trimmed == "" {
		return pl
	}
	if dockerRefRe.MatchString(trimmed) {
		pl.IsDocker = true
		if explicitLine != nil && *explicitLine >= 0 {
			pl.Line = copyIntPtr(explicitLine)
		}
		return pl
	}
	if winDriveRe.MatchString(trimmed) {
		pl.IsWindows = true
	}

	// If explicit line is provided, keep the location intact (unless trailing :line matches it).
	if explicitLine != nil && *explicitLine >= 0 {
		pl.Line = copyIntPtr(explicitLine)
		if !isNetworkEndpoint(trimmed, source) {
			pl.Location = stripMatchingTrailingLine(trimmed, *explicitLine)
		} else {
			pl.IsEndpoint = true
			if h, p, err := net.SplitHostPort(trimmed); err == nil {
				pl.Host = h
				pl.Port = p
			}
		}
		return pl
	}

	// Bare IPv6 address (no brackets, no port).
	if ip := net.ParseIP(trimmed); ip != nil {
		pl.IsEndpoint = true
		pl.Host = trimmed
		return pl
	}

	// Bracketed IPv6 with port: [2001:db8::1]:443
	if strings.HasPrefix(trimmed, "[") {
		if h, p, err := net.SplitHostPort(trimmed); err == nil {
			pl.IsEndpoint = true
			pl.Host = h
			pl.Port = p
			return pl
		}
		return pl
	}

	// TLS source endpoints must never have ports interpreted as line numbers.
	if strings.EqualFold(source, "tls") {
		if h, p, err := net.SplitHostPort(trimmed); err == nil {
			pl.IsEndpoint = true
			pl.Host = h
			pl.Port = p
			return pl
		}
		return pl
	}

	// Split trailing :N for file paths, checking carefully against host:port and Windows drives.
	idx := strings.LastIndex(trimmed, ":")
	if idx <= 0 || idx == len(trimmed)-1 {
		return pl
	}
	// Do not split Windows drive letter colon (e.g., "C:\foo" where idx == 1).
	if pl.IsWindows && idx == 1 {
		return pl
	}

	left := trimmed[:idx]
	right := trimmed[idx+1:]
	// Binary scanner offsets like "file:0x1200" or "scanner-output:ELF/.rodata:0x1200".
	if strings.HasPrefix(strings.ToLower(right), "0x") {
		return pl
	}
	n, err := strconv.Atoi(right)
	if err != nil || n <= 0 {
		return pl
	}
	// Check if left is an IPv4 address, IPv6 address, or hostname (no slashes/backslashes).
	if isEndpointHost(left) {
		pl.IsEndpoint = true
		pl.Host = left
		pl.Port = right
		return pl
	}

	// Only treat trailing :N as line number when left looks like a file path (contains / or \ or extension).
	if strings.ContainsAny(left, `/\`) || looksLikeFilename(left) {
		pl.Location = left
		pl.Line = &n
		return pl
	}

	return pl
}

func isNetworkEndpoint(loc, source string) bool {
	if strings.EqualFold(source, "tls") {
		return true
	}
	if net.ParseIP(loc) != nil {
		return true
	}
	if strings.HasPrefix(loc, "[") {
		if _, _, err := net.SplitHostPort(loc); err == nil {
			return true
		}
	}
	if h, p, err := net.SplitHostPort(loc); err == nil {
		if _, perr := strconv.Atoi(p); perr == nil && isEndpointHost(h) {
			return true
		}
	}
	return false
}

func isEndpointHost(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return true
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if strings.ContainsAny(host, `/\`) {
		return false
	}
	// Hostname heuristic: no path separators, ends with a known non-source TLD or has digits/labels
	// without matching common source file extensions.
	lower := strings.ToLower(host)
	sourceExts := []string{
		".py", ".go", ".rs", ".java", ".js", ".ts", ".jsx", ".tsx",
		".c", ".h", ".cpp", ".cc", ".hpp", ".cs", ".rb", ".php",
		".swift", ".kt", ".scala", ".sh", ".yaml", ".yml", ".json",
		".xml", ".toml", ".ini", ".cfg", ".conf", ".txt", ".md",
		".pem", ".crt", ".cer", ".key", ".der", ".so", ".dll", ".exe",
	}
	for _, ext := range sourceExts {
		if strings.HasSuffix(lower, ext) {
			return false
		}
	}
	if strings.Contains(lower, ".") {
		return true
	}
	return false
}

func looksLikeFilename(s string) bool {
	idx := strings.LastIndex(s, ".")
	if idx <= 0 || idx == len(s)-1 {
		return false
	}
	ext := s[idx+1:]
	if len(ext) > 10 || strings.ContainsAny(ext, " \t") {
		return false
	}
	return true
}

func stripMatchingTrailingLine(loc string, line int) string {
	suffix := ":" + strconv.Itoa(line)
	if strings.HasSuffix(loc, suffix) && !winDriveRe.MatchString(loc[:len(loc)-len(suffix)]) {
		return strings.TrimSuffix(loc, suffix)
	}
	if strings.HasSuffix(loc, suffix) && len(loc)-len(suffix) > 2 {
		return strings.TrimSuffix(loc, suffix)
	}
	return loc
}

// NormalizeFinding normalizes a Finding in place (copying pointers safely) and prepares it for merging.
func NormalizeFinding(f Finding) Finding {
	out := f
	out.Source = NormalizeSource(f.Source)
	out.OriginalAlgorithm = f.Algorithm

	if f.KeySize != nil && *f.KeySize <= 0 {
		out.KeySize = nil
	} else {
		out.KeySize = copyIntPtr(f.KeySize)
	}
	out.Service = copyStrPtr(f.Service)
	out.Line = copyIntPtr(f.Line)
	out.Offset = copyIntPtr(f.Offset)
	out.Tier0 = copyBoolPtr(f.Tier0)
	out.RiskScore = copyFloatPtr(f.RiskScore)
	out.ReadinessScore = copyFloatPtr(f.ReadinessScore)
	if len(f.Dependencies) > 0 {
		out.Dependencies = append([]string(nil), f.Dependencies...)
	}

	details := NormalizeAlgorithmDetails(f.Algorithm, out.KeySize, f.Mode, f.Padding)
	out.Algorithm = details.Algorithm
	out.NormalizedKeySize = copyIntPtr(details.KeySize)
	if out.KeySize == nil && details.KeySize != nil {
		// Embedded key size from algorithm name (e.g., AES-128-GCM) is preserved for CycloneDX
		// while keeping raw unknown key sizes nil when none is known.
		out.KeySize = copyIntPtr(details.KeySize)
	}
	out.NormalizedMode = details.Mode
	out.NormalizedPadding = details.Padding
	if out.ProtocolVer == "" && details.ProtocolVer != "" {
		out.ProtocolVer = details.ProtocolVer
	}
	if out.ProtocolType == "" && (strings.HasPrefix(out.Algorithm, "TLSv") || strings.HasPrefix(out.Algorithm, "SSLv")) {
		out.ProtocolType = "tls"
	}

	out.Confidence = strings.ToLower(strings.TrimSpace(out.Confidence))
	out.Risk = strings.ToLower(strings.TrimSpace(out.Risk))
	out.RemediationStatus = strings.ToLower(strings.TrimSpace(out.RemediationStatus))
	out.Criticality = strings.ToLower(strings.TrimSpace(out.Criticality))

	pl := ParseLocation(out.Location, out.Source, out.Line)
	out.NormalizedLocation = pl.Raw
	if out.Line == nil && pl.Line != nil {
		out.Line = copyIntPtr(pl.Line)
	}
	if out.Service != nil {
		out.NormalizedService = strings.TrimSpace(*out.Service)
		if out.NormalizedService == "" {
			out.Service = nil
		}
	}
	out.NormalizedAsset = strings.TrimSpace(firstNonEmpty(out.AssetID, out.AssetName))

	// Initialize provenance.
	out.OriginalIDs = nil
	if id := strings.TrimSpace(f.FindingID); id != "" {
		out.OriginalIDs = append(out.OriginalIDs, id)
	}
	if id := strings.TrimSpace(f.ID); id != "" && !containsString(out.OriginalIDs, id) {
		out.OriginalIDs = append(out.OriginalIDs, id)
	}
	if out.Source != "" {
		out.Sources = []string{out.Source}
	}

	occ := Occurrence{
		Location: pl.Location,
		Line:     copyIntPtr(pl.Line),
		Offset:   copyIntPtr(out.Offset),
		Symbol:   strings.TrimSpace(out.Symbol),
	}
	if out.Context != "" {
		occ.AdditionalContext = SanitizeSensitiveText(out.Context)
	}
	if occ.Location != "" {
		out.EvidenceLocations = []string{pl.Raw}
		out.EvidenceOccs = []Occurrence{occ}
	}
	if out.Risk != "" || out.RiskScore != nil {
		out.RiskSource = "risk-engine"
	}
	return out
}

// NormalizeFindings normalizes a slice of findings without mutating the input slice.
func NormalizeFindings(in []Finding) []Finding {
	out := make([]Finding, len(in))
	for i, f := range in {
		out[i] = NormalizeFinding(f)
	}
	return out
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func containsString(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

func copyIntPtr(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func copyStrPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func copyBoolPtr(p *bool) *bool {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func copyFloatPtr(p *float64) *float64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
