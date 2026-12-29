package cbom

import (
	"crypto/rand"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	privateKeyBlockRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	privateKeyHdrRe   = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	secretAssignRe    = regexp.MustCompile(`(?i)\b(password|passwd|secret|api[_-]?key|auth[_-]?token|bearer|private[_-]?key)\s*[:=]\s*["']?([^\s"',;]{4,})`)
	bearerTokenRe     = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9\-_\.=]{10,}`)
)

// SanitizeSensitiveText strips private key blocks, bearer tokens, and inline secrets
// so they are never exported into CBOM evidence or properties.
func SanitizeSensitiveText(s string) string {
	if s == "" {
		return ""
	}
	out := privateKeyBlockRe.ReplaceAllString(s, "[REDACTED_PRIVATE_KEY]")
	out = privateKeyHdrRe.ReplaceAllString(out, "[REDACTED_PRIVATE_KEY]")
	out = bearerTokenRe.ReplaceAllString(out, "Bearer [REDACTED]")
	out = secretAssignRe.ReplaceAllString(out, "$1=[REDACTED]")
	return out
}

// ContainsSensitiveMaterial reports whether text appears to contain unredacted private keys or secrets.
func ContainsSensitiveMaterial(s string) bool {
	if s == "" {
		return false
	}
	return privateKeyHdrRe.MatchString(s) || bearerTokenRe.MatchString(s)
}

// GenerateCBOM builds a schema-compliant CycloneDX 1.6 CBOM document from normalized,
// merged, and asset-mapped findings along with the resolved dependency graph.
func GenerateCBOM(findings []Finding, graph GraphResult, runID string, now time.Time) (CBOM, error) {
	uid, err := uuidV4()
	if err != nil {
		return CBOM{}, fmt.Errorf("generate serialNumber UUID: %w", err)
	}

	metaProps := []Property{
		{Name: "cryptobom:schema-version", Value: CycloneDXSpecVersion},
	}
	if strings.TrimSpace(runID) != "" {
		metaProps = append(metaProps, Property{Name: "cryptobom:run-id", Value: strings.TrimSpace(runID)})
	}
	hasSynthetic := false
	for _, f := range findings {
		if f.Synthetic {
			hasSynthetic = true
			break
		}
	}
	if hasSynthetic {
		metaProps = append(metaProps, Property{Name: "cryptobom:synthetic-data", Value: "true"})
	}
	sortProperties(metaProps)

	components := make([]Component, 0, len(graph.AssetComponents)+len(findings))
	components = append(components, graph.AssetComponents...)

	for _, f := range findings {
		name := buildComponentName(f)
		ref := f.ComponentBOMRef
		if ref == "" {
			ref = ComputeComponentRef(f)
		}
		cp := buildCryptoProperties(f)
		occs := buildOccurrences(f)
		var ev *Evidence
		if len(occs) > 0 {
			ev = &Evidence{Occurrences: occs}
		}
		props := buildFindingProperties(f)

		components = append(components, Component{
			Type:             "cryptographic-asset",
			BOMRef:           ref,
			Name:             name,
			CryptoProperties: &cp,
			Evidence:         ev,
			Properties:       props,
		})
	}

	return CBOM{
		Schema:       CycloneDXSchemaURL,
		BOMFormat:    "CycloneDX",
		SpecVersion:  CycloneDXSpecVersion,
		SerialNumber: "urn:uuid:" + uid,
		Version:      1,
		Metadata: Metadata{
			Timestamp: now.UTC().Format(time.RFC3339),
			Tools: ToolInfo{
				Components: []ToolComponent{
					{
						Type:    "application",
						Name:    GeneratorName,
						Version: GeneratorVersion,
					},
				},
			},
			Properties: metaProps,
		},
		Components:   components,
		Services:     graph.Services,
		Dependencies: graph.Dependencies,
	}, nil
}

func buildComponentName(f Finding) string {
	base := f.Algorithm
	if f.KeySize != nil && *f.KeySize > 0 {
		base = fmt.Sprintf("%s-%d", base, *f.KeySize)
	}
	if f.NormalizedMode != "" && f.NormalizedMode != "other" && f.NormalizedMode != "unknown" {
		if !strings.Contains(strings.ToUpper(base), strings.ToUpper(f.NormalizedMode)) {
			base = fmt.Sprintf("%s-%s", base, strings.ToUpper(f.NormalizedMode))
		}
	}
	return base
}

// ClassifyAlgorithmCategory returns a dashboard-friendly category for an algorithm/protocol.
func ClassifyAlgorithmCategory(alg string) string {
	switch alg {
	case "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3", "SSLv2", "SSLv3":
		return "protocol"
	case "MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-384", "SHA3-512":
		return "hash"
	case "AES", "DES", "3DES", "RC4", "CHACHA20", "NULL":
		return "symmetric"
	case "RSA", "ECDSA", "Ed25519", "SHA-1withRSA", "SHA-256withRSA", "SHA-384withRSA", "SHA-512withRSA", "MD5withRSA":
		return "asymmetric-signature"
	case "ECDH", "DH", "X25519":
		return "key-exchange"
	case "ML-KEM", "ML-DSA":
		return "pqc"
	case "PBKDF2", "Argon2id", "bcrypt":
		return "kdf"
	default:
		if strings.HasPrefix(alg, "HMAC-") {
			return "mac"
		}
		if strings.Contains(alg, "withRSA") || strings.Contains(alg, "withECDSA") || strings.Contains(alg, "withDSA") {
			return "asymmetric-signature"
		}
		return "other"
	}
}

func buildCryptoProperties(f Finding) CryptoProperties {
	assetType := strings.ToLower(strings.TrimSpace(f.AssetType))

	// Explicit certificate asset when certificate evidence is provided.
	if assetType == "certificate" || (assetType == "" && f.Certificate != nil) {
		cp := &CertificateProperties{
			SubjectName:           SanitizeSensitiveText(f.Certificate.SubjectName),
			IssuerName:            SanitizeSensitiveText(f.Certificate.IssuerName),
			NotValidBefore:        f.Certificate.NotValidBefore,
			NotValidAfter:         f.Certificate.NotValidAfter,
			CertificateFormat:     f.Certificate.CertificateFormat,
			CertificateExtension:  f.Certificate.CertificateExtension,
			SignatureAlgorithmRef: f.Certificate.SignatureAlgorithmRef,
			SubjectPublicKeyRef:   f.Certificate.SubjectPublicKeyRef,
		}
		return CryptoProperties{
			AssetType:             "certificate",
			CertificateProperties: cp,
			OID:                   f.OID,
		}
	}

	// Explicit related cryptographic material metadata (never exporting secret values).
	if assetType == "related-crypto-material" || (assetType == "" && f.CryptoMaterial != nil) {
		rm := &RelatedCryptoMaterialProperties{
			Type:           validateRelatedMaterialType(f.CryptoMaterial.Type),
			ID:             f.CryptoMaterial.ID,
			State:          validateRelatedMaterialState(f.CryptoMaterial.State),
			CreationDate:   f.CryptoMaterial.CreationDate,
			ActivationDate: f.CryptoMaterial.ActivationDate,
			UpdateDate:     f.CryptoMaterial.UpdateDate,
			ExpirationDate: f.CryptoMaterial.ExpirationDate,
			Size:           copyIntPtr(f.CryptoMaterial.Size),
			Format:         f.CryptoMaterial.Format,
		}
		if rm.Size == nil && f.KeySize != nil && *f.KeySize > 0 {
			rm.Size = copyIntPtr(f.KeySize)
		}
		return CryptoProperties{
			AssetType:                       "related-crypto-material",
			RelatedCryptoMaterialProperties: rm,
			OID:                             f.OID,
		}
	}

	// Protocol asset (TLS/SSL/SSH/etc.).
	if assetType == "protocol" || strings.HasPrefix(f.Algorithm, "TLSv") || strings.HasPrefix(f.Algorithm, "SSLv") {
		pType := validateProtocolType(f.ProtocolType)
		pVer := f.ProtocolVer
		if pVer == "" {
			switch {
			case strings.HasPrefix(f.Algorithm, "TLSv"):
				pVer = strings.TrimPrefix(f.Algorithm, "TLSv")
			case strings.HasPrefix(f.Algorithm, "SSLv"):
				pVer = strings.TrimPrefix(f.Algorithm, "SSLv") + ".0"
			}
		}
		return CryptoProperties{
			AssetType: "protocol",
			ProtocolProperties: &ProtocolProperties{
				Type:    pType,
				Version: pVer,
			},
			OID: f.OID,
		}
	}

	// Default: cryptographic algorithm asset.
	primitive, funcs := mapPrimitiveAndFunctions(f.Algorithm, f.NormalizedMode)
	ap := &AlgorithmProperties{
		Primitive:       primitive,
		CryptoFunctions: funcs,
		Curve:           f.Curve,
	}
	if f.KeySize != nil && *f.KeySize > 0 {
		ap.ParameterSetIdentifier = strconv.Itoa(*f.KeySize)
	}
	if validMode := mapSchemaMode(f.NormalizedMode); validMode != "" {
		ap.Mode = validMode
	}
	if validPad := mapSchemaPadding(f.NormalizedPadding); validPad != "" {
		ap.Padding = validPad
	}
	return CryptoProperties{
		AssetType:           "algorithm",
		AlgorithmProperties: ap,
		OID:                 f.OID,
	}
}

func mapPrimitiveAndFunctions(alg, mode string) (string, []string) {
	if strings.HasPrefix(alg, "HMAC-") {
		return "mac", []string{"tag", "verify"}
	}
	if strings.Contains(alg, "withRSA") || strings.Contains(alg, "withECDSA") || strings.Contains(alg, "withDSA") {
		return "signature", []string{"sign", "verify"}
	}
	switch alg {
	case "MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-384", "SHA3-512":
		return "hash", []string{"digest"}
	case "AES":
		if mode == "gcm" || mode == "ccm" {
			return "ae", []string{"encrypt", "decrypt", "tag"}
		}
		return "block-cipher", []string{"encrypt", "decrypt"}
	case "DES", "3DES":
		return "block-cipher", []string{"encrypt", "decrypt"}
	case "RC4":
		return "stream-cipher", []string{"encrypt", "decrypt"}
	case "CHACHA20":
		if mode == "poly1305" {
			return "ae", []string{"encrypt", "decrypt", "tag"}
		}
		return "stream-cipher", []string{"encrypt", "decrypt"}
	case "RSA":
		return "pke", []string{"encrypt", "decrypt", "sign", "verify"}
	case "ECDSA", "Ed25519", "ML-DSA":
		return "signature", []string{"sign", "verify"}
	case "ECDH", "DH", "X25519":
		return "key-agree", []string{"keygen"}
	case "ML-KEM":
		return "kem", []string{"encapsulate", "decapsulate"}
	case "PBKDF2", "Argon2id", "bcrypt":
		return "kdf", []string{"keyderive"}
	case "NULL":
		return "other", nil
	default:
		return "unknown", nil
	}
}

// mapSchemaMode returns only values allowed by the official CycloneDX 1.6 algorithmProperties.mode enum.
func mapSchemaMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr", "other", "unknown":
		return strings.ToLower(strings.TrimSpace(mode))
	case "":
		return ""
	default:
		// e.g. poly1305 is preserved in cryptobom:parameters/mode property instead of invalid enum.
		return "other"
	}
}

// mapSchemaPadding returns only values allowed by the official CycloneDX 1.6 algorithmProperties.padding enum.
func mapSchemaPadding(padding string) string {
	switch strings.ToLower(strings.TrimSpace(padding)) {
	case "pkcs5", "pkcs7", "pkcs1v15", "oaep", "raw", "other", "unknown":
		return strings.ToLower(strings.TrimSpace(padding))
	case "":
		return ""
	default:
		return "other"
	}
}

func validateProtocolType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "tls", "ssh", "ipsec", "ike", "sstp", "wpa", "other", "unknown":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "tls"
	}
}

func validateRelatedMaterialType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "private-key", "public-key", "secret-key", "key", "ciphertext", "signature",
		"digest", "initialization-vector", "nonce", "seed", "salt", "shared-secret",
		"tag", "additional-data", "password", "credential", "token", "other", "unknown":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "unknown"
	}
}

func validateRelatedMaterialState(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "pre-activation", "active", "suspended", "deactivated", "compromised", "destroyed":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return ""
	}
}

func buildOccurrences(f Finding) []Occurrence {
	if len(f.EvidenceOccs) > 0 {
		out := make([]Occurrence, len(f.EvidenceOccs))
		for i, o := range f.EvidenceOccs {
			o.AdditionalContext = SanitizeSensitiveText(o.AdditionalContext)
			o.Symbol = SanitizeSensitiveText(o.Symbol)
			out[i] = o
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Location != out[j].Location {
				return out[i].Location < out[j].Location
			}
			la, lb := -1, -1
			if out[i].Line != nil {
				la = *out[i].Line
			}
			if out[j].Line != nil {
				lb = *out[j].Line
			}
			return la < lb
		})
		return out
	}
	if f.NormalizedLocation == "" {
		return nil
	}
	pl := ParseLocation(f.NormalizedLocation, f.Source, f.Line)
	return []Occurrence{{
		Location:          pl.Location,
		Line:              copyIntPtr(pl.Line),
		Offset:            copyIntPtr(f.Offset),
		Symbol:            SanitizeSensitiveText(f.Symbol),
		AdditionalContext: SanitizeSensitiveText(f.Context),
	}}
}

func buildFindingProperties(f Finding) []Property {
	props := []Property{
		{Name: "cryptobom:finding-id", Value: f.ID},
		{Name: "cryptobom:source", Value: f.Source},
		{Name: "cryptobom:confidence", Value: f.Confidence},
		{Name: "cryptobom:category", Value: ClassifyAlgorithmCategory(f.Algorithm)},
	}
	if len(f.Sources) > 1 {
		props = append(props, Property{Name: "cryptobom:sources", Value: strings.Join(f.Sources, ",")})
	}
	if len(f.OriginalIDs) > 0 {
		props = append(props, Property{Name: "cryptobom:original-finding-ids", Value: strings.Join(f.OriginalIDs, ",")})
	}
	if f.OriginalAlgorithm != "" && f.OriginalAlgorithm != f.Algorithm {
		props = append(props, Property{Name: "cryptobom:original-algorithm", Value: f.OriginalAlgorithm})
	}
	if f.NormalizedMode != "" {
		props = append(props, Property{Name: "cryptobom:mode", Value: f.NormalizedMode})
	}
	if f.Parameters != "" {
		props = append(props, Property{Name: "cryptobom:parameters", Value: SanitizeSensitiveText(f.Parameters)})
	}
	if f.RunID != "" {
		props = append(props, Property{Name: "cryptobom:run-id", Value: f.RunID})
	}
	if f.NormalizedService != "" {
		props = append(props, Property{Name: "cryptobom:service", Value: f.NormalizedService})
	}
	if f.AssetID != "" {
		props = append(props, Property{Name: "cryptobom:asset-id", Value: f.AssetID})
	}
	if f.AssetName != "" {
		props = append(props, Property{Name: "cryptobom:asset-name", Value: f.AssetName})
	}
	if f.Application != "" {
		props = append(props, Property{Name: "cryptobom:application", Value: f.Application})
	}
	if f.Environment != "" {
		props = append(props, Property{Name: "cryptobom:environment", Value: f.Environment})
	}
	owner := strings.TrimSpace(f.Owner)
	if owner == "" {
		owner = OwnerUnmapped
	}
	props = append(props, Property{Name: "cryptobom:owner", Value: owner})
	status := f.OwnershipStatus
	if status == "" {
		if owner == OwnerUnmapped {
			status = OwnerUnmapped
		} else {
			status = "mapped"
		}
	}
	props = append(props, Property{Name: "cryptobom:ownership-status", Value: status})
	if f.Criticality != "" {
		props = append(props, Property{Name: "cryptobom:criticality", Value: f.Criticality})
	}
	if f.Tier0 != nil && *f.Tier0 {
		props = append(props, Property{Name: "cryptobom:tier0", Value: "true"})
	}
	if f.Risk != "" {
		props = append(props, Property{Name: "cryptobom:risk", Value: f.Risk})
	}
	if f.RiskScore != nil {
		props = append(props, Property{Name: "cryptobom:risk-score", Value: strconv.FormatFloat(*f.RiskScore, 'f', -1, 64)})
	}
	if f.ReadinessScore != nil {
		props = append(props, Property{Name: "cryptobom:readiness-score", Value: strconv.FormatFloat(*f.ReadinessScore, 'f', -1, 64)})
	}
	if f.Reason != "" {
		props = append(props, Property{Name: "cryptobom:reason", Value: SanitizeSensitiveText(f.Reason)})
	}
	if f.Replacement != "" {
		props = append(props, Property{Name: "cryptobom:replacement", Value: SanitizeSensitiveText(f.Replacement)})
	}
	if f.RemediationStatus != "" {
		props = append(props, Property{Name: "cryptobom:remediation-status", Value: f.RemediationStatus})
	}
	if f.Synthetic {
		props = append(props, Property{Name: "cryptobom:synthetic-data", Value: "true"})
	}
	sortProperties(props)
	return props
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
