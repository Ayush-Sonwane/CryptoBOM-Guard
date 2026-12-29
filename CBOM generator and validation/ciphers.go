package main

import (
	"fmt"
	"strings"
)

// cipherSuites maps standard IANA 16-bit TLS cipher suite IDs to their RFC names.
var cipherSuites = map[uint16]string{
	// TLS 1.3 cipher suites (RFC 8446)
	0x1301: "TLS_AES_128_GCM_SHA256",
	0x1302: "TLS_AES_256_GCM_SHA384",
	0x1303: "TLS_CHACHA20_POLY1305_SHA256",
	0x1304: "TLS_AES_128_CCM_SHA256",
	0x1305: "TLS_AES_128_CCM_8_SHA256",

	// ECDHE-ECDSA with AES-GCM / ChaCha20 / AES-CCM
	0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
	0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
	0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
	0xC0AC: "TLS_ECDHE_ECDSA_WITH_AES_128_CCM",
	0xC0AD: "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
	0xC0AE: "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",
	0xC0AF: "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8",

	// ECDHE-RSA with AES-GCM / ChaCha20
	0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
	0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
	0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",

	// DHE-RSA with AES-GCM / ChaCha20 / AES-CCM
	0x009E: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
	0x009F: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
	0xCCAA: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
	0xC09E: "TLS_DHE_RSA_WITH_AES_128_CCM",
	0xC09F: "TLS_DHE_RSA_WITH_AES_256_CCM",
	0xC0A2: "TLS_DHE_RSA_WITH_AES_128_CCM_8",
	0xC0A3: "TLS_DHE_RSA_WITH_AES_256_CCM_8",

	// DHE-DSS with AES-GCM
	0x00A2: "TLS_DHE_DSS_WITH_AES_128_GCM_SHA256",
	0x00A3: "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384",

	// RSA with AES-GCM / AES-CCM
	0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
	0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
	0xC09C: "TLS_RSA_WITH_AES_128_CCM",
	0xC09D: "TLS_RSA_WITH_AES_256_CCM",
	0xC0A0: "TLS_RSA_WITH_AES_128_CCM_8",
	0xC0A1: "TLS_RSA_WITH_AES_256_CCM_8",

	// ECDHE-ECDSA with AES-CBC
	0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
	0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
	0xC023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
	0xC024: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",

	// ECDHE-RSA with AES-CBC
	0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
	0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
	0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
	0xC028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",

	// DHE-RSA / DHE-DSS with AES-CBC
	0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
	0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
	0x0067: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
	0x006B: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
	0x0032: "TLS_DHE_DSS_WITH_AES_128_CBC_SHA",
	0x0038: "TLS_DHE_DSS_WITH_AES_256_CBC_SHA",
	0x0040: "TLS_DHE_DSS_WITH_AES_128_CBC_SHA256",
	0x006A: "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256",

	// RSA with AES-CBC
	0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
	0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
	0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256",
	0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256",

	// ECDH (static) with AES-GCM / AES-CBC
	0xC02D: "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256",
	0xC02E: "TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384",
	0xC031: "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256",
	0xC032: "TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384",
	0xC004: "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA",
	0xC005: "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA",
	0xC00E: "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA",
	0xC00F: "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA",

	// Legacy 3DES suites
	0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
	0x0016: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
	0x0013: "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA",
	0xC008: "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
	0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
	0xC003: "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA",
	0xC00D: "TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA",
	0x001B: "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA",
	0xC017: "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA",

	// Legacy RC4 suites
	0x0004: "TLS_RSA_WITH_RC4_128_MD5",
	0x0005: "TLS_RSA_WITH_RC4_128_SHA",
	0xC007: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
	0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
	0xC002: "TLS_ECDH_ECDSA_WITH_RC4_128_SHA",
	0xC00C: "TLS_ECDH_RSA_WITH_RC4_128_SHA",
	0x0018: "TLS_DH_anon_WITH_RC4_128_MD5",
	0xC016: "TLS_ECDH_anon_WITH_RC4_128_SHA",

	// Legacy DES suites
	0x0009: "TLS_RSA_WITH_DES_CBC_SHA",
	0x0015: "TLS_DHE_RSA_WITH_DES_CBC_SHA",
	0x0012: "TLS_DHE_DSS_WITH_DES_CBC_SHA",
	0x001A: "TLS_DH_anon_WITH_DES_CBC_SHA",

	// Legacy EXPORT suites
	0x0003: "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
	0x0006: "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5",
	0x0008: "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
	0x0011: "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA",
	0x0014: "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA",
	0x0017: "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5",
	0x0019: "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA",
	0x0062: "TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA",
	0x0064: "TLS_RSA_EXPORT1024_WITH_RC4_56_SHA",

	// Legacy NULL suites
	0x0000: "TLS_NULL_WITH_NULL_NULL",
	0x0001: "TLS_RSA_WITH_NULL_MD5",
	0x0002: "TLS_RSA_WITH_NULL_SHA",
	0x003B: "TLS_RSA_WITH_NULL_SHA256",
	0xC006: "TLS_ECDHE_ECDSA_WITH_NULL_SHA",
	0xC010: "TLS_ECDHE_RSA_WITH_NULL_SHA",
	0xC001: "TLS_ECDH_ECDSA_WITH_NULL_SHA",
	0xC00B: "TLS_ECDH_RSA_WITH_NULL_SHA",
	0xC015: "TLS_ECDH_anon_WITH_NULL_SHA",
}

// SuiteParts holds the decomposed cryptographic primitives of a TLS cipher suite.
type SuiteParts struct {
	KeyExchange string // ECDH, DH, RSA, or "" (for TLS 1.3)
	Auth        string // RSA, ECDSA, "DSA" (log only), or ""
	Cipher      string // canonical bulk cipher name (or "RC2" for legacy export RC2)
	CipherBits  *int   // key size in bits, or nil if unknown/NULL
	Hash        string // canonical hash/MAC/PRF name
}

// CipherName returns the standard name for a 16-bit cipher suite ID,
// or "UNKNOWN_0xXXXX" if the ID is not in cipherSuites.
func CipherName(id uint16) string {
	if name, ok := cipherSuites[id]; ok {
		return name
	}
	return fmt.Sprintf("UNKNOWN_0x%04X", id)
}

// DecomposeCipherSuite splits a cipher suite into key exchange, authentication,
// bulk cipher, key size, and hash using token rules on its IANA name.
func DecomposeCipherSuite(id uint16) SuiteParts {
	name, ok := cipherSuites[id]
	if !ok {
		return SuiteParts{}
	}

	var parts SuiteParts

	// Split "<kex_and_auth>_WITH_<cipher_and_hash>" when present.
	// TLS 1.3 suites have no "_WITH_" segment, so KeyExchange and Auth stay "".
	prefix := ""
	cipherPart := name
	if idx := strings.Index(name, "_WITH_"); idx >= 0 {
		prefix = name[:idx]
		cipherPart = name[idx+len("_WITH_"):]
	}

	// Key exchange and authentication from the prefix (TLS 1.2 and older).
	if prefix != "" {
		switch {
		case strings.HasPrefix(prefix, "TLS_ECDHE_"), strings.HasPrefix(prefix, "TLS_ECDH_"):
			parts.KeyExchange = AlgECDH
		case strings.HasPrefix(prefix, "TLS_DHE_"), strings.HasPrefix(prefix, "TLS_DH_"):
			parts.KeyExchange = AlgDH
		case prefix == "TLS_RSA" || strings.HasPrefix(prefix, "TLS_RSA_"):
			parts.KeyExchange = AlgRSA
		}

		switch {
		case strings.Contains(prefix, "ECDSA"):
			parts.Auth = AlgECDSA
		case strings.Contains(prefix, "RSA"):
			parts.Auth = AlgRSA
		case strings.Contains(prefix, "DSS"):
			parts.Auth = "DSA" // logged only, not emitted as a canonical finding
		}
	}

	// Bulk cipher and key size from the cipher portion.
	// Check 3DES_EDE before DES_CBC because "3DES" contains "DES".
	switch {
	case strings.Contains(cipherPart, "AES_128"):
		parts.Cipher = AlgAES
		parts.CipherBits = intPtr(128)
	case strings.Contains(cipherPart, "AES_256"):
		parts.Cipher = AlgAES
		parts.CipherBits = intPtr(256)
	case strings.Contains(cipherPart, "3DES_EDE"):
		parts.Cipher = Alg3DES
		parts.CipherBits = intPtr(168)
	case strings.Contains(cipherPart, "DES40"):
		parts.Cipher = AlgDES
		parts.CipherBits = intPtr(40)
	case strings.Contains(cipherPart, "DES_CBC"):
		parts.Cipher = AlgDES
		parts.CipherBits = intPtr(56)
	case strings.Contains(cipherPart, "RC4_128"):
		parts.Cipher = AlgRC4
		parts.CipherBits = intPtr(128)
	case strings.Contains(cipherPart, "RC4_56"):
		parts.Cipher = AlgRC4
		parts.CipherBits = intPtr(56)
	case strings.Contains(cipherPart, "RC4_40"):
		parts.Cipher = AlgRC4
		parts.CipherBits = intPtr(40)
	case strings.Contains(cipherPart, "RC2_CBC_40"):
		parts.Cipher = "RC2"
		parts.CipherBits = intPtr(40)
	case strings.Contains(cipherPart, "CHACHA20"):
		parts.Cipher = AlgCHACHA20
		parts.CipherBits = intPtr(256)
	case strings.Contains(cipherPart, "NULL"):
		parts.Cipher = AlgNULL
		parts.CipherBits = nil
	}

	// Hash / MAC / PRF from the final underscore-separated token.
	tokens := strings.Split(cipherPart, "_")
	last := tokens[len(tokens)-1]
	switch last {
	case "SHA":
		parts.Hash = AlgSHA1
	case "SHA256":
		parts.Hash = AlgSHA256
	case "SHA384":
		parts.Hash = AlgSHA384
	case "MD5":
		parts.Hash = AlgMD5
	case "NULL":
		parts.Hash = AlgNULL
	default:
		// RFC 6655 / RFC 7251 TLS 1.2 CCM suites omit "_SHA256" from their name
		// and implicitly use SHA-256 as the PRF.
		if strings.Contains(cipherPart, "CCM") {
			parts.Hash = AlgSHA256
		}
	}

	return parts
}

// suiteUsesECDHE reports whether a cipher suite negotiates an ephemeral ECDHE
// key exchange (and therefore carries a ServerKeyExchange EC curve message).
func suiteUsesECDHE(id uint16) bool {
	name, ok := cipherSuites[id]
	return ok && strings.Contains(name, "ECDHE_")
}

// suiteUsesDHE reports whether a cipher suite negotiates an ephemeral DHE
// (or DH_anon) key exchange (and therefore carries a ServerKeyExchange dh_p).
func suiteUsesDHE(id uint16) bool {
	name, ok := cipherSuites[id]
	if !ok {
		return false
	}
	return strings.Contains(name, "_DHE_") || strings.Contains(name, "_DH_anon_")
}

// IsGREASE reports whether a 16-bit TLS value is an RFC 8701 GREASE placeholder
// (0x0A0A, 0x1A1A, ..., 0xFAFA).
func IsGREASE(val uint16) bool {
	return (val&0x0F0F) == 0x0A0A && (val>>8) == (val&0xFF)
}

// IsIgnoredClientSuite reports whether a cipher suite ID offered in a ClientHello
// should be excluded from cipher reporting (GREASE values and SCSV signaling suites).
func IsIgnoredClientSuite(id uint16) bool {
	if IsGREASE(id) {
		return true
	}
	// 0x00FF = TLS_EMPTY_RENEGOTIATION_INFO_SCSV, 0x5600 = TLS_FALLBACK_SCSV
	return id == 0x00FF || id == 0x5600
}

// KeySize derives the symmetric key size in bits from a cipher suite name.
// Returns nil when the key size cannot be determined from the name.
func KeySize(cipherName string) *int {
	var bits int
	switch {
	case strings.Contains(cipherName, "AES_128"):
		bits = 128
	case strings.Contains(cipherName, "AES_256"):
		bits = 256
	case strings.Contains(cipherName, "CHACHA20"):
		bits = 256
	case strings.Contains(cipherName, "3DES"):
		bits = 168
	default:
		return nil
	}
	return &bits
}

// IsWeakCipher reports whether a cipher suite uses a weak or broken algorithm
// (RC4, 3DES, NULL, EXPORT, or DES).
func IsWeakCipher(cipherName string) bool {
	weakMarkers := []string{"RC4", "3DES", "NULL", "EXPORT", "DES"}
	for _, marker := range weakMarkers {
		if strings.Contains(cipherName, marker) {
			return true
		}
	}
	return false
}
