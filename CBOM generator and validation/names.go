package main

// Canonical finding metadata constants.
const (
	SourceTLS = "tls"

	ConfidenceHigh   = "high"
	ConfidenceMedium = "medium"
	ConfidenceLow    = "low"
)

// Canonical algorithm names agreed by the team.
// Use these constants everywhere so algorithm strings are never typed twice.
const (
	AlgMD5      = "MD5"
	AlgSHA1     = "SHA-1"
	AlgSHA256   = "SHA-256"
	AlgSHA384   = "SHA-384"
	AlgSHA512   = "SHA-512"
	AlgDES      = "DES"
	Alg3DES     = "3DES"
	AlgAES      = "AES"
	AlgRC4      = "RC4"
	AlgCHACHA20 = "CHACHA20"
	AlgNULL     = "NULL"
	AlgRSA      = "RSA"
	AlgECDSA    = "ECDSA"
	AlgEd25519  = "Ed25519"
	AlgECDH     = "ECDH"
	AlgDH       = "DH"
	AlgMLKEM    = "ML-KEM"

	AlgSSLv3 = "SSLv3"
	AlgTLS10 = "TLSv1.0"
	AlgTLS11 = "TLSv1.1"
	AlgTLS12 = "TLSv1.2"
	AlgTLS13 = "TLSv1.3"
)

func intPtr(v int) *int {
	return &v
}

func copyIntPtr(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func strPtrOrNil(s string) *string {
	if s == "" {
		return nil
	}
	v := s
	return &v
}

func copyStrPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
