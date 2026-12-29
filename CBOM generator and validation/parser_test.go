package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func buildExtension(extType uint16, payload []byte) []byte {
	out := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint16(out[0:2], extType)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(payload)))
	copy(out[4:], payload)
	return out
}

func buildSNIExtension(host string) []byte {
	nameBytes := []byte(host)
	entry := make([]byte, 3+len(nameBytes))
	entry[0] = 0x00 // host_name
	binary.BigEndian.PutUint16(entry[1:3], uint16(len(nameBytes)))
	copy(entry[3:], nameBytes)

	list := make([]byte, 2+len(entry))
	binary.BigEndian.PutUint16(list[0:2], uint16(len(entry)))
	copy(list[2:], entry)
	return buildExtension(extServerName, list)
}

func buildClientSupportedVersionsExt(versions ...uint16) []byte {
	payload := make([]byte, 1+2*len(versions))
	payload[0] = byte(2 * len(versions))
	for i, v := range versions {
		binary.BigEndian.PutUint16(payload[1+2*i:3+2*i], v)
	}
	return buildExtension(extSupportedVersions, payload)
}

func buildServerSupportedVersionsExt(version uint16) []byte {
	payload := make([]byte, 2)
	binary.BigEndian.PutUint16(payload[0:2], version)
	return buildExtension(extSupportedVersions, payload)
}

func buildServerKeyShareExt(group uint16, keyExchange []byte) []byte {
	payload := make([]byte, 4+len(keyExchange))
	binary.BigEndian.PutUint16(payload[0:2], group)
	binary.BigEndian.PutUint16(payload[2:4], uint16(len(keyExchange)))
	copy(payload[4:], keyExchange)
	return buildExtension(extKeyShare, payload)
}

func wrapHandshake(hsType uint8, body []byte) []byte {
	out := make([]byte, 4+len(body))
	out[0] = hsType
	out[1] = byte(len(body) >> 16)
	out[2] = byte(len(body) >> 8)
	out[3] = byte(len(body))
	copy(out[4:], body)
	return out
}

func wrapTLSRecord(contentType uint8, version uint16, payload []byte) []byte {
	out := make([]byte, 5+len(payload))
	out[0] = contentType
	binary.BigEndian.PutUint16(out[1:3], version)
	binary.BigEndian.PutUint16(out[3:5], uint16(len(payload)))
	copy(out[5:], payload)
	return out
}

func buildTestCertificateBody(derCerts ...[]byte) []byte {
	total := 0
	for _, c := range derCerts {
		total += 3 + len(c)
	}
	out := make([]byte, 3+total)
	out[0] = byte(total >> 16)
	out[1] = byte(total >> 8)
	out[2] = byte(total)
	off := 3
	for _, c := range derCerts {
		out[off] = byte(len(c) >> 16)
		out[off+1] = byte(len(c) >> 8)
		out[off+2] = byte(len(c))
		copy(out[off+3:], c)
		off += 3 + len(c)
	}
	return out
}

func buildTestSKEXECDHE(namedCurve uint16) []byte {
	// curve_type (3 = named_curve) + named_curve (2) + pubkey_len (1) + pubkey (4) + sig placeholder
	return []byte{0x03, byte(namedCurve >> 8), byte(namedCurve), 0x04, 0x01, 0x02, 0x03, 0x04}
}

func buildTestSKEXDHE(dhP []byte) []byte {
	var buf bytes.Buffer
	var pLen [2]byte
	binary.BigEndian.PutUint16(pLen[:], uint16(len(dhP)))
	buf.Write(pLen[:])
	buf.Write(dhP)
	// Minimal dh_g (length 1, value 2) + dh_Ys (length 1, value 3)
	buf.Write([]byte{0x00, 0x01, 0x02, 0x00, 0x01, 0x03})
	return buf.Bytes()
}

func makeSelfSignedCert(t *testing.T, keyType string, bits int) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}

	var (
		der []byte
		err error
	)
	switch keyType {
	case "rsa":
		priv, genErr := rsa.GenerateKey(rand.Reader, bits)
		if genErr != nil {
			t.Fatalf("rsa.GenerateKey(%d) failed: %v", bits, genErr)
		}
		tmpl.SignatureAlgorithm = x509.SHA256WithRSA
		der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	case "ecdsa":
		priv, genErr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if genErr != nil {
			t.Fatalf("ecdsa.GenerateKey(P256) failed: %v", genErr)
		}
		tmpl.SignatureAlgorithm = x509.ECDSAWithSHA256
		der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	default:
		t.Fatalf("unknown keyType %q", keyType)
	}
	if err != nil {
		t.Fatalf("x509.CreateCertificate failed: %v", err)
	}
	return der
}

func findFinding(findings []Finding, alg string, keySize *int) (Finding, bool) {
	for _, f := range findings {
		if f.Algorithm != alg {
			continue
		}
		if (f.KeySize == nil) != (keySize == nil) {
			continue
		}
		if keySize != nil && *f.KeySize != *keySize {
			continue
		}
		return f, true
	}
	return Finding{}, false
}

func buildTestClientHelloBody(legacyVer uint16, suites []uint16, extensions []byte) []byte {
	var buf bytes.Buffer

	var ver [2]byte
	binary.BigEndian.PutUint16(ver[:], legacyVer)
	buf.Write(ver[:])

	// 32-byte random
	random := bytes.Repeat([]byte{0x11}, 32)
	buf.Write(random)

	// Session ID (empty)
	buf.WriteByte(0x00)

	// Cipher suites
	var csLen [2]byte
	binary.BigEndian.PutUint16(csLen[:], uint16(len(suites)*2))
	buf.Write(csLen[:])
	for _, s := range suites {
		var sb [2]byte
		binary.BigEndian.PutUint16(sb[:], s)
		buf.Write(sb[:])
	}

	// Compression methods (1 null method)
	buf.WriteByte(0x01)
	buf.WriteByte(0x00)

	if len(extensions) > 0 {
		var extLen [2]byte
		binary.BigEndian.PutUint16(extLen[:], uint16(len(extensions)))
		buf.Write(extLen[:])
		buf.Write(extensions)
	}

	return buf.Bytes()
}

func buildTestServerHelloBody(legacyVer uint16, random []byte, chosenSuite uint16, extensions []byte) []byte {
	var buf bytes.Buffer

	var ver [2]byte
	binary.BigEndian.PutUint16(ver[:], legacyVer)
	buf.Write(ver[:])

	buf.Write(random)

	// Session ID echo (empty)
	buf.WriteByte(0x00)

	// Chosen cipher suite + compression method
	var sb [2]byte
	binary.BigEndian.PutUint16(sb[:], chosenSuite)
	buf.Write(sb[:])
	buf.WriteByte(0x00)

	if len(extensions) > 0 {
		var extLen [2]byte
		binary.BigEndian.PutUint16(extLen[:], uint16(len(extensions)))
		buf.Write(extLen[:])
		buf.Write(extensions)
	}

	return buf.Bytes()
}

func TestParseClientHello(t *testing.T) {
	var exts bytes.Buffer
	exts.Write(buildSNIExtension("api.example.com"))
	exts.Write(buildClientSupportedVersionsExt(0x2A2A, 0x0304, 0x0303))

	suites := []uint16{
		0x0A0A, // GREASE (ignored)
		0x1302, // TLS_AES_256_GCM_SHA384
		0xC02F, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
		0x000A, // TLS_RSA_WITH_3DES_EDE_CBC_SHA (weak)
		0x00FF, // TLS_EMPTY_RENEGOTIATION_INFO_SCSV (ignored)
		0x5600, // TLS_FALLBACK_SCSV (ignored)
	}
	body := buildTestClientHelloBody(0x0303, suites, exts.Bytes())

	ch, err := ParseClientHello(body)
	if err != nil {
		t.Fatalf("ParseClientHello returned unexpected error: %v", err)
	}
	if ch.HighestVersion != 0x0304 {
		t.Fatalf("expected HighestVersion 0x0304, got 0x%04x", ch.HighestVersion)
	}
	if ch.SNI != "api.example.com" {
		t.Fatalf("expected SNI api.example.com, got %q", ch.SNI)
	}
	if len(ch.CipherSuites) != 3 {
		t.Fatalf("expected 3 non-ignored suites, got %d (%v)", len(ch.CipherSuites), ch.CipherSuites)
	}
	if ch.CipherSuites[0] != 0x1302 || ch.CipherSuites[1] != 0xC02F || ch.CipherSuites[2] != 0x000A {
		t.Fatalf("unexpected cipher suites: %#v", ch.CipherSuites)
	}
}

func TestParseServerHelloTLS12AndTLS13(t *testing.T) {
	normalRandom := bytes.Repeat([]byte{0x22}, 32)

	// TLS 1.2 ServerHello without supported_versions extension.
	sh12Body := buildTestServerHelloBody(0x0303, normalRandom, 0xC02F, nil)
	sh12, err := ParseServerHello(sh12Body)
	if err != nil {
		t.Fatalf("ParseServerHello (TLS 1.2) failed: %v", err)
	}
	if sh12.NegotiatedVersion != 0x0303 || VersionString(sh12.NegotiatedVersion) != AlgTLS12 {
		t.Fatalf("expected TLSv1.2 (0x0303), got 0x%04x", sh12.NegotiatedVersion)
	}
	if sh12.CipherSuite != 0xC02F || CipherName(sh12.CipherSuite) != "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" {
		t.Fatalf("unexpected cipher suite: 0x%04x (%s)", sh12.CipherSuite, CipherName(sh12.CipherSuite))
	}

	// TLS 1.3 ServerHello: legacy_version says 0x0303, supported_versions says 0x0304.
	var exts bytes.Buffer
	exts.Write(buildServerSupportedVersionsExt(0x0304))
	exts.Write(buildServerKeyShareExt(0x001D, bytes.Repeat([]byte{0x07}, 32)))
	sh13Body := buildTestServerHelloBody(0x0303, normalRandom, 0x1302, exts.Bytes())
	sh13, err := ParseServerHello(sh13Body)
	if err != nil {
		t.Fatalf("ParseServerHello (TLS 1.3) failed: %v", err)
	}
	if sh13.NegotiatedVersion != 0x0304 || VersionString(sh13.NegotiatedVersion) != AlgTLS13 {
		t.Fatalf("expected TLSv1.3 (0x0304), got 0x%04x", sh13.NegotiatedVersion)
	}
	if sh13.CipherSuite != 0x1302 || CipherName(sh13.CipherSuite) != "TLS_AES_256_GCM_SHA384" {
		t.Fatalf("unexpected cipher suite: 0x%04x", sh13.CipherSuite)
	}
	if sh13.NamedGroup != 0x001D {
		t.Fatalf("expected NamedGroup 0x001D (x25519), got 0x%04x", sh13.NamedGroup)
	}
	if sh13.IsHelloRetryRequest {
		t.Fatal("normal ServerHello was flagged as HelloRetryRequest")
	}
}

func TestClientHelloSplitAcrossTwoChunks(t *testing.T) {
	var exts bytes.Buffer
	exts.Write(buildSNIExtension("split.example.org"))
	exts.Write(buildClientSupportedVersionsExt(0x0304, 0x0303))

	body := buildTestClientHelloBody(0x0303, []uint16{0x1301, 0xC02F}, exts.Bytes())
	record := wrapTLSRecord(recordTypeHandshake, 0x0301, wrapHandshake(handshakeClientHello, body))

	mid := len(record) / 2
	chunk1 := record[:mid]
	chunk2 := record[mid:]

	var got *ClientHelloInfo
	parser := NewTLSStreamParser(StreamCallbacks{
		OnClientHello: func(ch *ClientHelloInfo) {
			got = ch
		},
	})

	if err := parser.Feed(chunk1); err != nil {
		t.Fatalf("chunk1 Feed error: %v", err)
	}
	if got != nil {
		t.Fatal("expected no ClientHello callback after first half-chunk")
	}

	if err := parser.Feed(chunk2); err != nil {
		t.Fatalf("chunk2 Feed error: %v", err)
	}
	if got == nil {
		t.Fatal("expected ClientHello callback after second chunk")
	}
	if got.SNI != "split.example.org" || got.HighestVersion != 0x0304 {
		t.Fatalf("unexpected split ClientHello result: %+v", got)
	}
}

func TestHandshakeSpanningMultipleTLSRecords(t *testing.T) {
	body := buildTestClientHelloBody(0x0303, []uint16{0x1303}, buildSNIExtension("multi-record.test"))
	hsMsg := wrapHandshake(handshakeClientHello, body)

	split := len(hsMsg) / 2
	rec1 := wrapTLSRecord(recordTypeHandshake, 0x0301, hsMsg[:split])
	rec2 := wrapTLSRecord(recordTypeHandshake, 0x0301, hsMsg[split:])

	var got *ClientHelloInfo
	parser := NewTLSStreamParser(StreamCallbacks{
		OnClientHello: func(ch *ClientHelloInfo) {
			got = ch
		},
	})

	if err := parser.Feed(append(rec1, rec2...)); err != nil {
		t.Fatalf("Feed error: %v", err)
	}
	if got == nil || got.SNI != "multi-record.test" {
		t.Fatalf("failed to reassemble handshake across two TLS records: %+v", got)
	}
}

// Updated from Week 1: uses OnServerHandshake instead of OnServerHello.
func TestHelloRetryRequestIgnoredUntilRealServerHello(t *testing.T) {
	hrrBody := buildTestServerHelloBody(0x0303, helloRetryRequestRandom[:], 0x1301, buildServerSupportedVersionsExt(0x0304))
	hrrRec := wrapTLSRecord(recordTypeHandshake, 0x0303, wrapHandshake(handshakeServerHello, hrrBody))

	realRandom := bytes.Repeat([]byte{0x44}, 32)
	realBody := buildTestServerHelloBody(0x0303, realRandom, 0x1302, buildServerSupportedVersionsExt(0x0304))
	realRec := wrapTLSRecord(recordTypeHandshake, 0x0303, wrapHandshake(handshakeServerHello, realBody))

	var results []*ServerHandshakeInfo
	parser := NewTLSStreamParser(StreamCallbacks{
		OnServerHandshake: func(hs *ServerHandshakeInfo) {
			results = append(results, hs)
		},
	})

	if err := parser.Feed(hrrRec); err != nil {
		t.Fatalf("Feed HRR error: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected HRR not to trigger ServerHandshake finding, got %d", len(results))
	}

	if err := parser.Feed(realRec); err != nil {
		t.Fatalf("Feed real ServerHello error: %v", err)
	}
	if len(results) != 1 || results[0].ServerHello.CipherSuite != 0x1302 {
		t.Fatalf("expected 1 final ServerHandshake (0x1302), got %+v", results)
	}
}

func TestMalformedAndTruncatedNeverPanics(t *testing.T) {
	cases := [][]byte{
		{},
		{0x16},
		{0x16, 0x03, 0x03, 0x00, 0x10, 0x01},
		{0x47, 0x45, 0x54, 0x20, 0x2F, 0x20, 0x48, 0x54, 0x54, 0x50}, // "GET / HTTP"
		bytes.Repeat([]byte{0xFF}, 64),
	}

	for _, tc := range cases {
		_, _ = ParseClientHello(tc)
		_, _ = ParseServerHello(tc)
		_, _ = ParseCertificateMessage(tc)
		_, _ = ParseServerKeyExchangeECDHE(tc)
		_, _ = ParseServerKeyExchangeDHE(tc)

		p := NewTLSStreamParser(StreamCallbacks{})
		_ = p.Feed(tc)
		p.FlushPartial()
	}
}

// Updated from Week 1: expects decomposed canonical findings instead of combined
// "TLSv1.3 TLS_AES_256_GCM_SHA384" and removes "OFFERED <version> <suites>" output.
func TestFindingStoreOutputAndDedupe(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "tls_findings.json")
	store := NewFindingStore(outPath)

	// Connection 1: ClientHello with SNI + weak RC4 cipher, then TLS 1.3 ServerHello.
	ch1 := &ClientHelloInfo{
		HighestVersion: 0x0304,
		CipherSuites:   []uint16{0x1302, 0x0005}, // 0x0005 = TLS_RSA_WITH_RC4_128_SHA
		SNI:            "svc.local",
	}
	hs1 := &ServerHandshakeInfo{
		ServerHello: &ServerHelloInfo{
			NegotiatedVersion: 0x0304,
			CipherSuite:       0x1302,
		},
	}
	store.RecordClientHello("127.0.0.1:50001", "127.0.0.1:4433", ch1)
	store.RecordServerHandshake("127.0.0.1:4433", "127.0.0.1:50001", hs1)

	// Connection 2: Duplicate ServerHello (same primitives, server address, and SNI) should dedupe.
	ch2 := &ClientHelloInfo{
		HighestVersion: 0x0304,
		CipherSuites:   []uint16{0x1302},
		SNI:            "svc.local",
	}
	hs2 := &ServerHandshakeInfo{
		ServerHello: &ServerHelloInfo{
			NegotiatedVersion: 0x0304,
			CipherSuite:       0x1302,
		},
	}
	store.RecordClientHello("127.0.0.1:50002", "127.0.0.1:4433", ch2)
	store.RecordServerHandshake("127.0.0.1:4433", "127.0.0.1:50002", hs2)

	// Connection 3: ClientHello only (no ServerHello, no weak cipher) is logged only.
	ch3 := &ClientHelloInfo{
		HighestVersion: 0x0303,
		CipherSuites:   []uint16{0xC02F},
	}
	store.RecordClientHello("127.0.0.1:50003", "127.0.0.1:4434", ch3)
	store.FinalizePending()

	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("failed to read output file: %v", err)
	}

	var parsed []Finding
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("invalid JSON written: %v\n%s", err, string(raw))
	}

	// Expected 4 findings:
	// 1. RC4 (128, medium, offered)
	// 2. TLSv1.3 (null, high)
	// 3. AES (256, high)
	// 4. SHA-384 (null, high)
	if len(parsed) != 4 {
		t.Fatalf("expected 4 deduplicated findings, got %d:\n%s", len(parsed), string(raw))
	}
	if _, ok := findFinding(parsed, AlgRC4, intPtr(128)); !ok {
		t.Fatalf("missing RC4 128 finding in %s", string(raw))
	}
	if _, ok := findFinding(parsed, AlgTLS13, nil); !ok {
		t.Fatalf("missing TLSv1.3 finding in %s", string(raw))
	}
	if _, ok := findFinding(parsed, AlgAES, intPtr(256)); !ok {
		t.Fatalf("missing AES 256 finding in %s", string(raw))
	}
	if _, ok := findFinding(parsed, AlgSHA384, nil); !ok {
		t.Fatalf("missing SHA-384 finding in %s", string(raw))
	}
}

func TestEncryptedFinishedAfterCCSIsIgnored(t *testing.T) {
	chBody := buildTestClientHelloBody(0x0303, []uint16{0xC02F}, buildSNIExtension("ccs.example.com"))
	chRec := wrapTLSRecord(recordTypeHandshake, 0x0301, wrapHandshake(handshakeClientHello, chBody))
	ccsRec := wrapTLSRecord(recordTypeChangeCipherSpec, 0x0303, []byte{0x01})

	// 40 bytes of simulated encrypted Finished payload starting with 0xFF.
	encFinished := bytes.Repeat([]byte{0xAA}, 40)
	encFinished[0] = 0xFF
	finRec := wrapTLSRecord(recordTypeHandshake, 0x0303, encFinished)

	chCount := 0
	partialCount := 0
	parser := NewTLSStreamParser(StreamCallbacks{
		OnClientHello: func(ch *ClientHelloInfo) {
			chCount++
		},
		OnPartial: func(reason string) {
			partialCount++
		},
	})

	var stream []byte
	stream = append(stream, chRec...)
	stream = append(stream, ccsRec...)
	stream = append(stream, finRec...)

	if err := parser.Feed(stream); err != nil {
		t.Fatalf("Feed returned unexpected error: %v", err)
	}
	parser.FlushPartial()

	if chCount != 1 {
		t.Fatalf("expected OnClientHello to fire once, got %d", chCount)
	}
	if partialCount != 0 {
		t.Fatalf("expected OnPartial never to fire, got %d", partialCount)
	}
}

// Updated from Week 1: uses OnServerHandshake instead of OnServerHello.
func TestServerHelloAfterCCSStillParsed(t *testing.T) {
	hrrBody := buildTestServerHelloBody(0x0303, helloRetryRequestRandom[:], 0x1301, buildServerSupportedVersionsExt(0x0304))
	hrrRec := wrapTLSRecord(recordTypeHandshake, 0x0303, wrapHandshake(handshakeServerHello, hrrBody))
	ccsRec := wrapTLSRecord(recordTypeChangeCipherSpec, 0x0303, []byte{0x01})

	realRandom := bytes.Repeat([]byte{0x55}, 32)
	realBody := buildTestServerHelloBody(0x0303, realRandom, 0x1302, buildServerSupportedVersionsExt(0x0304))
	realRec := wrapTLSRecord(recordTypeHandshake, 0x0303, wrapHandshake(handshakeServerHello, realBody))

	var results []*ServerHandshakeInfo
	parser := NewTLSStreamParser(StreamCallbacks{
		OnServerHandshake: func(hs *ServerHandshakeInfo) {
			results = append(results, hs)
		},
	})

	var stream []byte
	stream = append(stream, hrrRec...)
	stream = append(stream, ccsRec...)
	stream = append(stream, realRec...)

	if err := parser.Feed(stream); err != nil {
		t.Fatalf("Feed returned unexpected error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected OnServerHandshake to be called once, got %d", len(results))
	}
	if results[0].ServerHello.CipherSuite != 0x1302 {
		t.Fatalf("expected cipher suite 0x1302, got 0x%04x", results[0].ServerHello.CipherSuite)
	}
}

// --- Part A4: DecomposeCipherSuite table tests ---

func TestDecomposeCipherSuiteAllEntries(t *testing.T) {
	for id, name := range cipherSuites {
		parts := DecomposeCipherSuite(id)
		if parts.Cipher == "" {
			t.Errorf("suite 0x%04X (%s): expected non-empty Cipher", id, name)
		}
		if parts.Hash == "" {
			t.Errorf("suite 0x%04X (%s): expected non-empty Hash", id, name)
		}
	}

	checks := []struct {
		id         uint16
		kex        string
		auth       string
		cipher     string
		cipherBits *int
		hash       string
	}{
		{0x1302, "", "", AlgAES, intPtr(256), AlgSHA384},
		{0xC02F, AlgECDH, AlgRSA, AlgAES, intPtr(128), AlgSHA256},
		{0xC030, AlgECDH, AlgRSA, AlgAES, intPtr(256), AlgSHA384},
		{0x000A, AlgRSA, AlgRSA, Alg3DES, intPtr(168), AlgSHA1},
		{0x0005, AlgRSA, AlgRSA, AlgRC4, intPtr(128), AlgSHA1},
		{0x0009, AlgRSA, AlgRSA, AlgDES, intPtr(56), AlgSHA1},
		{0x002F, AlgRSA, AlgRSA, AlgAES, intPtr(128), AlgSHA1},
	}

	for _, tc := range checks {
		got := DecomposeCipherSuite(tc.id)
		if got.KeyExchange != tc.kex || got.Auth != tc.auth || got.Cipher != tc.cipher || got.Hash != tc.hash {
			t.Errorf("0x%04X (%s): got %+v, want kex=%q auth=%q cipher=%q hash=%q",
				tc.id, CipherName(tc.id), got, tc.kex, tc.auth, tc.cipher, tc.hash)
		}
		if (got.CipherBits == nil) != (tc.cipherBits == nil) || (tc.cipherBits != nil && *got.CipherBits != *tc.cipherBits) {
			t.Errorf("0x%04X (%s): got CipherBits=%v, want %v", tc.id, CipherName(tc.id), got.CipherBits, tc.cipherBits)
		}
	}
}

// --- Part A5: TLS 1.3 key_share, TLS 1.2 Cert/SKEX, DHE, resumption, dedupe ---

func TestServerHelloTLS13KeyShareX25519(t *testing.T) {
	var exts bytes.Buffer
	exts.Write(buildServerSupportedVersionsExt(0x0304))
	exts.Write(buildServerKeyShareExt(0x001D, bytes.Repeat([]byte{0x01}, 32)))
	shBody := buildTestServerHelloBody(0x0303, bytes.Repeat([]byte{0x22}, 32), 0x1302, exts.Bytes())
	rec := wrapTLSRecord(recordTypeHandshake, 0x0303, wrapHandshake(handshakeServerHello, shBody))

	store := NewFindingStore("")
	parser := NewTLSStreamParser(StreamCallbacks{
		OnServerHandshake: func(hs *ServerHandshakeInfo) {
			store.RecordServerHandshake("127.0.0.1:4433", "127.0.0.1:51000", hs)
		},
	})
	if err := parser.Feed(rec); err != nil {
		t.Fatalf("Feed failed: %v", err)
	}

	got := store.Findings()
	if len(got) != 4 {
		t.Fatalf("expected 4 TLS 1.3 findings (no cert findings), got %d: %+v", len(got), got)
	}
	if _, ok := findFinding(got, AlgTLS13, nil); !ok {
		t.Errorf("missing TLSv1.3 finding: %+v", got)
	}
	if _, ok := findFinding(got, AlgECDH, intPtr(256)); !ok {
		t.Errorf("missing ECDH 256 finding: %+v", got)
	}
	if _, ok := findFinding(got, AlgAES, intPtr(256)); !ok {
		t.Errorf("missing AES 256 finding: %+v", got)
	}
	if _, ok := findFinding(got, AlgSHA384, nil); !ok {
		t.Errorf("missing SHA-384 finding: %+v", got)
	}
	if _, ok := findFinding(got, AlgRSA, nil); ok {
		t.Errorf("unexpected RSA certificate finding for TLS 1.3: %+v", got)
	}
}

func TestServerHelloTLS13HybridMLKEM(t *testing.T) {
	var exts bytes.Buffer
	exts.Write(buildServerSupportedVersionsExt(0x0304))
	exts.Write(buildServerKeyShareExt(0x11EC, bytes.Repeat([]byte{0x02}, 16)))
	shBody := buildTestServerHelloBody(0x0303, bytes.Repeat([]byte{0x33}, 32), 0x1302, exts.Bytes())
	rec := wrapTLSRecord(recordTypeHandshake, 0x0303, wrapHandshake(handshakeServerHello, shBody))

	store := NewFindingStore("")
	parser := NewTLSStreamParser(StreamCallbacks{
		OnServerHandshake: func(hs *ServerHandshakeInfo) {
			store.RecordServerHandshake("127.0.0.1:4433", "127.0.0.1:51001", hs)
		},
	})
	if err := parser.Feed(rec); err != nil {
		t.Fatalf("Feed failed: %v", err)
	}

	got := store.Findings()
	if f, ok := findFinding(got, AlgMLKEM, nil); !ok || f.Confidence != ConfidenceHigh {
		t.Fatalf("expected high-confidence ML-KEM (key_size null), got %+v", got)
	}
}

func TestTLS12FullHandshakeChunkedAndSplitCert(t *testing.T) {
	cases := []struct {
		name     string
		keyType  string
		bits     int
		suite    uint16
		wantAlg  string
		wantBits int
		wantHash string
	}{
		{"RSA-2048", "rsa", 2048, 0xC02F, AlgRSA, 2048, AlgSHA256},
		{"RSA-1024", "rsa", 1024, 0xC02F, AlgRSA, 1024, AlgSHA256},
		{"ECDSA-P256", "ecdsa", 256, 0xC02B, AlgECDSA, 256, AlgSHA256},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			certDER := makeSelfSignedCert(t, tc.keyType, tc.bits)
			shBody := buildTestServerHelloBody(0x0303, bytes.Repeat([]byte{0x44}, 32), tc.suite, nil)
			shRec := wrapTLSRecord(recordTypeHandshake, 0x0303, wrapHandshake(handshakeServerHello, shBody))

			// Split the Certificate handshake message across two TLS records.
			certHS := wrapHandshake(handshakeCertificate, buildTestCertificateBody(certDER))
			mid := len(certHS) / 2
			certRec1 := wrapTLSRecord(recordTypeHandshake, 0x0303, certHS[:mid])
			certRec2 := wrapTLSRecord(recordTypeHandshake, 0x0303, certHS[mid:])

			skexRec := wrapTLSRecord(recordTypeHandshake, 0x0303, wrapHandshake(handshakeServerKeyExchange, buildTestSKEXECDHE(0x001D)))
			shdRec := wrapTLSRecord(recordTypeHandshake, 0x0303, wrapHandshake(handshakeServerHelloDone, nil))

			var stream []byte
			stream = append(stream, shRec...)
			stream = append(stream, certRec1...)
			stream = append(stream, certRec2...)
			stream = append(stream, skexRec...)
			stream = append(stream, shdRec...)

			store := NewFindingStore("")
			callCount := 0
			parser := NewTLSStreamParser(StreamCallbacks{
				OnServerHandshake: func(hs *ServerHandshakeInfo) {
					callCount++
					store.RecordServerHandshake("127.0.0.1:4433", "127.0.0.1:52000", hs)
				},
			})

			// Feed in small chunks (37 bytes at a time) to exercise TCP reassembly.
			for i := 0; i < len(stream); i += 37 {
				end := i + 37
				if end > len(stream) {
					end = len(stream)
				}
				if err := parser.Feed(stream[i:end]); err != nil {
					t.Fatalf("Feed chunk failed: %v", err)
				}
			}

			if callCount != 1 {
				t.Fatalf("expected OnServerHandshake exactly once, got %d", callCount)
			}

			got := store.Findings()
			if _, ok := findFinding(got, AlgTLS12, nil); !ok {
				t.Errorf("missing TLSv1.2 finding: %+v", got)
			}
			if _, ok := findFinding(got, AlgECDH, intPtr(256)); !ok {
				t.Errorf("missing ECDH 256 finding: %+v", got)
			}
			if _, ok := findFinding(got, tc.wantAlg, intPtr(tc.wantBits)); !ok {
				t.Errorf("missing %s %d finding: %+v", tc.wantAlg, tc.wantBits, got)
			}
			if _, ok := findFinding(got, tc.wantHash, nil); !ok {
				t.Errorf("missing signature hash %s finding: %+v", tc.wantHash, got)
			}
		})
	}
}

func TestSignatureAlgorithmHashTable(t *testing.T) {
	cases := []struct {
		alg  x509.SignatureAlgorithm
		want string
	}{
		{x509.MD5WithRSA, AlgMD5},
		{x509.SHA1WithRSA, AlgSHA1},
		{x509.ECDSAWithSHA1, AlgSHA1},
		{x509.DSAWithSHA1, AlgSHA1},
		{x509.SHA256WithRSA, AlgSHA256},
		{x509.SHA256WithRSAPSS, AlgSHA256},
		{x509.ECDSAWithSHA256, AlgSHA256},
		{x509.SHA384WithRSA, AlgSHA384},
		{x509.SHA384WithRSAPSS, AlgSHA384},
		{x509.ECDSAWithSHA384, AlgSHA384},
		{x509.SHA512WithRSA, AlgSHA512},
		{x509.SHA512WithRSAPSS, AlgSHA512},
		{x509.ECDSAWithSHA512, AlgSHA512},
		{x509.PureEd25519, ""},
	}
	for _, tc := range cases {
		if got := SignatureAlgorithmHash(tc.alg); got != tc.want {
			t.Errorf("SignatureAlgorithmHash(%v) = %q, want %q", tc.alg, got, tc.want)
		}
	}
}

func TestTLS12DHEServerKeyExchange2048(t *testing.T) {
	// 2048-bit prime placeholder with a leading 0x00 padding byte.
	dhP := make([]byte, 257)
	dhP[0] = 0x00
	dhP[1] = 0xFF
	dhP[256] = 0x01

	shBody := buildTestServerHelloBody(0x0303, bytes.Repeat([]byte{0x66}, 32), 0x009E, nil) // TLS_DHE_RSA_WITH_AES_128_GCM_SHA256
	shRec := wrapTLSRecord(recordTypeHandshake, 0x0303, wrapHandshake(handshakeServerHello, shBody))
	skexRec := wrapTLSRecord(recordTypeHandshake, 0x0303, wrapHandshake(handshakeServerKeyExchange, buildTestSKEXDHE(dhP)))
	shdRec := wrapTLSRecord(recordTypeHandshake, 0x0303, wrapHandshake(handshakeServerHelloDone, nil))

	var stream []byte
	stream = append(stream, shRec...)
	stream = append(stream, skexRec...)
	stream = append(stream, shdRec...)

	store := NewFindingStore("")
	parser := NewTLSStreamParser(StreamCallbacks{
		OnServerHandshake: func(hs *ServerHandshakeInfo) {
			store.RecordServerHandshake("127.0.0.1:4433", "127.0.0.1:53000", hs)
		},
	})
	if err := parser.Feed(stream); err != nil {
		t.Fatalf("Feed failed: %v", err)
	}

	got := store.Findings()
	if _, ok := findFinding(got, AlgDH, intPtr(2048)); !ok {
		t.Fatalf("expected DH 2048 finding, got %+v", got)
	}
}

func TestTLS12SessionResumptionCCS(t *testing.T) {
	shBody := buildTestServerHelloBody(0x0303, bytes.Repeat([]byte{0x77}, 32), 0xC02F, nil)
	shRec := wrapTLSRecord(recordTypeHandshake, 0x0303, wrapHandshake(handshakeServerHello, shBody))
	ccsRec := wrapTLSRecord(recordTypeChangeCipherSpec, 0x0303, []byte{0x01})

	var stream []byte
	stream = append(stream, shRec...)
	stream = append(stream, ccsRec...)

	store := NewFindingStore("")
	callCount := 0
	parser := NewTLSStreamParser(StreamCallbacks{
		OnServerHandshake: func(hs *ServerHandshakeInfo) {
			callCount++
			store.RecordServerHandshake("127.0.0.1:4433", "127.0.0.1:54000", hs)
		},
	})
	if err := parser.Feed(stream); err != nil {
		t.Fatalf("Feed failed: %v", err)
	}
	if callCount != 1 {
		t.Fatalf("expected 1 callback on session resumption CCS, got %d", callCount)
	}

	got := store.Findings()
	f, ok := findFinding(got, AlgRSA, nil)
	if !ok {
		t.Fatalf("expected RSA auth finding with key_size null, got %+v", got)
	}
	if f.Confidence != ConfidenceMedium {
		t.Fatalf("expected medium confidence when cert not seen, got %q", f.Confidence)
	}
}

func TestMalformedCertificateAndSKEXNeverPanic(t *testing.T) {
	shBody := buildTestServerHelloBody(0x0303, bytes.Repeat([]byte{0x88}, 32), 0xC02F, nil)
	shRec := wrapTLSRecord(recordTypeHandshake, 0x0303, wrapHandshake(handshakeServerHello, shBody))
	badCertRec := wrapTLSRecord(recordTypeHandshake, 0x0303, wrapHandshake(handshakeCertificate, []byte{0x00, 0x00, 0x05, 0xDE, 0xAD}))
	badSKEXRec := wrapTLSRecord(recordTypeHandshake, 0x0303, wrapHandshake(handshakeServerKeyExchange, []byte{0x03, 0x00}))
	shdRec := wrapTLSRecord(recordTypeHandshake, 0x0303, wrapHandshake(handshakeServerHelloDone, nil))

	var stream []byte
	stream = append(stream, shRec...)
	stream = append(stream, badCertRec...)
	stream = append(stream, badSKEXRec...)
	stream = append(stream, shdRec...)

	store := NewFindingStore("")
	parser := NewTLSStreamParser(StreamCallbacks{
		OnServerHandshake: func(hs *ServerHandshakeInfo) {
			store.RecordServerHandshake("127.0.0.1:4433", "127.0.0.1:55000", hs)
		},
	})
	if err := parser.Feed(stream); err != nil {
		t.Fatalf("Feed failed on malformed cert/SKEX: %v", err)
	}

	got := store.Findings()
	if _, ok := findFinding(got, AlgECDH, nil); ok {
		t.Fatalf("expected no bogus ECDH finding on malformed SKEX, got %+v", got)
	}
	if _, ok := findFinding(got, AlgRSA, nil); !ok {
		t.Fatalf("expected fallback RSA (null, medium) when cert failed to parse, got %+v", got)
	}
}

func TestDedupeAndLateClientHelloServiceEnrichment(t *testing.T) {
	store := NewFindingStore("")

	// Server handshake arrives FIRST (before ClientHello goroutine).
	hs := &ServerHandshakeInfo{
		ServerHello: &ServerHelloInfo{
			NegotiatedVersion: 0x0304,
			CipherSuite:       0x1302,
			NamedGroup:        0x001D,
		},
	}
	store.RecordServerHandshake("10.0.0.5:443", "10.0.0.1:56000", hs)

	// Confirm service is initially nil.
	for _, f := range store.Findings() {
		if f.Service != nil {
			t.Fatalf("expected nil service before ClientHello, got %q", *f.Service)
		}
	}

	// ClientHello arrives AFTER server handshake with SNI "payments.internal".
	ch := &ClientHelloInfo{
		HighestVersion: 0x0304,
		CipherSuites:   []uint16{0x1302},
		SNI:            "payments.internal",
	}
	store.RecordClientHello("10.0.0.1:56000", "10.0.0.5:443", ch)

	// Every finding from that connection should now have service = "payments.internal".
	for _, f := range store.Findings() {
		if f.Service == nil || *f.Service != "payments.internal" {
			t.Fatalf("expected service payments.internal after late ClientHello, got %+v", f)
		}
	}

	// Re-recording the same finding (same SNI) with lower confidence must NOT downgrade it.
	store.RecordClientHello("10.0.0.1:56001", "10.0.0.5:443", &ClientHelloInfo{
		HighestVersion: 0x0304,
		CipherSuites:   []uint16{0x1302},
		SNI:            "payments.internal",
	})
	store.RecordServerHandshake("10.0.0.5:443", "10.0.0.1:56001", &ServerHandshakeInfo{
		ServerHello: &ServerHelloInfo{
			NegotiatedVersion: 0x0304,
			CipherSuite:       0x1302,
			NamedGroup:        0x001D,
			Partial:           true,
		},
	})
	if f, ok := findFinding(store.Findings(), AlgAES, intPtr(256)); !ok || f.Confidence != ConfidenceHigh {
		t.Fatalf("expected confidence to remain high after duplicate low-confidence finding, got %+v", f)
	}
}

func TestConnEvictionAndBatchedWrites(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "batched.json")
	store := NewFindingStore(outPath)

	// Record a handshake and verify the file is NOT rewritten on every single change.
	store.RecordServerHandshake("10.0.0.9:443", "10.0.0.2:41000", &ServerHandshakeInfo{
		ServerHello: &ServerHelloInfo{
			NegotiatedVersion: 0x0304,
			CipherSuite:       0x1302,
			NamedGroup:        0x001D,
		},
	})
	if _, err := os.Stat(outPath); err == nil {
		t.Fatal("expected output file not to be written before Flush/FinalizePending")
	}
	if store.ConnCount() != 1 {
		t.Fatalf("expected 1 active connection, got %d", store.ConnCount())
	}

	// Flush writes the accumulated findings.
	if err := store.Flush(); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}
	if _, err := os.Stat(outPath); err != nil {
		t.Fatalf("expected output file to exist after Flush: %v", err)
	}

	// Finishing both directions evicts the connection entry while keeping findings.
	store.MarkStreamDone("10.0.0.9:443", "10.0.0.2:41000", true)
	if store.ConnCount() != 1 {
		t.Fatalf("expected 1 connection until both directions finish, got %d", store.ConnCount())
	}
	store.MarkStreamDone("10.0.0.2:41000", "10.0.0.9:443", false)
	if store.ConnCount() != 0 {
		t.Fatalf("expected finished connection to be evicted, got %d", store.ConnCount())
	}
	if len(store.Findings()) != 4 {
		t.Fatalf("expected findings to remain after eviction, got %d", len(store.Findings()))
	}

	// Idle unclosed connection is evicted by EvictIdle.
	store.RecordClientHello("10.0.0.3:42000", "10.0.0.9:443", &ClientHelloInfo{
		HighestVersion: 0x0303,
		CipherSuites:   []uint16{0xC02F},
		SNI:            "idle.local",
	})
	time.Sleep(25 * time.Millisecond)
	if evicted := store.EvictIdle(10 * time.Millisecond); evicted != 1 {
		t.Fatalf("expected 1 idle connection evicted, got %d", evicted)
	}
	if store.ConnCount() != 0 {
		t.Fatalf("expected 0 connections after EvictIdle, got %d", store.ConnCount())
	}
}

func TestMultipleSNIsSurviveAndLateClientHelloRekeysSafely(t *testing.T) {
	store := NewFindingStore("")

	hs := &ServerHandshakeInfo{
		ServerHello: &ServerHelloInfo{
			NegotiatedVersion: 0x0304,
			CipherSuite:       0x1302,
			NamedGroup:        0x001D,
		},
	}

	// Connection 1: normal SNI "alpha.local"
	store.RecordClientHello("10.0.0.1:50001", "10.0.0.5:443", &ClientHelloInfo{
		HighestVersion: 0x0304,
		CipherSuites:   []uint16{0x1302},
		SNI:            "alpha.local",
	})
	store.RecordServerHandshake("10.0.0.5:443", "10.0.0.1:50001", hs)
	store.MarkStreamDone("10.0.0.1:50001", "10.0.0.5:443", false)
	store.MarkStreamDone("10.0.0.5:443", "10.0.0.1:50001", true)

	// Connection 2: server handshake FIRST, then late ClientHello with SNI "beta.local"
	store.RecordServerHandshake("10.0.0.5:443", "10.0.0.2:50002", hs)
	store.RecordClientHello("10.0.0.2:50002", "10.0.0.5:443", &ClientHelloInfo{
		HighestVersion: 0x0304,
		CipherSuites:   []uint16{0x1302},
		SNI:            "beta.local",
	})

	// Expect 8 findings total: 4 for alpha.local + 4 for beta.local, and NO leftover null entries.
	got := store.Findings()
	if len(got) != 8 {
		t.Fatalf("expected 8 findings (4 alpha.local + 4 beta.local), got %d: %+v", len(got), got)
	}
	alphaCount, betaCount, nullCount := 0, 0, 0
	for _, f := range got {
		switch {
		case f.Service == nil:
			nullCount++
		case *f.Service == "alpha.local":
			alphaCount++
		case *f.Service == "beta.local":
			betaCount++
		}
	}
	if alphaCount != 4 || betaCount != 4 || nullCount != 0 {
		t.Fatalf("unexpected service counts: alpha=%d beta=%d null=%d", alphaCount, betaCount, nullCount)
	}

	// Connection 3: genuine no-SNI connection that finishes, followed by Connection 4 with late SNI "gamma.local".
	store.RecordServerHandshake("10.0.0.5:443", "10.0.0.3:50003", hs)
	store.MarkStreamDone("10.0.0.3:50003", "10.0.0.5:443", false)
	store.MarkStreamDone("10.0.0.5:443", "10.0.0.3:50003", true)

	store.RecordServerHandshake("10.0.0.5:443", "10.0.0.4:50004", hs)
	store.RecordClientHello("10.0.0.4:50004", "10.0.0.5:443", &ClientHelloInfo{
		HighestVersion: 0x0304,
		CipherSuites:   []uint16{0x1302},
		SNI:            "gamma.local",
	})

	got = store.Findings()
	gammaCount := 0
	nullCount = 0
	for _, f := range got {
		if f.Service == nil {
			nullCount++
		} else if *f.Service == "gamma.local" {
			gammaCount++
		}
	}
	if nullCount != 4 || gammaCount != 4 {
		t.Fatalf("expected confirmed null (4) and gamma.local (4) to both survive, got null=%d gamma=%d", nullCount, gammaCount)
	}
}
