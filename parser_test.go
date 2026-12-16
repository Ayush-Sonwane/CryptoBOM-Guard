package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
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
	if sh12.NegotiatedVersion != 0x0303 || VersionString(sh12.NegotiatedVersion) != "TLSv1.2" {
		t.Fatalf("expected TLSv1.2 (0x0303), got 0x%04x", sh12.NegotiatedVersion)
	}
	if sh12.CipherSuite != 0xC02F || CipherName(sh12.CipherSuite) != "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" {
		t.Fatalf("unexpected cipher suite: 0x%04x (%s)", sh12.CipherSuite, CipherName(sh12.CipherSuite))
	}

	// TLS 1.3 ServerHello: legacy_version says 0x0303, supported_versions says 0x0304.
	sh13Body := buildTestServerHelloBody(0x0303, normalRandom, 0x1302, buildServerSupportedVersionsExt(0x0304))
	sh13, err := ParseServerHello(sh13Body)
	if err != nil {
		t.Fatalf("ParseServerHello (TLS 1.3) failed: %v", err)
	}
	if sh13.NegotiatedVersion != 0x0304 || VersionString(sh13.NegotiatedVersion) != "TLSv1.3" {
		t.Fatalf("expected TLSv1.3 (0x0304), got 0x%04x", sh13.NegotiatedVersion)
	}
	if sh13.CipherSuite != 0x1302 || CipherName(sh13.CipherSuite) != "TLS_AES_256_GCM_SHA384" {
		t.Fatalf("unexpected cipher suite: 0x%04x", sh13.CipherSuite)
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

func TestHelloRetryRequestIgnoredUntilRealServerHello(t *testing.T) {
	hrrBody := buildTestServerHelloBody(0x0303, helloRetryRequestRandom[:], 0x1301, buildServerSupportedVersionsExt(0x0304))
	hrrRec := wrapTLSRecord(recordTypeHandshake, 0x0303, wrapHandshake(handshakeServerHello, hrrBody))

	realRandom := bytes.Repeat([]byte{0x44}, 32)
	realBody := buildTestServerHelloBody(0x0303, realRandom, 0x1302, buildServerSupportedVersionsExt(0x0304))
	realRec := wrapTLSRecord(recordTypeHandshake, 0x0303, wrapHandshake(handshakeServerHello, realBody))

	var results []*ServerHelloInfo
	parser := NewTLSStreamParser(StreamCallbacks{
		OnServerHello: func(sh *ServerHelloInfo) {
			results = append(results, sh)
		},
	})

	if err := parser.Feed(hrrRec); err != nil {
		t.Fatalf("Feed HRR error: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("expected HRR not to trigger ServerHello finding, got %d", len(results))
	}

	if err := parser.Feed(realRec); err != nil {
		t.Fatalf("Feed real ServerHello error: %v", err)
	}
	if len(results) != 1 || results[0].CipherSuite != 0x1302 {
		t.Fatalf("expected 1 final ServerHello (0x1302), got %+v", results)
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

	for i, tc := range cases {
		_, _ = ParseClientHello(tc)
		_, _ = ParseServerHello(tc)

		p := NewTLSStreamParser(StreamCallbacks{})
		_ = p.Feed(tc)
		p.FlushPartial()
		_ = i
	}
}

func TestFindingStoreOutputAndDedupe(t *testing.T) {
	outPath := filepath.Join(t.TempDir(), "tls_findings.json")
	store := NewFindingStore(outPath)

	// Connection 1: ClientHello with SNI + weak RC4 cipher, then TLS 1.3 ServerHello.
	ch1 := &ClientHelloInfo{
		HighestVersion: 0x0304,
		CipherSuites:   []uint16{0x1302, 0x0005}, // 0x0005 = TLS_RSA_WITH_RC4_128_SHA
		SNI:            "svc.local",
	}
	sh1 := &ServerHelloInfo{
		NegotiatedVersion: 0x0304,
		CipherSuite:       0x1302,
	}
	store.RecordClientHello("127.0.0.1:50001", "127.0.0.1:4433", ch1)
	store.RecordServerHello("127.0.0.1:4433", "127.0.0.1:50001", sh1)

	// Connection 2: Duplicate ServerHello (same version, cipher, server address) should dedupe.
	sh2 := &ServerHelloInfo{
		NegotiatedVersion: 0x0304,
		CipherSuite:       0x1302,
	}
	store.RecordServerHello("127.0.0.1:4433", "127.0.0.1:50002", sh2)

	// Connection 3: ClientHello only (no ServerHello, no SNI).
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

	// Expected 3 findings:
	// 1. OFFERED TLS_RSA_WITH_RC4_128_SHA (medium)
	// 2. TLSv1.3 TLS_AES_256_GCM_SHA384 (high, key_size=256, service="svc.local")
	// 3. OFFERED TLSv1.2 TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (medium, service=null)
	if len(parsed) != 3 {
		t.Fatalf("expected 3 deduplicated findings, got %d:\n%s", len(parsed), string(raw))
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

func TestServerHelloAfterCCSStillParsed(t *testing.T) {
	hrrBody := buildTestServerHelloBody(0x0303, helloRetryRequestRandom[:], 0x1301, buildServerSupportedVersionsExt(0x0304))
	hrrRec := wrapTLSRecord(recordTypeHandshake, 0x0303, wrapHandshake(handshakeServerHello, hrrBody))
	ccsRec := wrapTLSRecord(recordTypeChangeCipherSpec, 0x0303, []byte{0x01})

	realRandom := bytes.Repeat([]byte{0x55}, 32)
	realBody := buildTestServerHelloBody(0x0303, realRandom, 0x1302, buildServerSupportedVersionsExt(0x0304))
	realRec := wrapTLSRecord(recordTypeHandshake, 0x0303, wrapHandshake(handshakeServerHello, realBody))

	var results []*ServerHelloInfo
	parser := NewTLSStreamParser(StreamCallbacks{
		OnServerHello: func(sh *ServerHelloInfo) {
			results = append(results, sh)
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
		t.Fatalf("expected OnServerHello to be called once, got %d", len(results))
	}
	if results[0].CipherSuite != 0x1302 {
		t.Fatalf("expected cipher suite 0x1302, got 0x%04x", results[0].CipherSuite)
	}
}
