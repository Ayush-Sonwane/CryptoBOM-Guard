package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

func appendTCPPacket(t *testing.T, w *pcapgo.Writer, srcIP, dstIP net.IP, srcPort, dstPort uint16, seq, ack uint32, syn, fin, psh bool, payload []byte, ts time.Time) {
	t.Helper()
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		DstMAC:       net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      64,
		Protocol: layers.IPProtocolTCP,
		SrcIP:    srcIP,
		DstIP:    dstIP,
	}
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(srcPort),
		DstPort: layers.TCPPort(dstPort),
		Seq:     seq,
		Ack:     ack,
		SYN:     syn,
		ACK:     ack != 0,
		FIN:     fin,
		PSH:     psh,
		Window:  65535,
	}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatalf("SetNetworkLayerForChecksum failed: %v", err)
	}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	var err error
	if len(payload) > 0 {
		err = gopacket.SerializeLayers(buf, opts, eth, ip, tcp, gopacket.Payload(payload))
	} else {
		err = gopacket.SerializeLayers(buf, opts, eth, ip, tcp)
	}
	if err != nil {
		t.Fatalf("SerializeLayers failed: %v", err)
	}
	data := buf.Bytes()
	ci := gopacket.CaptureInfo{
		Timestamp:     ts,
		CaptureLength: len(data),
		Length:        len(data),
	}
	if err := w.WritePacket(ci, data); err != nil {
		t.Fatalf("WritePacket failed: %v", err)
	}
}

func writeTLS13Flow(t *testing.T, w *pcapgo.Writer, clientIP, serverIP net.IP, clientPort, serverPort uint16, sni string, suite uint16, group uint16, base time.Time) {
	t.Helper()
	chBody := buildTestClientHelloBody(0x0303, []uint16{suite}, append(buildSNIExtension(sni), buildClientSupportedVersionsExt(0x0304, 0x0303)...))
	chRec := wrapTLSRecord(recordTypeHandshake, 0x0301, wrapHandshake(handshakeClientHello, chBody))

	var shExts bytes.Buffer
	shExts.Write(buildServerSupportedVersionsExt(0x0304))
	shExts.Write(buildServerKeyShareExt(group, bytes.Repeat([]byte{0x05}, 32)))
	shBody := buildTestServerHelloBody(0x0303, bytes.Repeat([]byte{0x22}, 32), suite, shExts.Bytes())
	shRec := wrapTLSRecord(recordTypeHandshake, 0x0303, wrapHandshake(handshakeServerHello, shBody))

	// TCP 3-way handshake
	appendTCPPacket(t, w, clientIP, serverIP, clientPort, serverPort, 100, 0, true, false, false, nil, base)
	appendTCPPacket(t, w, serverIP, clientIP, serverPort, clientPort, 200, 101, true, false, false, nil, base.Add(time.Millisecond))
	appendTCPPacket(t, w, clientIP, serverIP, clientPort, serverPort, 101, 201, false, false, false, nil, base.Add(2*time.Millisecond))

	// ClientHello and ServerHello
	appendTCPPacket(t, w, clientIP, serverIP, clientPort, serverPort, 101, 201, false, false, true, chRec, base.Add(3*time.Millisecond))
	appendTCPPacket(t, w, serverIP, clientIP, serverPort, clientPort, 201, uint32(101+len(chRec)), false, false, true, shRec, base.Add(4*time.Millisecond))

	// FIN from both directions so streams flush cleanly
	appendTCPPacket(t, w, clientIP, serverIP, clientPort, serverPort, uint32(101+len(chRec)), uint32(201+len(shRec)), false, true, false, nil, base.Add(5*time.Millisecond))
	appendTCPPacket(t, w, serverIP, clientIP, serverPort, clientPort, uint32(201+len(shRec)), uint32(102+len(chRec)), false, true, false, nil, base.Add(6*time.Millisecond))
}

func TestRunCaptureOfflinePcapMultiSNI(t *testing.T) {
	tmp := t.TempDir()
	pcapPath := filepath.Join(tmp, "tls13.pcap")
	outPath := filepath.Join(tmp, "tls_findings.json")

	f, err := os.Create(pcapPath)
	if err != nil {
		t.Fatalf("create pcap: %v", err)
	}
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		_ = f.Close()
		t.Fatalf("WriteFileHeader: %v", err)
	}

	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	clientIP := net.IPv4(10, 0, 0, 10)
	serverIP := net.IPv4(10, 0, 0, 20)

	// Flow 1: api.example.com with x25519 (ECDH 256) + AES-256-GCM-SHA384
	writeTLS13Flow(t, w, clientIP, serverIP, 51001, 4433, "api.example.com", 0x1302, 0x001D, now)
	// Flow 2: pqc.example.com with X25519MLKEM768 (ML-KEM) + AES-128-GCM-SHA256
	writeTLS13Flow(t, w, clientIP, serverIP, 51002, 4433, "pqc.example.com", 0x1301, 0x11EC, now.Add(time.Second))

	if err := f.Close(); err != nil {
		t.Fatalf("close pcap: %v", err)
	}

	store := NewFindingStore(outPath)
	cfg := Config{
		Port:       4433,
		OutputFile: outPath,
		PcapFile:   pcapPath,
	}
	if err := runCapture(context.Background(), cfg, store); err != nil {
		t.Fatalf("runCapture failed: %v", err)
	}

	if store.ConnCount() != 0 {
		t.Fatalf("expected all connections evicted after pcap EOF, got %d", store.ConnCount())
	}

	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read output JSON: %v", err)
	}

	// Verify frozen 6-field schema strictly.
	var generic []map[string]interface{}
	if err := json.Unmarshal(raw, &generic); err != nil {
		t.Fatalf("invalid output JSON: %v\n%s", err, string(raw))
	}
	if len(generic) != 8 {
		t.Fatalf("expected 8 findings (4 per SNI), got %d:\n%s", len(generic), string(raw))
	}
	for i, entry := range generic {
		if len(entry) != 6 {
			t.Errorf("finding[%d] expected 6 fields, got %d: %v", i, len(entry), entry)
		}
		for _, k := range []string{"source", "algorithm", "key_size", "location", "service", "confidence"} {
			if _, ok := entry[k]; !ok {
				t.Errorf("finding[%d] missing field %q", i, k)
			}
		}
	}

	var findings []Finding
	if err := json.Unmarshal(raw, &findings); err != nil {
		t.Fatalf("unmarshal Finding slice: %v", err)
	}

	hasServiceAlg := func(svc, alg string, ks *int) bool {
		for _, item := range findings {
			if item.Service == nil || *item.Service != svc || item.Algorithm != alg {
				continue
			}
			if (item.KeySize == nil) != (ks == nil) {
				continue
			}
			if ks != nil && *item.KeySize != *ks {
				continue
			}
			return true
		}
		return false
	}

	if !hasServiceAlg("api.example.com", AlgTLS13, nil) ||
		!hasServiceAlg("api.example.com", AlgECDH, intPtr(256)) ||
		!hasServiceAlg("api.example.com", AlgAES, intPtr(256)) ||
		!hasServiceAlg("api.example.com", AlgSHA384, nil) {
		t.Errorf("missing expected api.example.com findings in:\n%s", string(raw))
	}
	if !hasServiceAlg("pqc.example.com", AlgTLS13, nil) ||
		!hasServiceAlg("pqc.example.com", AlgMLKEM, nil) ||
		!hasServiceAlg("pqc.example.com", AlgAES, intPtr(128)) ||
		!hasServiceAlg("pqc.example.com", AlgSHA256, nil) {
		t.Errorf("missing expected pqc.example.com findings in:\n%s", string(raw))
	}
}
