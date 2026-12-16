package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
)

const (
	// TLS record content types (RFC 5246 / RFC 8446).
	recordTypeChangeCipherSpec uint8 = 0x14
	recordTypeAlert            uint8 = 0x15
	recordTypeHandshake        uint8 = 0x16
	recordTypeApplicationData  uint8 = 0x17

	// TLS handshake message types.
	handshakeClientHello uint8 = 0x01
	handshakeServerHello uint8 = 0x02

	// TLS extension types.
	extServerName        uint16 = 0x0000
	extSupportedVersions uint16 = 0x002b

	// maxTLSRecordLength bounds incoming record lengths (16 KiB + 2 KiB overhead).
	maxTLSRecordLength    = 18432
	maxHandshakeMsgLength = 1024 * 1024
)

// helloRetryRequestRandom is the fixed 32-byte SHA-256("HelloRetryRequest")
// sentinel value defined in RFC 8446 Section 4.1.3.
var helloRetryRequestRandom = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// ClientHelloInfo holds the parsed fields of a TLS ClientHello message.
type ClientHelloInfo struct {
	LegacyVersion  uint16
	HighestVersion uint16
	CipherSuites   []uint16
	SNI            string
	Partial        bool
}

// ServerHelloInfo holds the parsed fields of a TLS ServerHello message.
type ServerHelloInfo struct {
	LegacyVersion       uint16
	NegotiatedVersion   uint16
	CipherSuite         uint16
	IsHelloRetryRequest bool
	Partial             bool
}

// VersionString converts a 16-bit TLS protocol version into its display string.
func VersionString(v uint16) string {
	switch v {
	case 0x0304:
		return "TLSv1.3"
	case 0x0303:
		return "TLSv1.2"
	case 0x0302:
		return "TLSv1.1"
	case 0x0301:
		return "TLSv1.0"
	case 0x0300:
		return "SSLv3"
	default:
		return fmt.Sprintf("UNKNOWN_0x%04X", v)
	}
}

// ParseClientHello parses the body of a ClientHello handshake message
// (starting immediately after the 4-byte handshake header).
// On truncated extension data, it may return partial info along with an error.
func ParseClientHello(body []byte) (*ClientHelloInfo, error) {
	// Minimum: legacy_version (2) + random (32) + session_id_len (1) = 35 bytes.
	if len(body) < 35 {
		return nil, fmt.Errorf("ClientHello too short (%d bytes)", len(body))
	}

	info := &ClientHelloInfo{
		LegacyVersion: binary.BigEndian.Uint16(body[0:2]),
	}
	info.HighestVersion = info.LegacyVersion

	// Skip 32-byte random at bytes [2:34].
	offset := 34

	// Legacy session ID.
	sidLen := int(body[offset])
	offset++
	if offset+sidLen > len(body) {
		info.Partial = true
		return info, errors.New("ClientHello truncated in session ID")
	}
	offset += sidLen

	// Cipher suites list (2-byte length followed by 2-byte suite IDs).
	if offset+2 > len(body) {
		info.Partial = true
		return info, errors.New("ClientHello truncated before cipher suites")
	}
	csLen := int(binary.BigEndian.Uint16(body[offset : offset+2]))
	offset += 2
	if csLen < 2 || csLen%2 != 0 || offset+csLen > len(body) {
		info.Partial = true
		return info, fmt.Errorf("ClientHello invalid cipher suites length %d", csLen)
	}

	for i := 0; i < csLen; i += 2 {
		suite := binary.BigEndian.Uint16(body[offset+i : offset+i+2])
		if IsIgnoredClientSuite(suite) {
			continue
		}
		info.CipherSuites = append(info.CipherSuites, suite)
	}
	offset += csLen

	// Compression methods (1-byte length + methods).
	if offset+1 > len(body) {
		info.Partial = true
		return info, errors.New("ClientHello truncated before compression methods")
	}
	compLen := int(body[offset])
	offset++
	if offset+compLen > len(body) {
		info.Partial = true
		return info, errors.New("ClientHello truncated in compression methods")
	}
	offset += compLen

	// Extensions are optional (e.g., older SSLv3/TLS 1.0 ClientHellos).
	if offset == len(body) {
		return info, nil
	}

	if offset+2 > len(body) {
		info.Partial = true
		return info, errors.New("ClientHello truncated before extensions length")
	}
	extTotalLen := int(binary.BigEndian.Uint16(body[offset : offset+2]))
	offset += 2
	if offset+extTotalLen > len(body) {
		info.Partial = true
		return info, errors.New("ClientHello extensions truncated")
	}

	extEnd := offset + extTotalLen
	var highestSupported uint16
	for offset+4 <= extEnd {
		extType := binary.BigEndian.Uint16(body[offset : offset+2])
		extLen := int(binary.BigEndian.Uint16(body[offset+2 : offset+4]))
		offset += 4
		if offset+extLen > extEnd {
			info.Partial = true
			return info, fmt.Errorf("ClientHello extension 0x%04x truncated", extType)
		}
		extData := body[offset : offset+extLen]
		offset += extLen

		switch extType {
		case extServerName:
			if sni := parseSNIExtension(extData); sni != "" {
				info.SNI = sni
			}
		case extSupportedVersions:
			if v := parseClientSupportedVersions(extData); v > highestSupported {
				highestSupported = v
			}
		}
	}

	if highestSupported != 0 {
		info.HighestVersion = highestSupported
	}
	return info, nil
}

// parseSNIExtension extracts the first host_name (type 0x00) from a server_name extension.
func parseSNIExtension(data []byte) string {
	if len(data) < 2 {
		return ""
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if 2+listLen > len(data) {
		return ""
	}
	pos := 2
	end := 2 + listLen
	for pos+3 <= end {
		nameType := data[pos]
		nameLen := int(binary.BigEndian.Uint16(data[pos+1 : pos+3]))
		pos += 3
		if pos+nameLen > end {
			return ""
		}
		if nameType == 0x00 && nameLen > 0 {
			return string(data[pos : pos+nameLen])
		}
		pos += nameLen
	}
	return ""
}

// parseClientSupportedVersions returns the highest non-GREASE TLS version
// offered in the ClientHello supported_versions extension (RFC 8446 Section 4.2.1).
func parseClientSupportedVersions(data []byte) uint16 {
	if len(data) < 1 {
		return 0
	}
	listLen := int(data[0])
	if listLen%2 != 0 || 1+listLen > len(data) {
		return 0
	}
	var highest uint16
	for i := 1; i+1 < 1+listLen; i += 2 {
		v := binary.BigEndian.Uint16(data[i : i+2])
		if IsGREASE(v) {
			continue
		}
		// Standard SSL/TLS versions lie in 0x0300..0x0304.
		if v >= 0x0300 && v <= 0x03FF && v > highest {
			highest = v
		}
	}
	return highest
}

// ParseServerHello parses the body of a ServerHello handshake message
// (starting immediately after the 4-byte handshake header).
func ParseServerHello(body []byte) (*ServerHelloInfo, error) {
	// Minimum: legacy_version (2) + random (32) + session_id_len (1) = 35 bytes.
	if len(body) < 35 {
		return nil, fmt.Errorf("ServerHello too short (%d bytes)", len(body))
	}

	info := &ServerHelloInfo{
		LegacyVersion: binary.BigEndian.Uint16(body[0:2]),
	}
	info.NegotiatedVersion = info.LegacyVersion

	random := body[2:34]
	if bytes.Equal(random, helloRetryRequestRandom[:]) {
		info.IsHelloRetryRequest = true
	}

	offset := 34
	sidLen := int(body[offset])
	offset++
	if offset+sidLen > len(body) {
		info.Partial = true
		return info, errors.New("ServerHello truncated in session ID")
	}
	offset += sidLen

	// Chosen cipher suite (2 bytes) + compression method (1 byte).
	if offset+3 > len(body) {
		info.Partial = true
		return info, errors.New("ServerHello truncated before cipher suite")
	}
	info.CipherSuite = binary.BigEndian.Uint16(body[offset : offset+2])
	offset += 3 // 2 bytes cipher suite + 1 byte compression method

	if offset == len(body) {
		return info, nil
	}

	if offset+2 > len(body) {
		info.Partial = true
		return info, errors.New("ServerHello truncated before extensions length")
	}
	extTotalLen := int(binary.BigEndian.Uint16(body[offset : offset+2]))
	offset += 2
	if offset+extTotalLen > len(body) {
		info.Partial = true
		return info, errors.New("ServerHello extensions truncated")
	}

	extEnd := offset + extTotalLen
	for offset+4 <= extEnd {
		extType := binary.BigEndian.Uint16(body[offset : offset+2])
		extLen := int(binary.BigEndian.Uint16(body[offset+2 : offset+4]))
		offset += 4
		if offset+extLen > extEnd {
			info.Partial = true
			return info, fmt.Errorf("ServerHello extension 0x%04x truncated", extType)
		}
		extData := body[offset : offset+extLen]
		offset += extLen

		// In ServerHello, supported_versions contains a single 2-byte selected version.
		if extType == extSupportedVersions && len(extData) >= 2 {
			info.NegotiatedVersion = binary.BigEndian.Uint16(extData[0:2])
		}
	}

	return info, nil
}

// StreamCallbacks receives parsed TLS handshake messages from a single TCP stream.
type StreamCallbacks struct {
	OnClientHello func(*ClientHelloInfo)
	OnServerHello func(*ServerHelloInfo)
	OnPartial     func(reason string)
}

// TLSStreamParser incrementally buffers TCP stream bytes, parses TLS records,
// reassembles handshake messages spanning multiple records, and invokes callbacks.
type TLSStreamParser struct {
	tcpBuf    []byte
	hsBuf     []byte
	callbacks StreamCallbacks
	done      bool
	seenTLS   bool
	sawCCS    bool
}

// NewTLSStreamParser constructs a parser for one unidirectional TCP stream.
func NewTLSStreamParser(cb StreamCallbacks) *TLSStreamParser {
	return &TLSStreamParser{callbacks: cb}
}

// Done reports whether parsing for this stream is finished (e.g., final ServerHello seen).
func (p *TLSStreamParser) Done() bool {
	return p.done
}

// Feed appends a chunk of reassembled TCP payload bytes and parses any complete
// TLS records and handshake messages now available.
func (p *TLSStreamParser) Feed(chunk []byte) error {
	if p.done || len(chunk) == 0 {
		return nil
	}
	p.tcpBuf = append(p.tcpBuf, chunk...)

	for len(p.tcpBuf) >= 5 {
		contentType := p.tcpBuf[0]
		recVer := binary.BigEndian.Uint16(p.tcpBuf[1:3])
		recLen := int(binary.BigEndian.Uint16(p.tcpBuf[3:5]))

		if !isValidRecordHeader(contentType, recVer, recLen) {
			p.tcpBuf = nil
			return fmt.Errorf("invalid TLS record header (type=0x%02x ver=0x%04x len=%d)", contentType, recVer, recLen)
		}

		// Wait until the entire TLS record payload has arrived.
		if len(p.tcpBuf) < 5+recLen {
			break
		}

		p.seenTLS = true
		payload := make([]byte, recLen)
		copy(payload, p.tcpBuf[5:5+recLen])
		p.consumeTCPBytes(5 + recLen)

		switch contentType {
		case recordTypeHandshake:
			if p.sawCCS && !looksLikePlainServerHello(payload) {
				// Encrypted Finished (or post-CCS handshake) record; ignore it.
				continue
			}
			p.hsBuf = append(p.hsBuf, payload...)
			if err := p.processHandshakeBuffer(); err != nil {
				return err
			}
			if p.done {
				return nil
			}
		case recordTypeChangeCipherSpec:
			p.sawCCS = true
			continue
		case recordTypeAlert:
			// Safe to skip while waiting for handshake messages.
			continue
		case recordTypeApplicationData:
			// Encrypted TLS 1.3 data after ServerHello cannot be parsed passively.
			p.done = true
			return nil
		}
	}

	return nil
}

// ParseReader reads reassembled TCP bytes from r until EOF, stream completion,
// or a malformed record error.
func (p *TLSStreamParser) ParseReader(r io.Reader) error {
	buf := make([]byte, 4096)
	for !p.done {
		n, err := r.Read(buf)
		if n > 0 {
			if feedErr := p.Feed(buf[:n]); feedErr != nil {
				return feedErr
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return err
		}
	}
	p.FlushPartial()
	return nil
}

// FlushPartial checks for incomplete trailing handshake messages when a stream ends.
func (p *TLSStreamParser) FlushPartial() {
	if p.done {
		return
	}
	if len(p.hsBuf) > 4 {
		hsType := p.hsBuf[0]
		if hsType == handshakeClientHello {
			if ch, err := ParseClientHello(p.hsBuf[4:]); ch != nil && p.callbacks.OnClientHello != nil {
				ch.Partial = true
				p.callbacks.OnClientHello(ch)
				return
			} else if err != nil && p.callbacks.OnPartial != nil {
				p.callbacks.OnPartial(err.Error())
				return
			}
		} else if hsType == handshakeServerHello {
			if sh, err := ParseServerHello(p.hsBuf[4:]); sh != nil && !sh.IsHelloRetryRequest && p.callbacks.OnServerHello != nil {
				sh.Partial = true
				p.callbacks.OnServerHello(sh)
				return
			} else if err != nil && p.callbacks.OnPartial != nil {
				p.callbacks.OnPartial(err.Error())
				return
			}
		}
	}
	if p.seenTLS && (len(p.tcpBuf) > 0 || len(p.hsBuf) > 0) && p.callbacks.OnPartial != nil {
		p.callbacks.OnPartial("truncated TLS handshake at EOF")
	}
}

func (p *TLSStreamParser) consumeTCPBytes(n int) {
	if n >= len(p.tcpBuf) {
		p.tcpBuf = p.tcpBuf[:0]
		return
	}
	copy(p.tcpBuf, p.tcpBuf[n:])
	p.tcpBuf = p.tcpBuf[:len(p.tcpBuf)-n]
}

func (p *TLSStreamParser) consumeHandshakeBytes(n int) {
	if n >= len(p.hsBuf) {
		p.hsBuf = p.hsBuf[:0]
		return
	}
	copy(p.hsBuf, p.hsBuf[n:])
	p.hsBuf = p.hsBuf[:len(p.hsBuf)-n]
}

func (p *TLSStreamParser) processHandshakeBuffer() error {
	for len(p.hsBuf) >= 4 {
		hsType := p.hsBuf[0]
		hsLen := int(p.hsBuf[1])<<16 | int(p.hsBuf[2])<<8 | int(p.hsBuf[3])

		if hsLen > maxHandshakeMsgLength {
			p.hsBuf = nil
			return fmt.Errorf("handshake message too large (%d bytes)", hsLen)
		}
		if len(p.hsBuf) < 4+hsLen {
			// Wait for additional TLS records to complete this handshake message.
			break
		}

		// Copy body before advancing p.hsBuf so callbacks hold an independent slice.
		body := make([]byte, hsLen)
		copy(body, p.hsBuf[4:4+hsLen])
		p.consumeHandshakeBytes(4 + hsLen)

		switch hsType {
		case handshakeClientHello:
			ch, err := ParseClientHello(body)
			if err != nil {
				log.Printf("skipping malformed ClientHello: %v", err)
				if ch != nil && ch.Partial && p.callbacks.OnClientHello != nil {
					p.callbacks.OnClientHello(ch)
				} else if p.callbacks.OnPartial != nil {
					p.callbacks.OnPartial(err.Error())
				}
				continue
			}
			if p.callbacks.OnClientHello != nil {
				p.callbacks.OnClientHello(ch)
			}
		case handshakeServerHello:
			sh, err := ParseServerHello(body)
			if err != nil {
				log.Printf("skipping malformed ServerHello: %v", err)
				if sh != nil && sh.Partial && !sh.IsHelloRetryRequest && p.callbacks.OnServerHello != nil {
					p.callbacks.OnServerHello(sh)
				} else if p.callbacks.OnPartial != nil {
					p.callbacks.OnPartial(err.Error())
				}
				continue
			}
			if sh.IsHelloRetryRequest {
				log.Printf("detected TLS 1.3 HelloRetryRequest; waiting for final ServerHello")
				continue
			}
			if p.callbacks.OnServerHello != nil {
				p.callbacks.OnServerHello(sh)
			}
			p.done = true
			return nil
		default:
			// Ignore other handshake messages (Certificate, ServerKeyExchange, etc.).
			continue
		}
	}
	return nil
}

func looksLikePlainServerHello(payload []byte) bool {
	if len(payload) < 4 || payload[0] != handshakeServerHello {
		return false
	}
	hsLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	return 4+hsLen == len(payload)
}

func isValidRecordHeader(contentType uint8, version uint16, length int) bool {
	switch contentType {
	case recordTypeChangeCipherSpec, recordTypeAlert, recordTypeHandshake, recordTypeApplicationData:
	default:
		return false
	}
	// TLS/SSL record legacy major version is always 0x03 (SSL 3.0 / TLS 1.0..1.3).
	if version>>8 != 0x03 {
		return false
	}
	if length <= 0 || length > maxTLSRecordLength {
		return false
	}
	return true
}
