package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Finding represents one cryptographic observation in the team CBOM JSON schema.
type Finding struct {
	Source     string  `json:"source"`
	Algorithm  string  `json:"algorithm"`
	KeySize    *int    `json:"key_size"`
	Location   string  `json:"location"`
	Service    *string `json:"service"`
	Confidence string  `json:"confidence"`
}

type dedupeKey struct {
	algorithm string
	location  string
}

type connState struct {
	clientAddr          string
	serverAddr          string
	clientHello         *ClientHelloInfo
	serverHello         *ServerHelloInfo
	clientOnlyFinalized bool
	partialReported     bool
}

// FindingStore correlates TLS handshakes across both TCP directions,
// deduplicates findings, and persists them to a JSON file.
type FindingStore struct {
	mu         sync.Mutex
	outputPath string
	findings   []Finding
	indexByKey map[dedupeKey]int
	conns      map[string]*connState
}

// NewFindingStore initializes a FindingStore that writes to outputPath.
func NewFindingStore(outputPath string) *FindingStore {
	return &FindingStore{
		outputPath: outputPath,
		findings:   make([]Finding, 0),
		indexByKey: make(map[dedupeKey]int),
		conns:      make(map[string]*connState),
	}
}

func canonicalConnKey(addrA, addrB string) string {
	if addrA <= addrB {
		return addrA + "<->" + addrB
	}
	return addrB + "<->" + addrA
}

func strPtrOrNil(s string) *string {
	if s == "" {
		return nil
	}
	v := s
	return &v
}

func (s *FindingStore) getOrCreateConnLocked(addrA, addrB string) *connState {
	key := canonicalConnKey(addrA, addrB)
	cs, ok := s.conns[key]
	if !ok {
		cs = &connState{}
		s.conns[key] = cs
	}
	return cs
}

// addOrUpdateFindingLocked inserts a finding or enriches an existing deduplicated entry.
// Returns true if the findings slice changed.
func (s *FindingStore) addOrUpdateFindingLocked(f Finding) bool {
	key := dedupeKey{
		algorithm: f.Algorithm,
		location:  f.Location,
	}
	if idx, exists := s.indexByKey[key]; exists {
		changed := false
		existing := &s.findings[idx]
		if existing.Service == nil && f.Service != nil {
			existing.Service = f.Service
			changed = true
		}
		if confidenceRank(f.Confidence) > confidenceRank(existing.Confidence) {
			existing.Confidence = f.Confidence
			changed = true
		}
		return changed
	}

	s.indexByKey[key] = len(s.findings)
	s.findings = append(s.findings, f)
	return true
}

func confidenceRank(c string) int {
	switch c {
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

// RecordClientHello stores ClientHello metadata for a connection and records
// any weak cipher suites offered by the client.
func (s *FindingStore) RecordClientHello(clientAddr, serverAddr string, ch *ClientHelloInfo) {
	if ch == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	cs := s.getOrCreateConnLocked(clientAddr, serverAddr)
	cs.clientAddr = clientAddr
	cs.serverAddr = serverAddr
	cs.clientHello = ch

	changed := false
	service := strPtrOrNil(ch.SNI)

	// Emit a medium-confidence finding for each weak cipher offered by the client.
	for _, suiteID := range ch.CipherSuites {
		name := CipherName(suiteID)
		if IsWeakCipher(name) {
			f := Finding{
				Source:     "tls",
				Algorithm:  "OFFERED " + name,
				KeySize:    KeySize(name),
				Location:   serverAddr,
				Service:    service,
				Confidence: "medium",
			}
			if s.addOrUpdateFindingLocked(f) {
				changed = true
			}
		}
	}

	// If ServerHello was already processed (e.g., goroutine scheduling order),
	// enrich its SNI service field now that ClientHello is available.
	if cs.serverHello != nil && service != nil {
		sh := cs.serverHello
		alg := VersionString(sh.NegotiatedVersion) + " " + CipherName(sh.CipherSuite)
		if idx, ok := s.indexByKey[dedupeKey{algorithm: alg, location: serverAddr}]; ok {
			if s.findings[idx].Service == nil {
				s.findings[idx].Service = service
				changed = true
			}
		}
	}

	if changed {
		s.writeFileLocked()
	}
}

// RecordServerHello stores ServerHello metadata and emits the negotiated finding.
func (s *FindingStore) RecordServerHello(serverAddr, clientAddr string, sh *ServerHelloInfo) {
	if sh == nil || sh.IsHelloRetryRequest {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	cs := s.getOrCreateConnLocked(clientAddr, serverAddr)
	cs.serverAddr = serverAddr
	cs.clientAddr = clientAddr
	cs.serverHello = sh

	ver := VersionString(sh.NegotiatedVersion)
	cipherName := CipherName(sh.CipherSuite)
	confidence := "high"
	if sh.Partial || strings.HasPrefix(ver, "UNKNOWN_") {
		confidence = "low"
	}

	var service *string
	if cs.clientHello != nil {
		service = strPtrOrNil(cs.clientHello.SNI)
	}

	f := Finding{
		Source:     "tls",
		Algorithm:  ver + " " + cipherName,
		KeySize:    KeySize(cipherName),
		Location:   serverAddr,
		Service:    service,
		Confidence: confidence,
	}

	if s.addOrUpdateFindingLocked(f) {
		s.writeFileLocked()
	}
}

// RecordPartial records a low-confidence finding when a TLS handshake is truncated
// or malformed before a complete ClientHello or ServerHello could be parsed.
func (s *FindingStore) RecordPartial(serverAddr, clientAddr, detail string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cs := s.getOrCreateConnLocked(clientAddr, serverAddr)
	if cs.serverHello != nil || cs.partialReported {
		return
	}
	cs.partialReported = true
	if cs.serverAddr == "" {
		cs.serverAddr = serverAddr
	}

	var service *string
	if cs.clientHello != nil {
		service = strPtrOrNil(cs.clientHello.SNI)
	}

	f := Finding{
		Source:     "tls",
		Algorithm:  "PARTIAL " + detail,
		KeySize:    nil,
		Location:   cs.serverAddr,
		Service:    service,
		Confidence: "low",
	}

	if s.addOrUpdateFindingLocked(f) {
		s.writeFileLocked()
	}
}

// FinalizeConnection emits medium/low confidence offered-suite findings for a
// connection if only ClientHello was observed and no ServerHello arrived.
func (s *FindingStore) FinalizeConnection(addrA, addrB string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cs, ok := s.conns[canonicalConnKey(addrA, addrB)]
	if !ok {
		return
	}
	if s.finalizeConnLocked(cs) {
		s.writeFileLocked()
	}
}

// FinalizePending finalizes all connections that never saw a ServerHello
// (for example at EOF or Ctrl+C) and writes the final JSON output file.
func (s *FindingStore) FinalizePending() {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, cs := range s.conns {
		s.finalizeConnLocked(cs)
	}
	s.writeFileLocked()
}

func (s *FindingStore) finalizeConnLocked(cs *connState) bool {
	if cs.clientHello == nil || cs.serverHello != nil || cs.clientOnlyFinalized {
		return false
	}
	cs.clientOnlyFinalized = true

	ch := cs.clientHello
	ver := VersionString(ch.HighestVersion)
	names := make([]string, 0, len(ch.CipherSuites))
	for _, id := range ch.CipherSuites {
		names = append(names, CipherName(id))
	}

	alg := "OFFERED " + ver
	if len(names) > 0 {
		alg = fmt.Sprintf("OFFERED %s %s", ver, strings.Join(names, ", "))
	}

	var keySize *int
	if len(names) == 1 {
		keySize = KeySize(names[0])
	}

	confidence := "medium"
	if ch.Partial {
		confidence = "low"
	}

	f := Finding{
		Source:     "tls",
		Algorithm:  alg,
		KeySize:    keySize,
		Location:   cs.serverAddr,
		Service:    strPtrOrNil(ch.SNI),
		Confidence: confidence,
	}
	return s.addOrUpdateFindingLocked(f)
}

// Findings returns a copy of all currently recorded findings.
func (s *FindingStore) Findings() []Finding {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]Finding, len(s.findings))
	copy(out, s.findings)
	return out
}

// WriteFile writes all current findings to the configured JSON output file.
func (s *FindingStore) WriteFile() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writeFileLocked()
}

func (s *FindingStore) writeFileLocked() error {
	if s.outputPath == "" {
		return nil
	}

	data, err := json.MarshalIndent(s.findings, "", "  ")
	if err != nil {
		log.Printf("error marshaling findings to JSON: %v", err)
		return err
	}
	data = append(data, '\n')

	dir := filepath.Dir(s.outputPath)
	if dir != "" && dir != "." {
		if mkErr := os.MkdirAll(dir, 0o755); mkErr != nil {
			log.Printf("error creating output directory %s: %v", dir, mkErr)
			return mkErr
		}
	}

	tmpPath := s.outputPath + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o644); err != nil {
		log.Printf("error writing temporary findings file %s: %v", tmpPath, err)
		return err
	}
	if err := os.Rename(tmpPath, s.outputPath); err != nil {
		// Fall back to direct write if rename is blocked.
		_ = os.Remove(tmpPath)
		if wErr := os.WriteFile(s.outputPath, data, 0o644); wErr != nil {
			log.Printf("error writing findings file %s: %v", s.outputPath, wErr)
			return wErr
		}
	}
	return nil
}
