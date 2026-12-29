package main

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Finding represents one cryptographic observation in the frozen team CBOM JSON schema.
// Do NOT add extra fields here; id is added by the merge tool and risk/reason/replacement
// are added by the risk engine.
type Finding struct {
	Source     string  `json:"source"`
	Algorithm  string  `json:"algorithm"`
	KeySize    *int    `json:"key_size"`
	Location   string  `json:"location"`
	Service    *string `json:"service"`
	Confidence string  `json:"confidence"`
}

type dedupeKey struct {
	algorithm  string
	hasKeySize bool
	keySize    int
	location   string
	service    string // "" represents nil (unknown SNI)
}

func makeDedupeKey(f Finding) dedupeKey {
	k := dedupeKey{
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

type connState struct {
	clientAddr          string
	serverAddr          string
	clientHello         *ClientHelloInfo
	serverHS            *ServerHandshakeInfo
	findingKeys         []dedupeKey
	clientOnlyFinalized bool
	clientDone          bool
	serverDone          bool
	lastSeen            time.Time
}

// FindingStore correlates TLS handshakes across both TCP directions,
// deduplicates findings by (algorithm, key_size, location, service), and persists them to JSON.
type FindingStore struct {
	mu             sync.Mutex
	outputPath     string
	findings       []Finding
	indexByKey     map[dedupeKey]int
	conns          map[string]*connState
	activeNoSNI    map[dedupeKey]map[*connState]bool
	confirmedNoSNI map[dedupeKey]bool
	dirty          bool
}

// NewFindingStore initializes a FindingStore that writes to outputPath.
func NewFindingStore(outputPath string) *FindingStore {
	return &FindingStore{
		outputPath:     outputPath,
		findings:       make([]Finding, 0),
		indexByKey:     make(map[dedupeKey]int),
		conns:          make(map[string]*connState),
		activeNoSNI:    make(map[dedupeKey]map[*connState]bool),
		confirmedNoSNI: make(map[dedupeKey]bool),
	}
}

func canonicalConnKey(addrA, addrB string) string {
	if addrA <= addrB {
		return addrA + "<->" + addrB
	}
	return addrB + "<->" + addrA
}

func (s *FindingStore) getOrCreateConnLocked(addrA, addrB string) *connState {
	key := canonicalConnKey(addrA, addrB)
	cs, ok := s.conns[key]
	if !ok {
		cs = &connState{}
		s.conns[key] = cs
	}
	cs.lastSeen = time.Now()
	return cs
}

func (cs *connState) trackFindingKey(key dedupeKey) {
	for _, existing := range cs.findingKeys {
		if existing == key {
			return
		}
	}
	cs.findingKeys = append(cs.findingKeys, key)
}

// addOrUpdateFindingLocked inserts a finding or enriches an existing deduplicated entry.
// Returns the dedupeKey and true if the findings slice changed.
func (s *FindingStore) addOrUpdateFindingLocked(f Finding) (dedupeKey, bool) {
	key := makeDedupeKey(f)
	if idx, exists := s.indexByKey[key]; exists {
		changed := false
		existing := &s.findings[idx]
		if existing.Service == nil && f.Service != nil {
			existing.Service = copyStrPtr(f.Service)
			changed = true
		}
		if confidenceRank(f.Confidence) > confidenceRank(existing.Confidence) {
			existing.Confidence = f.Confidence
			changed = true
		}
		return key, changed
	}

	// Copy pointer fields so callers cannot mutate stored findings later.
	f.KeySize = copyIntPtr(f.KeySize)
	f.Service = copyStrPtr(f.Service)

	s.indexByKey[key] = len(s.findings)
	s.findings = append(s.findings, f)
	return key, true
}

func (s *FindingStore) addConnFindingLocked(cs *connState, f Finding) bool {
	key, changed := s.addOrUpdateFindingLocked(f)
	cs.trackFindingKey(key)
	if key.service == "" {
		owners, ok := s.activeNoSNI[key]
		if !ok {
			owners = make(map[*connState]bool)
			s.activeNoSNI[key] = owners
		}
		owners[cs] = true
	}
	return changed
}

// removeFindingAtLocked deletes s.findings[idx] and shifts subsequent indexes in indexByKey.
func (s *FindingStore) removeFindingAtLocked(idx int) {
	oldKey := makeDedupeKey(s.findings[idx])
	delete(s.indexByKey, oldKey)
	s.findings = append(s.findings[:idx], s.findings[idx+1:]...)
	for j := idx; j < len(s.findings); j++ {
		s.indexByKey[makeDedupeKey(s.findings[j])] = j
	}
}

// releaseConnLocked removes cs from activeNoSNI tracking; any no-SNI finding owned
// by a connection that finished without an SNI becomes confirmed and is kept.
func (s *FindingStore) releaseConnLocked(connKey string, cs *connState) {
	hasSNI := cs.clientHello != nil && cs.clientHello.SNI != ""
	for _, k := range cs.findingKeys {
		if k.service != "" {
			continue
		}
		if owners, ok := s.activeNoSNI[k]; ok {
			delete(owners, cs)
			if len(owners) == 0 {
				delete(s.activeNoSNI, k)
			}
		}
		if !hasSNI {
			s.confirmedNoSNI[k] = true
		}
	}
	s.finalizeConnLocked(cs)
	delete(s.conns, connKey)
}

func confidenceRank(c string) int {
	switch c {
	case ConfidenceHigh:
		return 3
	case ConfidenceMedium:
		return 2
	case ConfidenceLow:
		return 1
	default:
		return 0
	}
}

func isWeakOfferedCipher(alg string) bool {
	switch alg {
	case AlgDES, Alg3DES, AlgRC4, AlgNULL:
		return true
	default:
		return false
	}
}

// RecordClientHello stores ClientHello metadata for a connection, emits medium-confidence
// findings for weak bulk ciphers offered by the client (DES, 3DES, RC4, NULL), and
// back-fills SNI onto any findings already emitted for this connection.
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

	// Emit a medium-confidence finding for each weak bulk cipher offered by the client.
	// EXPORT suites are mapped to their underlying cipher (e.g., DES or RC4).
	for _, suiteID := range ch.CipherSuites {
		name := CipherName(suiteID)
		if !IsWeakCipher(name) {
			continue
		}
		parts := DecomposeCipherSuite(suiteID)
		if isWeakOfferedCipher(parts.Cipher) {
			f := Finding{
				Source:     SourceTLS,
				Algorithm:  parts.Cipher,
				KeySize:    copyIntPtr(parts.CipherBits),
				Location:   serverAddr,
				Service:    copyStrPtr(service),
				Confidence: ConfidenceMedium,
			}
			if s.addConnFindingLocked(cs, f) {
				changed = true
			}
		} else if parts.Cipher != "" {
			log.Printf("skipping non-canonical offered weak cipher %q from suite %s (%s)", parts.Cipher, name, serverAddr)
		}
	}

	// If the server handshake arrived before the ClientHello (goroutine ordering),
	// re-key every no-SNI finding recorded for this connection to the new service.
	// Only remove the old no-SNI entry when no other active or confirmed no-SNI
	// connection relies on it.
	if service != nil {
		for i, oldKey := range cs.findingKeys {
			if oldKey.service != "" {
				continue
			}
			oldIdx, ok := s.indexByKey[oldKey]
			if !ok {
				continue
			}
			promoted := s.findings[oldIdx]
			promoted.Service = copyStrPtr(service)
			promoted.KeySize = copyIntPtr(promoted.KeySize)

			// Detach cs from activeNoSNI tracking for oldKey.
			if owners, exists := s.activeNoSNI[oldKey]; exists {
				delete(owners, cs)
				if len(owners) == 0 {
					delete(s.activeNoSNI, oldKey)
				}
			}

			newKey, upsertChanged := s.addOrUpdateFindingLocked(promoted)
			if upsertChanged {
				changed = true
			}
			cs.findingKeys[i] = newKey

			// Remove the temporary no-SNI finding only if no other connection owns it.
			if !s.confirmedNoSNI[oldKey] && len(s.activeNoSNI[oldKey]) == 0 {
				if delIdx, stillThere := s.indexByKey[oldKey]; stillThere {
					s.removeFindingAtLocked(delIdx)
					changed = true
				}
			}
		}
	}

	if changed {
		s.dirty = true
	}
}

// RecordServerHandshake decomposes a completed (or EOF-flushed) server TLS handshake
// into canonical per-primitive findings and persists them.
func (s *FindingStore) RecordServerHandshake(serverAddr, clientAddr string, hs *ServerHandshakeInfo) {
	if hs == nil || hs.ServerHello == nil || hs.ServerHello.IsHelloRetryRequest {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	cs := s.getOrCreateConnLocked(clientAddr, serverAddr)
	cs.serverAddr = serverAddr
	cs.clientAddr = clientAddr
	cs.serverHS = hs

	sh := hs.ServerHello
	ver := VersionString(sh.NegotiatedVersion)
	cipherName := CipherName(sh.CipherSuite)
	parts := DecomposeCipherSuite(sh.CipherSuite)

	baseConf := ConfidenceHigh
	if sh.Partial || strings.HasPrefix(ver, "UNKNOWN_") {
		baseConf = ConfidenceLow
	}

	var service *string
	if cs.clientHello != nil {
		service = strPtrOrNil(cs.clientHello.SNI)
	}

	changed := false
	emit := func(alg string, keySize *int, conf string) {
		f := Finding{
			Source:     SourceTLS,
			Algorithm:  alg,
			KeySize:    copyIntPtr(keySize),
			Location:   serverAddr,
			Service:    copyStrPtr(service),
			Confidence: conf,
		}
		if s.addConnFindingLocked(cs, f) {
			changed = true
		}
	}

	// 1. Protocol version.
	if !strings.HasPrefix(ver, "UNKNOWN_") {
		emit(ver, nil, baseConf)
	} else {
		log.Printf("skipping unknown TLS version %s from %s", ver, serverAddr)
	}

	isTLS13 := sh.NegotiatedVersion >= 0x0304

	// 2. Key exchange.
	if isTLS13 {
		if sh.NamedGroup != 0 {
			if grp, ok := LookupNamedGroup(sh.NamedGroup); ok {
				emit(grp.Algorithm, grp.KeySize, baseConf)
			} else {
				log.Printf("unknown TLS 1.3 key_share group 0x%04x from %s", sh.NamedGroup, serverAddr)
			}
		}
	} else {
		switch {
		case suiteUsesECDHE(sh.CipherSuite):
			groupID := hs.SKEXGroup
			if groupID == 0 {
				groupID = sh.NamedGroup
			}
			if groupID != 0 {
				if grp, ok := LookupNamedGroup(groupID); ok {
					emit(grp.Algorithm, grp.KeySize, baseConf)
				} else {
					log.Printf("unknown TLS 1.2 ECDHE named group 0x%04x from %s", groupID, serverAddr)
				}
			}
		case suiteUsesDHE(sh.CipherSuite):
			if hs.SKEXDHBits != nil {
				emit(AlgDH, hs.SKEXDHBits, baseConf)
			} else if sh.NamedGroup != 0 {
				if grp, ok := LookupNamedGroup(sh.NamedGroup); ok {
					emit(grp.Algorithm, grp.KeySize, baseConf)
				} else {
					log.Printf("unknown TLS 1.2 DH named group 0x%04x from %s", sh.NamedGroup, serverAddr)
				}
			}
		case parts.KeyExchange == AlgRSA:
			// Static RSA key exchange has no ServerKeyExchange message; reuse leaf cert size if seen.
			var ks *int
			if hs.Cert != nil && hs.Cert.PublicKeyAlg == AlgRSA {
				ks = hs.Cert.KeySize
			}
			emit(AlgRSA, ks, baseConf)
		}
	}

	// 3 & 4. Certificate public key and signature hash (TLS 1.2 and older only).
	// In TLS 1.3 the certificate is encrypted, so emit nothing and do not guess.
	if !isTLS13 {
		if hs.Cert != nil {
			if hs.Cert.PublicKeyAlg != "" {
				emit(hs.Cert.PublicKeyAlg, hs.Cert.KeySize, ConfidenceHigh)
			}
			if hs.Cert.SigHashAlg != "" {
				emit(hs.Cert.SigHashAlg, nil, ConfidenceHigh)
			}
		} else {
			// Certificate was not seen (e.g., session resumption or parse failure):
			// fall back to suite authentication with key_size null and medium confidence.
			switch parts.Auth {
			case AlgRSA, AlgECDSA:
				emit(parts.Auth, nil, ConfidenceMedium)
			case "DSA":
				log.Printf("certificate auth DSA (suite %s) from %s not emitted (not in canonical list)", cipherName, serverAddr)
			}
		}
	}

	// 5. Bulk cipher from the chosen suite.
	if parts.Cipher != "" {
		if parts.Cipher == "RC2" {
			log.Printf("skipping non-canonical bulk cipher RC2 from suite %s (%s)", cipherName, serverAddr)
		} else {
			emit(parts.Cipher, parts.CipherBits, baseConf)
		}
	}

	// 6. Hash / MAC / PRF from the chosen suite.
	if parts.Hash != "" && parts.Hash != AlgNULL {
		emit(parts.Hash, nil, baseConf)
	}

	if changed {
		s.dirty = true
	}
}

// RecordPartial logs incomplete or malformed TLS handshakes without polluting
// the JSON findings output with non-canonical "PARTIAL ..." strings.
func (s *FindingStore) RecordPartial(serverAddr, clientAddr, detail string) {
	log.Printf("partial TLS handshake (%s <-> %s): %s", clientAddr, serverAddr, detail)
}

// FinalizeConnection logs ClientHello-only connections (no ServerHello observed)
// without emitting non-canonical "OFFERED <version> <suite list>" findings.
func (s *FindingStore) FinalizeConnection(addrA, addrB string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cs, ok := s.conns[canonicalConnKey(addrA, addrB)]
	if !ok {
		return
	}
	s.finalizeConnLocked(cs)
}

// MarkStreamDone records that one direction of a TCP connection has finished
// parsing. Once both directions have finished, the connection state is evicted
// from memory while keeping its already-recorded findings.
func (s *FindingStore) MarkStreamDone(srcAddr, dstAddr string, isServer bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := canonicalConnKey(srcAddr, dstAddr)
	cs, ok := s.conns[key]
	if !ok {
		return
	}
	cs.lastSeen = time.Now()
	if (cs.serverAddr != "" && srcAddr == cs.serverAddr) || (cs.serverAddr == "" && isServer) {
		cs.serverDone = true
	} else {
		cs.clientDone = true
	}
	if cs.clientDone && cs.serverDone {
		s.releaseConnLocked(key, cs)
	}
}

// EvictIdle removes finished connections and connections idle longer than maxAge.
// Returns the number of evicted entries.
func (s *FindingStore) EvictIdle(maxAge time.Duration) int {
	s.mu.Lock()
	defer s.mu.Unlock()

	cutoff := time.Now().Add(-maxAge)
	evicted := 0
	for key, cs := range s.conns {
		if (cs.clientDone && cs.serverDone) || cs.lastSeen.Before(cutoff) {
			s.releaseConnLocked(key, cs)
			evicted++
		}
	}
	return evicted
}

// ConnCount returns the number of currently tracked connections in memory.
func (s *FindingStore) ConnCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.conns)
}

// Flush writes findings to disk only if changes have accumulated since the last write.
func (s *FindingStore) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dirty {
		return nil
	}
	err := s.writeFileLocked()
	if err == nil {
		s.dirty = false
	}
	return err
}

// FinalizePending logs all connections that never saw a ServerHello
// (for example at EOF or Ctrl+C), clears tracked connection state, and writes
// the final JSON output file.
func (s *FindingStore) FinalizePending() {
	s.mu.Lock()
	defer s.mu.Unlock()

	for key, cs := range s.conns {
		s.releaseConnLocked(key, cs)
	}
	if err := s.writeFileLocked(); err == nil {
		s.dirty = false
	}
}

func (s *FindingStore) finalizeConnLocked(cs *connState) {
	if cs.clientHello == nil || cs.serverHS != nil || cs.clientOnlyFinalized {
		return
	}
	cs.clientOnlyFinalized = true

	ch := cs.clientHello
	ver := VersionString(ch.HighestVersion)
	names := make([]string, 0, len(ch.CipherSuites))
	for _, id := range ch.CipherSuites {
		names = append(names, CipherName(id))
	}
	log.Printf("ClientHello-only connection (%s -> %s, sni=%q): offered %s [%s]",
		cs.clientAddr, cs.serverAddr, ch.SNI, ver, strings.Join(names, ", "))
}

// Findings returns a copy of all currently recorded findings.
func (s *FindingStore) Findings() []Finding {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]Finding, len(s.findings))
	for i, f := range s.findings {
		f.KeySize = copyIntPtr(f.KeySize)
		f.Service = copyStrPtr(f.Service)
		out[i] = f
	}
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
