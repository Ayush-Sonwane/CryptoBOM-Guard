package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/tcpassembly"
	"github.com/google/gopacket/tcpassembly/tcpreader"
)

// Config holds runtime options for the TLS sniffer.
type Config struct {
	Interface  string
	Port       int
	OutputFile string
	PcapFile   string
}

type tlsStreamFactory struct {
	store     *FindingStore
	watchPort uint16
	wg        *sync.WaitGroup
}

type tlsStream struct {
	netFlow       gopacket.Flow
	transportFlow gopacket.Flow
	srcAddr       string
	dstAddr       string
	srcPort       uint16
	dstPort       uint16
	watchPort     uint16
	store         *FindingStore
	wg            *sync.WaitGroup
	r             tcpreader.ReaderStream
}

func (f *tlsStreamFactory) New(netFlow, transportFlow gopacket.Flow) tcpassembly.Stream {
	srcIP, dstIP := endpointsToStrings(netFlow)
	srcPort, dstPort := endpointsToPorts(transportFlow)

	s := &tlsStream{
		netFlow:       netFlow,
		transportFlow: transportFlow,
		srcAddr:       net.JoinHostPort(srcIP, strconv.Itoa(int(srcPort))),
		dstAddr:       net.JoinHostPort(dstIP, strconv.Itoa(int(dstPort))),
		srcPort:       srcPort,
		dstPort:       dstPort,
		watchPort:     f.watchPort,
		store:         f.store,
		wg:            f.wg,
		r:             tcpreader.NewReaderStream(),
	}

	f.wg.Add(1)
	go s.run()
	return &s.r
}

func (s *tlsStream) run() {
	defer s.wg.Done()
	// Always drain ReaderStream to EOF so tcpassembly never blocks on unconsumed data.
	defer func() {
		_, _ = io.Copy(io.Discard, &s.r)
	}()

	parser := NewTLSStreamParser(StreamCallbacks{
		OnClientHello: func(ch *ClientHelloInfo) {
			s.store.RecordClientHello(s.srcAddr, s.dstAddr, ch)
		},
		OnServerHandshake: func(hs *ServerHandshakeInfo) {
			s.store.RecordServerHandshake(s.srcAddr, s.dstAddr, hs)
		},
		OnPartial: func(reason string) {
			serverAddr, clientAddr := s.guessServerAndClient()
			s.store.RecordPartial(serverAddr, clientAddr, reason)
		},
	})

	if err := parser.ParseReader(&s.r); err != nil {
		log.Printf("stream parse skipped (%s -> %s): %v", s.srcAddr, s.dstAddr, err)
	}
	isServer := s.srcPort == s.watchPort && s.dstPort != s.watchPort
	s.store.MarkStreamDone(s.srcAddr, s.dstAddr, isServer)
}

func (s *tlsStream) guessServerAndClient() (serverAddr, clientAddr string) {
	if s.srcPort == s.watchPort && s.dstPort != s.watchPort {
		return s.srcAddr, s.dstAddr
	}
	return s.dstAddr, s.srcAddr
}

func endpointsToStrings(flow gopacket.Flow) (string, string) {
	src, dst := flow.Endpoints()
	return src.String(), dst.String()
}

func endpointsToPorts(flow gopacket.Flow) (uint16, uint16) {
	src, dst := flow.Endpoints()
	return endpointPort(src), endpointPort(dst)
}

func endpointPort(ep gopacket.Endpoint) uint16 {
	raw := ep.Raw()
	if len(raw) == 2 {
		return binary.BigEndian.Uint16(raw)
	}
	return 0
}

func openCaptureHandle(cfg Config) (*pcap.Handle, error) {
	var (
		handle *pcap.Handle
		err    error
	)

	if cfg.PcapFile != "" {
		handle, err = pcap.OpenOffline(cfg.PcapFile)
		if err != nil {
			return nil, fmt.Errorf("open pcap file %q: %w", cfg.PcapFile, err)
		}
	} else {
		handle, err = pcap.OpenLive(cfg.Interface, 65536, true, 250*time.Millisecond)
		if err != nil {
			return nil, fmt.Errorf("open live capture on %q (try running with sudo): %w", cfg.Interface, err)
		}
	}

	bpf := fmt.Sprintf("tcp port %d", cfg.Port)
	if err := handle.SetBPFFilter(bpf); err != nil {
		handle.Close()
		return nil, fmt.Errorf("set BPF filter %q: %w", bpf, err)
	}

	return handle, nil
}

// runCapture opens the pcap source, reassembles TCP streams, and writes findings
// until EOF (for offline pcap) or context cancellation (SIGINT/SIGTERM).
func runCapture(ctx context.Context, cfg Config, store *FindingStore) error {
	handle, err := openCaptureHandle(cfg)
	if err != nil {
		return err
	}
	defer handle.Close()

	if cfg.PcapFile != "" {
		log.Printf("reading pcap %s (link=%s, filter=\"tcp port %d\")", cfg.PcapFile, handle.LinkType(), cfg.Port)
	} else {
		log.Printf("listening on %s (link=%s, filter=\"tcp port %d\")", cfg.Interface, handle.LinkType(), cfg.Port)
	}

	var wg sync.WaitGroup
	factory := &tlsStreamFactory{
		store:     store,
		watchPort: uint16(cfg.Port),
		wg:        &wg,
	}
	streamPool := tcpassembly.NewStreamPool(factory)
	assembler := tcpassembly.NewAssembler(streamPool)

	// Use handle.LinkType() rather than hardcoding Ethernet so loopback/SLL work.
	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	const (
		evictInterval = 30 * time.Second
		connIdleAge   = 2 * time.Minute
		writeInterval = 2 * time.Second
	)
	lastFlush := time.Now()
	lastWrite := time.Now()

loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		default:
		}

		packet, err := packetSource.NextPacket()
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break loop
			}
			if errors.Is(err, pcap.NextErrorTimeoutExpired) {
				if time.Since(lastWrite) > writeInterval {
					_ = store.Flush()
					lastWrite = time.Now()
				}
				if time.Since(lastFlush) > evictInterval {
					assembler.FlushOlderThan(time.Now().Add(-connIdleAge))
					store.EvictIdle(connIdleAge)
					lastFlush = time.Now()
				}
				continue
			}
			log.Printf("warning: packet read error: %v", err)
			continue
		}

		if packet == nil || packet.NetworkLayer() == nil {
			continue
		}
		tcpLayer := packet.Layer(layers.LayerTypeTCP)
		if tcpLayer == nil {
			continue
		}
		tcp, ok := tcpLayer.(*layers.TCP)
		if !ok {
			continue
		}

		ts := packet.Metadata().Timestamp
		if ts.IsZero() {
			ts = time.Now()
		}
		assembler.AssembleWithTimestamp(packet.NetworkLayer().NetworkFlow(), tcp, ts)

		if time.Since(lastWrite) > writeInterval {
			_ = store.Flush()
			lastWrite = time.Now()
		}
		if time.Since(lastFlush) > evictInterval {
			assembler.FlushOlderThan(time.Now().Add(-connIdleAge))
			store.EvictIdle(connIdleAge)
			lastFlush = time.Now()
		}
	}

	// Flush all remaining buffered TCP streams and wait for parsers to finish.
	assembler.FlushAll()
	wg.Wait()
	store.FinalizePending()

	return nil
}
