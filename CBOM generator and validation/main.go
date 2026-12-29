package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	iface := flag.String("i", "lo", "Network interface to capture on")
	port := flag.Int("port", 4433, "TCP port to watch")
	outputFile := flag.String("o", "tls_findings.json", "Output JSON file path")
	pcapFile := flag.String("r", "", "Read from a pcap file instead of live capture")
	flag.Parse()

	if *port < 1 || *port > 65535 {
		log.Fatalf("invalid -port %d: must be between 1 and 65535", *port)
	}

	cfg := Config{
		Interface:  *iface,
		Port:       *port,
		OutputFile: *outputFile,
		PcapFile:   *pcapFile,
	}

	store := NewFindingStore(cfg.OutputFile)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := runCapture(ctx, cfg, store); err != nil {
		log.Fatalf("capture failed: %v", err)
	}

	log.Printf("wrote %d finding(s) to %s", len(store.Findings()), cfg.OutputFile)
}
