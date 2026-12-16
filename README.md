# TLS Sniffer (CryptoBOM-Guard)

Passive TLS handshake sniffer written in Go using `github.com/google/gopacket`. It captures TCP traffic on a network interface (or reads an offline `.pcap` file), reassembles TCP streams, parses TLS `ClientHello` and `ServerHello` messages, and outputs negotiated TLS versions and cipher suites in CryptoBOM-Guard's JSON format.

## Project Structure

```text
tlssniffer/
  main.go          CLI flags, signal handling, entrypoint
  capture.go       pcap handle setup and tcpassembly stream factory
  parser.go        TLS record & ClientHello/ServerHello parsing
  ciphers.go       IANA cipher suite table, GREASE/weak cipher helpers
  output.go        JSON finding model, deduplication, atomic writer
  parser_test.go   Unit tests for ClientHello, ServerHello, chunking, HRR
  scripts/test.sh  End-to-end test using OpenSSL s_server / s_client
  go.mod           Go module definition
```

## Installation (Ubuntu Linux / WSL2)

Install Go, `libpcap` headers (required by `gopacket/pcap`), OpenSSL, and `tcpdump`:

```bash
sudo apt update
sudo apt install -y golang-go libpcap-dev openssl tcpdump
```

Fetch Go module dependencies inside `tlssniffer/`:

```bash
cd tlssniffer
go mod tidy
```

## Build and Unit Tests

```bash
go build -o tls-sniffer .
go vet ./...
go test -v ./...
```

## Usage

Live capture (requires `sudo` or `CAP_NET_RAW`/`CAP_NET_ADMIN` capabilities):

```bash
sudo ./tls-sniffer -i lo -port 4433 -o tls_findings.json
```

Offline `.pcap` analysis (no `sudo` required):

```bash
./tls-sniffer -r capture.pcap -port 4433 -o tls_findings.json
```

### Flags

| Flag | Default | Description |
| --- | --- | --- |
| `-i` | `lo` | Network interface to capture on |
| `-port` | `4433` | TCP port to watch (BPF filter `tcp port <port>`) |
| `-o` | `tls_findings.json` | Output JSON file path |
| `-r` | `""` | Optional offline `.pcap` file path (`pcap.OpenOffline`) |

The output JSON file is rewritten whenever a new finding is discovered and finalized on `SIGINT`/`SIGTERM` (Ctrl+C) or EOF of a `.pcap` file.

## End-to-End Test

```bash
chmod +x scripts/test.sh
./scripts/test.sh
```

The script generates a temporary self-signed certificate, starts `openssl s_server` on port `4433`, runs `tls-sniffer` on `lo`, performs a TLS 1.2 and a TLS 1.3 handshake via `openssl s_client`, stops the sniffer with `SIGINT`, and verifies `tls_findings.json` contains both `TLSv1.2` and `TLSv1.3` findings (`PASS`/`FAIL`).

## JSON Output Format

```json
[
  {
    "source": "tls",
    "algorithm": "TLSv1.3 TLS_AES_256_GCM_SHA384",
    "key_size": 256,
    "location": "127.0.0.1:4433",
    "service": null,
    "confidence": "high"
  }
]
```

### Field Rules

- `source`: Always `"tls"`.
- `algorithm`: `"<version> <chosen cipher suite>"` for negotiated connections, `"OFFERED <cipher>"` for weak client-offered ciphers (`RC4`, `3DES`, `NULL`, `EXPORT`, `DES`), or `"OFFERED <version> <suites...>"` when only `ClientHello` was observed.
- `key_size`: Symmetric key bit length derived from the cipher name (`AES_128` -> `128`, `AES_256` -> `256`, `CHACHA20` -> `256`, `3DES` -> `168`), otherwise `null`.
- `location`: Server `"ip:port"`.
- `service`: SNI hostname from `ClientHello` if present, otherwise `null`.
- `confidence`:
  - `"high"`: `ServerHello` parsed and TLS version determined (including TLS 1.3 `supported_versions` extension `0x0304`, while ignoring `HelloRetryRequest`).
  - `"medium"`: Only `ClientHello` was seen, or weak cipher offered by the client.
  - `"low"`: Truncated or partially parsed TLS handshake.
- Findings are deduplicated by `(algorithm, location)` (version, cipher, server address).

## Known Limitations

- **Encrypted TLS 1.3 handshake messages**: Messages sent after `ServerHello` (such as `EncryptedExtensions`, `Certificate`, and `Finished`) are encrypted in TLS 1.3 and are not parsed passively.
- **Transport protocol scope**: Only IPv4 and IPv6 TCP traffic matching `tcp port <port>` is analyzed (no UDP/QUIC/DTLS).
- **Root privileges**: Live packet capture requires `sudo` (or Linux capabilities on the compiled binary); use `-r capture.pcap` for unprivileged offline analysis.
- **Handshake visibility**: Connections already in progress before the sniffer starts have no `ClientHello`/`ServerHello` visible and will not be reported.
