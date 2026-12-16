# CryptoBOM-Guard TLS Sniffer

**Find out which TLS versions and cipher suites are really in use on your network, without touching the traffic.**

This Go tool listens passively (live interface or `.pcap` file), reassembles TCP streams with [`gopacket`](https://github.com/google/gopacket), reads the TLS `ClientHello` and `ServerHello` messages, and writes the results as CryptoBOM-Guard JSON.

```
interface / .pcap → TCP reassembly → Hello parsing → deduplication → tls_findings.json
```

## Quick start

Tested setup: Ubuntu Linux or WSL2.

```bash
# 1. Install dependencies
sudo apt update
sudo apt install -y golang-go libpcap-dev openssl tcpdump

# 2. Build
cd tlssniffer
go mod tidy
go build -o tls-sniffer .

# 3. Capture on localhost port 4433
sudo ./tls-sniffer -i lo -port 4433 -o tls_findings.json
```

Press `Ctrl+C` to stop. The final results are saved on exit.

## Ways to run it

**Live capture** needs root or the `CAP_NET_RAW` / `CAP_NET_ADMIN` capabilities. To avoid running with `sudo` each time:

```bash
sudo setcap cap_net_raw,cap_net_admin=eip ./tls-sniffer
./tls-sniffer -i lo -port 4433
```

**Offline analysis** of a capture file needs no special privileges:

```bash
./tls-sniffer -r capture.pcap -port 4433 -o tls_findings.json
```

| Option | Default | What it does |
|---|---|---|
| `-i` | `lo` | Interface to listen on |
| `-port` | `4433` | TCP port to watch (BPF filter `tcp port <port>`) |
| `-o` | `tls_findings.json` | Where to write findings |
| `-r` | *(empty)* | Read from a `.pcap` file instead of an interface |

The output file is rewritten each time a new finding appears, and finalized on `SIGINT`, `SIGTERM` or end of the `.pcap` file.

## Understanding the output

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

| Field | Meaning |
|---|---|
| `source` | Always `"tls"` |
| `algorithm` | What was seen (see below) |
| `key_size` | Symmetric key length in bits, or `null` if it can't be derived from the cipher name |
| `location` | Server `ip:port` |
| `service` | SNI hostname from the `ClientHello`, or `null` |
| `confidence` | `high`, `medium` or `low` |

### `algorithm` formats

| Format | When you see it |
|---|---|
| `<version> <cipher>` | The connection was negotiated |
| `OFFERED <cipher>` | A client offered a weak cipher (RC4, 3DES, DES, NULL, EXPORT) |
| `OFFERED <version> <suites...>` | Only the `ClientHello` was observed |

### Confidence levels

- **high:** the `ServerHello` was parsed and the version determined. TLS 1.3 is identified through the `supported_versions` extension (`0x0304`), and `HelloRetryRequest` is ignored.
- **medium:** only the `ClientHello` was seen, or the client offered a weak cipher.
- **low:** the handshake was truncated or only partly parsed.

Key sizes follow the cipher name: AES-128 → 128, AES-256 → 256, ChaCha20 → 256, 3DES → 168. Findings are deduplicated by `(algorithm, location)`.

## What it can't see

- **Encrypted TLS 1.3 messages.** `EncryptedExtensions`, `Certificate` and `Finished` are not parsed.
- **Non-TCP traffic.** UDP, QUIC and DTLS are ignored. Only TCP over IPv4 or IPv6 on the chosen port is analyzed.
- **Connections already open.** If the handshake happened before the sniffer started, the connection is not reported.

## Testing

Unit tests cover `ClientHello` and `ServerHello` parsing, chunked input and `HelloRetryRequest`:

```bash
go vet ./...
go test -v ./...
```

The end-to-end test runs real handshakes:

```bash
chmod +x scripts/test.sh
./scripts/test.sh
```

It creates a temporary self-signed certificate, starts `openssl s_server` on port 4433, runs the sniffer on `lo`, and connects once with TLS 1.2 and once with TLS 1.3. It reports **PASS** if both versions appear in `tls_findings.json`, otherwise **FAIL**.

## Code layout

```
tlssniffer/
├── main.go          CLI flags, signal handling, entrypoint
├── capture.go       pcap handle and tcpassembly stream factory
├── parser.go        TLS record, ClientHello and ServerHello parsing
├── ciphers.go       IANA cipher suite table, GREASE and weak cipher helpers
├── output.go        Finding model, deduplication, atomic writer
├── parser_test.go   Parser unit tests
├── scripts/test.sh  End-to-end test with OpenSSL
└── go.mod           Go module definition
```
