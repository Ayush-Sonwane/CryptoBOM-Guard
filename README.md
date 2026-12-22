# CryptoBOM-Guard TLS Sniffer & Risk Engine

**Passively inspect TLS handshakes and score cryptographic findings with a YAML policy.**

This Go module (`tlssniffer`) contains two binaries:

1. **`tls-sniffer`** — listens on a live interface or reads a `.pcap` file, reassembles TCP streams with [`gopacket`](https://github.com/google/gopacket), decomposes TLS handshakes into canonical cryptographic primitives, and writes `tls_findings.json`.
2. **`risk-engine`** — reads findings JSON from **any** scanner (`ast`, `binary`, or `tls`), evaluates them against `policy.yaml`, and writes `scored.json` with `risk`, `reason`, and `replacement`.

```
interface / .pcap -> TCP reassembly -> TLS decomposition -> tls_findings.json
                                                                  |
                                      ast / binary / tls JSON -> risk-engine (policy.yaml) -> scored.json
```

## Quick start

Tested setup: Ubuntu Linux or WSL2.

```bash
# 1. Install dependencies
sudo apt update
sudo apt install -y golang-go libpcap-dev openssl tcpdump python3

# 2. Fetch Go dependencies and build both binaries
go mod tidy
go build -o tls-sniffer .
go build -o risk-engine ./cmd/risk-engine

# 3. Capture TLS traffic on localhost port 4433
sudo ./tls-sniffer -i lo -port 4433 -o tls_findings.json

# 4. Score findings with policy.yaml
./risk-engine tls_findings.json --policy policy.yaml -o scored.json
```

Press `Ctrl+C` to stop live capture. Final results are saved on exit.

## `tls-sniffer` usage

**Live capture** requires root or `CAP_NET_RAW` / `CAP_NET_ADMIN`:

```bash
sudo setcap cap_net_raw,cap_net_admin=eip ./tls-sniffer
./tls-sniffer -i lo -port 4433 -o tls_findings.json
```

**Offline `.pcap` analysis** needs no special privileges:

```bash
./tls-sniffer -r capture.pcap -port 4433 -o tls_findings.json
```

| Option | Default | What it does |
|---|---|---|
| `-i` | `lo` | Network interface to capture on |
| `-port` | `4433` | TCP port to watch (BPF filter `tcp port <port>`) |
| `-o` | `tls_findings.json` | Output JSON path |
| `-r` | *(empty)* | Read from a `.pcap` file instead of a live interface |

## Output model (frozen 6-field schema)

The sniffer emits **only** these 6 fields per finding (no `id`, `risk`, `reason`, or `replacement`):

```json
[
  {
    "source": "tls",
    "algorithm": "TLSv1.3",
    "key_size": null,
    "location": "127.0.0.1:4433",
    "service": "api.local",
    "confidence": "high"
  },
  {
    "source": "tls",
    "algorithm": "ECDH",
    "key_size": 256,
    "location": "127.0.0.1:4433",
    "service": "api.local",
    "confidence": "high"
  },
  {
    "source": "tls",
    "algorithm": "AES",
    "key_size": 256,
    "location": "127.0.0.1:4433",
    "service": "api.local",
    "confidence": "high"
  },
  {
    "source": "tls",
    "algorithm": "SHA-384",
    "key_size": null,
    "location": "127.0.0.1:4433",
    "service": "api.local",
    "confidence": "high"
  }
]
```

### How decomposition works

Instead of emitting combined strings like `"TLSv1.3 TLS_AES_256_GCM_SHA384"`, each completed server handshake is split into individual canonical findings:

1. **Protocol version**: `TLSv1.3`, `TLSv1.2`, `TLSv1.1`, `TLSv1.0` (`key_size: null`, `confidence: "high"`).
2. **Key exchange**:
   - TLS 1.3: from the `ServerHello` `key_share` extension (`0x0033`).
   - TLS 1.2 and older: from `ServerKeyExchange` (`named_curve` for ECDHE, bit length of `dh_p` for DHE), or from the leaf certificate for static `TLS_RSA_WITH_...`.
3. **Certificate public key (TLS 1.2 and older only)**: `RSA`, `ECDSA`, or `Ed25519` with real bit size from the leaf certificate. If the certificate was not seen (e.g., session resumption or parse failure), the cipher suite authentication algorithm is emitted with `key_size: null` and `confidence: "medium"`.
4. **Certificate signature hash (TLS 1.2 and older only)**: `MD5`, `SHA-1`, `SHA-256`, `SHA-384`, or `SHA-512` from `cert.SignatureAlgorithm` (`PureEd25519` emits no hash finding).
5. **Bulk cipher**: `AES` (128/256), `3DES` (168), `DES` (56/40), `RC4` (128/56/40), `CHACHA20` (256), or `NULL` (`null`).
6. **Hash / MAC / PRF**: `MD5`, `SHA-1`, `SHA-256`, or `SHA-384` from the negotiated cipher suite.

Weak ciphers **offered** by a client (`DES`, `3DES`, `RC4`, `NULL`, and `EXPORT` suites mapped to their underlying cipher) are emitted with `confidence: "medium"`. ClientHello-only connections and malformed/partial handshakes are logged with `log.Printf` rather than written as non-canonical findings.

Findings are deduplicated by `(algorithm, key_size, location)`. On duplicates, the highest confidence is kept and a non-null `service` (SNI) fills in any earlier `null` — even if the `ClientHello` arrives after the server handshake goroutine finishes.

### Canonical algorithm names (`names.go`)

| Category | Canonical names |
|---|---|
| Hash / MAC / PRF | `MD5`, `SHA-1`, `SHA-256`, `SHA-384`, `SHA-512` |
| Symmetric cipher | `DES`, `3DES`, `AES`, `RC4`, `CHACHA20`, `NULL` |
| Asymmetric / KEX | `RSA`, `ECDSA`, `Ed25519`, `ECDH`, `DH`, `ML-KEM` |
| Protocol version | `TLSv1.0`, `TLSv1.1`, `TLSv1.2`, `TLSv1.3` (plus `SSLv3`) |

## `risk-engine` usage

```bash
go build -o risk-engine ./cmd/risk-engine
./risk-engine findings.json --policy policy.yaml -o scored.json
```

Defaults: `--policy policy.yaml`, `-o scored.json`. Arguments work in either order (positional input file before or after flags).

Output preserves the frozen field order: `id` (kept if present, omitted if absent), `source`, `algorithm`, `key_size`, `location`, `service`, `confidence`, `risk`, `reason`, `replacement`.

### `policy.yaml` schema

All scoring rules live in `policy.yaml` — nothing is hardcoded in Go:

- `risk_levels`: ordered list from worst to best (`critical`, `high`, `medium`, `low`, `safe`).
- `default`: `{ risk, reason, replacement }` applied when no rule matches.
- `aliases`: map of variant names to canonical names (matched case-insensitively after stripping spaces and underscores).
- `rules`: evaluated top to bottom, **first match wins**. Each rule has `name`, `match`, `risk`, `reason`, `replacement`. Supported `match` keys (all ANDed):
  - `algorithm` (list of canonical names)
  - `algorithm_regex`
  - `key_size_lt`, `key_size_gte`, `key_size_null`
  - `source`
  - `location_regex`, `service_regex`

#### Example 1: Raise the minimum RSA key size from 2048 to 3072

Change `2048` to `3072` in the two RSA rules in `policy.yaml` (no Go rebuild needed):

```yaml
  - name: critical-rsa-short
    match:
      algorithm: [RSA]
      key_size_lt: 3072
    risk: critical
    reason: "RSA key 3072 bits se chhoti hai"
    replacement: "Abhi RSA-3072; aage ML-KEM / ML-DSA"

  - name: medium-rsa-ge-3072
    match:
      algorithm: [RSA]
      key_size_gte: 3072
    risk: medium
    reason: "RSA quantum computers (Shor's algorithm) se vulnerable hai"
    replacement: "Abhi RSA-3072; aage ML-KEM (FIPS 203) / ML-DSA (FIPS 204)"
```

#### Example 2: Escalate AES-128 for a specific service

Add a rule **above** `low-aes-lt-256`:

```yaml
  - name: payment-aes-128-high
    match:
      algorithm: [AES]
      key_size_lt: 256
      service_regex: "(?i)payment"
    risk: high
    reason: "Payment service mein AES-128 use ho raha hai"
    replacement: "Payment data ke liye AES-256-GCM use karo"
```

## Known limitations

- **TLS 1.3 certificates are encrypted.** `EncryptedExtensions`, `Certificate`, and `Finished` cannot be read passively, so TLS 1.3 handshakes emit **no** certificate public-key or signature-hash findings.
- **Hybrid post-quantum groups report only `ML-KEM`.** Groups such as `X25519MLKEM768` (`0x11EC`), `SecP256r1MLKEM768` (`0x11EB`), `SecP384r1MLKEM1024` (`0x11ED`), and `X25519Kyber768Draft00` (`0x6399`) are emitted as `ML-KEM` with `key_size: null`.
- **HMAC-SHA1 in CBC suites is reported as `SHA-1`.** Suite names ending in `_SHA` (e.g., `TLS_RSA_WITH_AES_128_CBC_SHA`) map to `SHA-1` per the team rule.
- **Only the leaf certificate is parsed.** Intermediate and root CA certificates in a TLS 1.2 chain are not checked.
- **Offered suites are only reported for weak ciphers.** Strong offered suites and offered `SHA-1` are skipped to avoid noise.
- **Password-hashing rule relies on file path hints.** Findings carry no usage context, so the `MD5`/`SHA-1` password rule triggers only when `location` matches `location_regex`.
- **Non-TCP traffic and already-open connections** (UDP/QUIC/DTLS, or handshakes started before capture) are not reported.

## Testing

```bash
go vet ./...
go test -v ./...

# End-to-end TLS 1.2 + TLS 1.3 + risk scoring test (Linux/WSL with sudo + openssl)
chmod +x scripts/test.sh scripts/risk_test.sh
./scripts/risk_test.sh
./scripts/test.sh
```

## Code layout

```
├── main.go                       CLI flags, signal handling, entrypoint
├── capture.go                    pcap handle and tcpassembly stream factory
├── names.go                      Canonical algorithm and metadata constants
├── groups.go                     TLS Supported Group (NamedGroup) lookup table
├── ciphers.go                    IANA cipher suite table and DecomposeCipherSuite
├── parser.go                     TLS record, hello, cert, and SKEX parser
├── output.go                     Frozen 6-field Finding model, dedupe, SNI enrichment
├── parser_test.go                Parser, cipher, cert, DHE, resumption, dedupe tests
├── policy.yaml                   YAML risk scoring rules (Hinglish reasons/replacements)
├── cmd/risk-engine/
│   ├── main.go                   Policy-driven risk engine CLI
│   └── main_test.go              Table, alias, password rule, YAML-change, validation tests
├── testdata/sample_findings.json Sample mixed ast/binary/tls findings for risk_test.sh
├── scripts/
│   ├── test.sh                   End-to-end OpenSSL capture + risk-engine check
│   └── risk_test.sh              Standalone risk-engine smoke test
└── go.mod                        Go module definition (module tlssniffer)
```
