# CryptoBOM-Guard (TLS Sniffer, AST Scanner, Risk Engine & CBOM Exporter)

**Discover cryptographic primitives in live/offline TLS traffic and Python source code, score them with an editable YAML policy, and export a CycloneDX 1.6 CBOM.**

This branch (`TLS-Sniffer`) includes four tools sharing one frozen 6-field JSON finding schema:

1. **`tls-sniffer`** (Go) — passively captures live traffic or reads `.pcap` files, reassembles TCP streams with [`gopacket`](https://github.com/google/gopacket), and decomposes TLS 1.0–1.3 handshakes into canonical primitives (`tls_findings.json`).
2. **`ast-scanner`** (Rust) — parses Python source files or directories with Tree-sitter and detects `hashlib`, `Crypto` / `Cryptodome` (PyCryptodome), `cryptography.hazmat`, and legacy `ssl` protocol usage (`ast_findings.json`).
3. **`risk-engine`** (Go) — evaluates findings from **any** scanner (`ast`, `binary`, or `tls`) against `policy.yaml` and emits `scored.json` with `risk`, `reason`, and `replacement`.
4. **`cbom-export`** (Go) — merges findings from `--ast`, `--tls`, `--binary`, and/or `--scored`, assigns deterministic IDs (`F-001`, `F-002`, …), and writes a **CycloneDX 1.6 JSON CBOM** (`cbom.json`).

```
interface / .pcap ──► tls-sniffer ──► tls_findings.json ┐
Python source     ──► ast-scanner ──► ast_findings.json ├─► risk-engine (policy.yaml) ──► scored.json ──► cbom-export ──► cbom.json
binary scanner    ──► (external)  ──► bin_findings.json ┘                                                               (CycloneDX 1.6)
```

## Quick start (Ubuntu / WSL2)

```bash
# 1. Install dependencies
sudo apt update
sudo apt install -y golang-go libpcap-dev openssl tcpdump python3

# 2. Build the Go binaries
go build -o tls-sniffer .
go build -o risk-engine ./cmd/risk-engine
go build -o cbom-export ./cmd/cbom-export

# 3. Build the Rust AST scanner
cd ast-scanner && cargo build --release && cd ..

# 4. Run the full pipeline
./ast-scanner/target/release/ast-scanner path/to/python -o ast_findings.json
sudo ./tls-sniffer -i lo -port 4433 -o tls_findings.json
./risk-engine tls_findings.json --policy policy.yaml -o scored.json
./cbom-export --ast ast_findings.json --scored scored.json -o cbom.json
```

## Frozen 6-field finding schema


Every scanner emits **only** these 6 fields (`id` is added during merge; `risk`, `reason`, `replacement` are added by `risk-engine`):
## Frozen 6-field finding schema


Every scanner emits **only** these 6 fields (`id` is added during merge; `risk`, `reason`, `replacement` are added by `risk-engine`):## Frozen 6-field finding schema


Every scanner emits **only** these 6 fields (`id` is added during merge; `risk`, `reason`, `replacement` are added by `risk-engine`):
```json
[
  {
    "source": "tls",
    "algorithm": "TLSv1.3",
    "key_size": null,
    "location": "127.0.0.1:4433",
    "service": "api.local",
    "confidence": "high"
  }
]
```

| Field | Meaning |
|---|---|
| `source` | `"tls"`, `"ast"`, or `"binary"` |
| `algorithm` | Canonical team name (see table below) |
| `key_size` | Key size in bits, or `null` if unknown / not applicable |
| `location` | Server `ip:port` (TLS) or `path/to/file.py:line` (AST) |
| `service` | SNI hostname (TLS), or `null` |
| `confidence` | `"high"`, `"medium"`, or `"low"` |

### Canonical algorithm names (`names.go`)

| Category | Canonical names |
|---|---|
| Hash / MAC / PRF | `MD5`, `SHA-1`, `SHA-256`, `SHA-384`, `SHA-512` |
| Symmetric cipher | `DES`, `3DES`, `AES`, `RC4`, `CHACHA20`, `NULL` |
| Asymmetric / KEX | `RSA`, `ECDSA`, `Ed25519`, `ECDH`, `DH`, `ML-KEM` |
| Protocol version | `TLSv1.0`, `TLSv1.1`, `TLSv1.2`, `TLSv1.3` (plus `SSLv3`) |

## `tls-sniffer`

```bash
# Live capture (root or CAP_NET_RAW/CAP_NET_ADMIN)
sudo ./tls-sniffer -i lo -port 4433 -o tls_findings.json

# Offline pcap analysis (no root required)
./tls-sniffer -r capture.pcap -port 4433 -o tls_findings.json
```

- **Decomposed output:** each completed handshake emits separate findings for protocol version, key exchange (`key_share` for TLS 1.3; `ServerKeyExchange` / static RSA for TLS 1.2), leaf certificate public key + signature hash (TLS 1.2 and older only), bulk cipher, and hash/MAC/PRF.
- **Deduplication & memory hygiene:** deduplicated by `(algorithm, key_size, location, service)` so multiple SNIs on the same server IP/port survive. Late `ClientHello` SNIs safely re-key no-SNI findings without dropping confirmed no-SNI connections. Finished/idle `conns` entries are evicted automatically and JSON writes are batched every 2 s (and flushed on exit).
- **Weak offered ciphers:** client-offered `DES`, `3DES`, `RC4`, `NULL` (including `EXPORT` suites) emit `confidence: "medium"`. ClientHello-only flows and malformed handshakes are logged, not written as non-canonical findings.

## `ast-scanner` (Python)

```bash
cd ast-scanner
cargo run -- sample.py                        # JSON to stdout
cargo run -- path/to/dir -o ast_findings.json # recursive directory scan
```

Detects:
- `hashlib` (`md5`, `sha1`, `sha256`, `sha384`, `sha512`, `new("...")`, `from hashlib import ... [as ...]`, `import hashlib as ...`)
- `Crypto` / `Cryptodome` (`Cipher`: `DES`, `DES3`, `ARC4`, `AES`, `ChaCha20*`; `Hash`: `MD5`, `SHA*`; `PublicKey`: `RSA.generate(bits)`, `ECC.generate(curve=...)`)
- `cryptography.hazmat.primitives` (`hashes.*`, `ciphers.algorithms.*`, `asymmetric.rsa`, `ec`, `ed25519`)
- `ssl` legacy protocol constants (`PROTOCOL_TLSv1*`, `TLSVersion.TLSv1*`)

Ignores comments and non-Python files.

## `risk-engine` & `policy.yaml`

```bash
./risk-engine findings.json --policy policy.yaml -o scored.json
```

Arguments work in either order (input file before or after flags). All rules live in **`policy.yaml`** (clear English `reason` and `replacement` text, no hardcoded rules in Go):

- `risk_levels`: `critical`, `high`, `medium`, `low`, `safe`.
- `aliases` & `pattern_aliases`: normalize variants (`SHA1` → `SHA-1`, `TripleDES` → `3DES`) and composite names (`AES-128-GCM` → `AES` with key size `128`, `AES-256-CBC` → `AES` with key size `256`).
- `rules`: evaluated top to bottom, **first match wins**. Policy loading fails on unknown risk levels, invalid regexes, empty/ineffective match conditions, or unquoted YAML `NULL` (always quote `"NULL"`).
- `password-hash-weak` matches whole path/name segments (`auth/`, `login.py`, `user_password.py`), avoiding false positives like `authors.py`.

## `cbom-export` (CycloneDX 1.6)

```bash
./cbom-export --ast ast_findings.json --tls tls_findings.json --binary binary_findings.json -o cbom.json
./cbom-export --scored scored.json -o cbom.json
```

- Deduplicates by `(algorithm, key_size, location, service)` keeping highest confidence and any available risk metadata.
- Assigns deterministic IDs (`F-001`, `F-002`, …).
- Maps TLS versions to `protocolProperties` (`type: "tls"`) and algorithms to `algorithmProperties` (`primitive`, `parameterSetIdentifier`, `cryptoFunctions`).
- Splits `file.py:42` into `evidence.occurrences[].location` + `line`, while leaving `ip:port` endpoints intact.
- Validates against CycloneDX 1.6 via `cyclonedx-cli validate --input-file cbom.json --input-format json --input-version v1_6`.

## Known limitations

- **TLS 1.3 certificates are encrypted** and cannot be inspected passively.
- **Hybrid post-quantum groups** (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X25519Kyber768Draft00`) are reported as `ML-KEM` with `key_size: null`.
- **HMAC-SHA1 in CBC suites** (`*_SHA`) is reported as `SHA-1`.
- **Only the leaf certificate** is parsed in TLS 1.2.
- **Password-hashing rule** relies on file path hints because findings carry no usage context.
- **Binary scanner** lives on a separate branch; `cbom-export --binary` is ready to consume its output.

## Testing & CI

```bash
# Go checks (includes offline synthetic pcap test and race detector)
gofmt -l .
go vet ./...
go test -race -v ./...
bash ./scripts/risk_test.sh
bash ./scripts/test.sh          # live loopback capture (requires sudo + openssl)

# Rust checks
cd ast-scanner
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```
```bash
# Go checks (includes offline synthetic pcap test and race detector)
gofmt -l .
go vet ./...
go test -race -v ./...
bash ./scripts/risk_test.sh
bash ./scripts/test.sh          # live loopback capture (requires sudo + openssl)

# Rust checks
cd ast-scanner
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```
```bash
# Go checks (includes offline synthetic pcap test and race detector)
gofmt -l .
go vet ./...
go test -race -v ./...
bash ./scripts/risk_test.sh
bash ./scripts/test.sh          # live loopback capture (requires sudo + openssl)

# Rust checks
cd ast-scanner
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```
```bash
# Go checks (includes offline synthetic pcap test and race detector)
gofmt -l .
go vet ./...
go test -race -v ./...
bash ./scripts/risk_test.sh
bash ./scripts/test.sh          # live loopback capture (requires sudo + openssl)

# Rust checks
cd ast-scanner
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

