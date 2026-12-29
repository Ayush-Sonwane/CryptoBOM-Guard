# CryptoBOM-Guard — CBOM Generator (Member 3)

## Overview

The CBOM Generator module upgrades `cmd/cbom-export` and introduces the reusable `internal/cbom` Go package to merge multi-scanner cryptographic findings into a standards-compliant **CycloneDX 1.6 JSON** Cryptography Bill of Materials (CBOM), enrich them with asset ownership and dependency relationships, validate them offline against the official OWASP CycloneDX 1.6 schema, and emit dashboard-ready summary and audit artifacts.

## Architecture

```text
ast_findings.json    ─┐
binary_findings.json ─┼─► internal/cbom/loader.go      (strict parse + team adapters)
tls_findings.json    ─┤         │
scored.json          ─┘         ▼
                      internal/cbom/normalizer.go      (canonical alg/mode/location)
                                │
                                ▼
                      internal/cbom/merger.go          (dedupe, provenance, conflicts, run_id)
                                │
assets.json          ─────────► ▼
                      internal/cbom/ownership.go       (owner/Tier-0 mapping + unmapped warnings)
                                │
                                ▼
                      internal/cbom/dependencies.go    (components, services, dependency graph)
                                │
                                ▼
                      internal/cbom/generator.go       (CycloneDX 1.6 JSON + secret redaction)
                                │
schemas/*.schema.json ────────► ▼
                      internal/cbom/validator.go       (offline Draft-07 schema + semantic checks)
                                │
                                ▼
                      internal/cbom/exporter.go        (atomic replace; protects prior valid CBOM)
                                │
                ┌───────────────┼───────────────┬───────────────┐
                ▼               ▼               ▼               ▼
          output/cbom.json  validation_report.json  validation.log  summary.json
```

## Installation & Dependencies

- **Go:** 1.18+ (tested with Go 1.27.5 on Windows amd64)
- **Go module dependencies:**
  - `github.com/santhosh-tekuri/jsonschema/v5 v5.3.1` (JSON Schema Draft-07 offline validator)
  - Existing repository dependencies (`github.com/google/gopacket`, `gopkg.in/yaml.v3`)
- **Bundled schemas (offline):** `schemas/bom-1.6.schema.json`, `schemas/spdx.schema.json`, `schemas/jsf-0.82.schema.json` (Apache-2.0)

No live packet capture, `libpcap`, or administrator privileges are required to build or run `cbom-export`.

### Windows PowerShell Setup

```powershell
# Verify Go is installed
go version

# Run tests
go test -v ./cmd/cbom-export
go test -cover ./internal/cbom/...
```

### Linux / WSL Setup

```bash
go version
go test -race -v ./cmd/cbom-export ./internal/cbom/...
```

## Supported Input Formats

### 1. Frozen 6-field team finding schema (with optional enriched fields)

```json
[
  {
    "source": "tls",
    "algorithm": "AES",
    "key_size": 256,
    "location": "127.0.0.1:4433",
    "service": "api.local",
    "confidence": "high"
  }
]
```

Optional enriched fields supported: `id`, `finding_id`, `run_id`, `asset_id`, `asset_name`, `application`, `environment`, `owner`, `risk`, `risk_score`, `readiness_score`, `reason`, `replacement`, `remediation_status`, `criticality`, `tier0`, `dependencies`, `asset_type`, `mode`, `padding`, `parameters`, `curve`, `oid`, `protocol_type`, `protocol_version`, `line`, `offset`, `symbol`, `context`, `certificate`, `crypto_material`, `synthetic`.

### 2. Team Format Adapters

| Format | Source | Detected Shape |
|---|---|---|
| Standard CryptoBOM-Guard array | `ast`, `binary`, `tls`, `scored` | `[ { "source", "algorithm", ... } ]` |
| Member 2 `binary-scanner` report | `binary` | `{ "file", "is_elf", "findings": [ { "category", "algorithm", "indicator", "confidence", "offset" } ] }` |
| Member 1 `ast-scanner` baseline | `ast` | `[ { "file", "service", "line", "algorithm", "mode", "padding", "key_size", "indicator" } ]` |
| Member 2 API run response | `code`/`binary`/`tls` | `{ "run": { "run_id" }, "findings": [ { "source_type", "evidence_location", "risk_level", ... } ] }` |

Unknown key sizes remain `null` internally and are omitted from CycloneDX `parameterSetIdentifier`. Valid empty arrays (`[]`) are accepted and distinguished from missing or malformed files.

## Normalization & Deduplication

- Canonicalizes algorithm aliases (`SHA1` → `SHA-1`, `sha256` → `SHA-256`, `TripleDES` / `DESede` / `TDES` → `3DES`, `ARC4` → `RC4`, `ECDHE` → `ECDH`, `X25519MLKEM768` → `ML-KEM`).
- Preserves modes (`gcm`, `cbc`, `ecb`, `ctr`, `ccm`, `cfb`, `ofb`), padding, and composite names (`HMAC-SHA-256`, `SHA-1withRSA`).
- Deduplicates on `(source, asset, algorithm, key_size, location, service, mode, padding, parameters, run_id)`.
- Merges scored and unscored copies of the same finding (including generic `risk-engine`/`scored` source labels) without double counting.
- Rejects accidental merging of different `run_id` values.
- Preserves distinct services sharing the same endpoint IP:port.
- Picks highest available confidence, records metadata conflicts in `validation_report.json`, and generates deterministic `bom-ref` identifiers (`crypto-<slug>-<sha256[:12]>`).

## Location Parsing

Handles without ever mistaking a network port for a line number:
- Linux file paths (`auth/login.py:10` → location `auth/login.py`, line `10`)
- Windows file paths (`C:\app\payments\cipher.py:27` → location `C:\app\payments\cipher.py`, line `27`)
- IPv4 endpoints (`127.0.0.1:4433` → intact, no line)
- IPv6 endpoints (`[2001:db8::1]:4434`, `2001:db8::1` → intact, no line)
- Hostname:port (`api.local:8443` → intact, no line)
- Docker layer references (`docker://sha256:...` → intact)
- Binary offsets (`testbed/app:0x1200` → intact, optional `offset`)

## Asset Ownership & Dependency Mapping

Supply an optional `assets.json`:
- Matches findings by `asset_id`, `asset_name`, `service`/`services`, exact endpoint/location, or longest `location_prefixes`.
- Records missing ownership explicitly as `cryptobom:owner = "unmapped"` and `cryptobom:ownership-status = "unmapped"`, generating warnings without fabricating owners.
- Links `application` / `library` components → `service` entries → `cryptographic-asset` components in CycloneDX `dependencies`.
- Guarantees no duplicate `bom-ref`, no dangling references, and no self-dependencies.

## Secret Redaction

Private key PEM blocks, bearer tokens, and inline secret assignments (`password=...`, `api_key=...`, `secret=...`) are redacted before export, and `relatedCryptoMaterialProperties.value` is never emitted.

## CLI Commands (Windows PowerShell)

```powershell
# Full multi-source generation with official offline validation
go run ./cmd/cbom-export `
  --ast samples/ast_findings.json `
  --binary samples/binary_findings.json `
  --tls samples/tls_findings.json `
  --scored samples/scored.json `
  --assets samples/assets.json `
  --run-id RUN-001 `
  --require-all-sources `
  --validate `
  -o output/cbom.json `
  --report output/validation_report.json `
  --log output/validation.log `
  --summary output/summary.json

# Validate an existing CBOM without modifying it
go run ./cmd/cbom-export `
  --validate-only output/cbom.json `
  --report output/validation_report.json `
  --log output/validation.log
```
