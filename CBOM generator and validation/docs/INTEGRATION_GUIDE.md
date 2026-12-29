# CryptoBOM-Guard — Integration Guide (Member 1, Member 2, Backend & Dashboard)

## Status of Live Integration

> **Note:** The dashboard/backend API server was not running in this workspace during implementation. Live HTTP API reconciliation is therefore marked **NOT VERIFIED**. The Go API surface and JSON contracts below are ready for direct backend integration.

## Reusable Go API (`internal/cbom`)

Backend callers in this repository can import `tlssniffer/internal/cbom` directly:

| Function | Responsibility |
|---|---|
| `LoadFindings(path, defaultSource)` | Load and strictly validate scanner/risk JSON files (with team adapters) |
| `LoadAssetInventory(path)` | Load and validate optional `assets.json` |
| `NormalizeFindings(findings)` | Canonicalize algorithms, modes, confidence, and locations |
| `MergeFindings(expectedRunID, lists...)` | Deduplicate, merge scored/unscored copies, detect run ID mismatches and conflicts |
| `MapAssets(findings, inventory)` | Attach owner, criticality, environment, and Tier-0 metadata |
| `BuildDependencies(findings, inventory)` | Build CycloneDX components, services, and validated dependency graph |
| `GenerateCBOM(findings, graph, runID, now)` | Produce CycloneDX 1.6 JSON document |
| `ValidateCBOM(data, schemaDir, expected, strict, checkCLI)` | Run offline official schema + semantic validation |
| `GenerateValidationReport(...)` | Build `validation_report.json` |
| `BuildSummary(...)` | Build dashboard-consumable `summary.json` |
| `ExportCBOM(path, cbomDoc)` | Atomic write of validated CBOM |
| `RunGenerate(opts)` | End-to-end generation + validation + artifact export pipeline |
| `RunValidateOnly(opts)` | Standalone validation of an existing CBOM file |

## Integration with Member 1 (AST Scanner)

- **Preferred format:** Frozen 6-field JSON array (`ast_findings.json`).
- **Also supported:** `ast-scanner/baseline.json` format (`file`, `line`, `algorithm`, `mode`, `padding`, `key_size`, `indicator`, `service`).
- **Recommendation:** Include optional `run_id` and `finding_id` when running integrated pipeline scans so `cbom-export` can prevent accidental cross-run merging and preserve provenance.

## Integration with Member 2 (Binary Scanner, Risk Engine & API)

- **Binary scanner:** Both the frozen 6-field array (`binary_findings.json`) and Member 2's native `ScanReport` (`{file, is_elf, findings: [{category, algorithm, indicator, confidence, offset}]}`) are automatically detected and loaded.
- **Risk Engine:** Supply `scored.json` via `--scored`. `cbom-export` consumes Member 2's `risk`, `risk_score`, `readiness_score`, `reason`, and `replacement` **without recalculating or inventing** risk scores or quantum readiness values.
- **Member 2 FastAPI payloads:** Array or `{ "run": { "run_id": "..." }, "findings": [...] }` envelopes using `source_type`, `evidence_location`, `risk_level`, `fix_status`, and numeric `confidence` (`0.0–1.0`) are supported directly.

## Dashboard Contract (`summary.json`)

```json
{
  "run_id": "RUN-001",
  "generated_at": "2026-12-29T04:00:00Z",
  "cyclonedx_version": "1.6",
  "cbom_path": "output/cbom.json",
  "validation_status": "PASS",
  "schema_status": "PASS",
  "semantic_status": "PASS",
  "total_input_findings": 18,
  "duplicates_removed": 6,
  "unique_findings": 12,
  "unique_crypto_assets": 12,
  "exported_components": 14,
  "service_count": 5,
  "dependency_count": 7,
  "findings_by_source": { "ast": 4, "binary": 3, "tls": 5 },
  "algorithms_by_category": { ... },
  "risk_distribution": { "critical": 2, "high": 3, "safe": 1 },
  "owner_mapping": { "payments-team": 2, "unmapped": 1 },
  "unmapped_asset_count": 1,
  "tier0_asset_refs": [ ... ],
  "dependencies": [ ... ],
  "remediation_status": { "open": 6, "in-progress": 1, "planned": 1, "not-applicable": 4 },
  "warning_count": 1,
  "error_count": 0,
  "synthetic_data_present": true,
  "risk_engine_note": "Risk distribution reflects values supplied by Member 2 Risk Engine / input findings without recalculation."
}
```

> **Note:** Keep `unique_findings` / `unique_crypto_assets` distinct from `total_input_findings` and `exported_components` (which also includes application/library inventory components from `assets.json`).
