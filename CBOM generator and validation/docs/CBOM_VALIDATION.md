# CryptoBOM-Guard — CBOM Validation Guide (Member 3)

## Validation Methodology

Every generated or inspected CBOM passes through **eight deterministic validation stages**:

| Stage | Check | Category |
|---|---|---|
| A | Strict JSON syntax & root object check (no trailing tokens) | `syntax` |
| B | Official **CycloneDX 1.6 JSON Schema** (Draft-07) validation using locally bundled schemas (`bom-1.6.schema.json`, `spdx.schema.json`, `jsf-0.82.schema.json`) | `schema` |
| C | Project semantic checks (`bomFormat`, `specVersion`, `version`, UUID URN `serialNumber`, UTC RFC3339 `timestamp`, generator tool name/version, `cryptoProperties` presence, secret/private-key leak detection) | `semantic` / `metadata` |
| D | Dependency reference integrity (no dangling `ref`, `dependsOn`, `signatureAlgorithmRef`, `subjectPublicKeyRef`, `algorithmRef`, and no self-dependencies) | `dependency` |
| E | Duplicate `bom-ref` detection across components, services, and evidence occurrences | `semantic` |
| F | Run ID consistency across metadata and components (rejects mixed runs) | `semantic` / `metadata` |
| G | Required project metadata checks | `metadata` |
| H | Finding and export count reconciliation (`components`, `cryptographic-asset` count, `services`) | `reconciliation` |

## Offline Guarantee & Security

- All three official OWASP CycloneDX 1.6 schemas are bundled locally under `schemas/` with SHA-256 checksums recorded in `schemas/README.md` and in every `validation_report.json`.
- `internal/cbom/validator.go` registers a custom `LoadURL` loader that **blocks every remote or unbundled schema URL**. No network access is ever used during validation.
- Validation **never reports `PASS`** when:
  - `--validate=false` is passed (reports `SKIPPED`)
  - Any schema or companion schema (`spdx.schema.json`, `jsf-0.82.schema.json`) is missing or unreadable (reports `UNAVAILABLE` / overall `FAIL`)
  - Any schema or semantic error occurs (reports `FAIL`)
  - `--strict` is enabled and any warning exists (reports `FAIL`)

## Error Separation

`validation_report.json` keeps findings clearly separated:
- `schema_errors`: official CycloneDX 1.6 JSON Schema violations (with JSON path + message)
- `semantic_errors`: project-specific semantic, dependency, reconciliation, run ID, and secret-leak errors
- `warnings`: non-fatal operational warnings (unmapped owners, merge metadata conflicts, unresolved asset dependency entries, non-UTC timestamps)
- `errors`: combined list of `schema_errors` + `semantic_errors`

## Output Artifacts

| File | Description |
|---|---|
| `output/cbom.json` | Validated CycloneDX 1.6 CBOM (written atomically; never overwrites a previously valid CBOM if a run fails) |
| `output/validation_report.json` | Machine-readable validation report with checksums, counts, statuses, errors, warnings, and duration |
| `output/validation.log` | Human-readable audit log |
| `output/summary.json` | Dashboard-ready summary (counts by source, algorithm categories, risk distribution, owners, Tier-0 refs, dependencies, remediation status) |

## Optional Official CycloneDX CLI Cross-Check

Pass `--check-cli` to additionally invoke `cyclonedx validate --input-format json --input-version v1_6` when `cyclonedx` or `cyclonedx-cli` is installed on `PATH`. If not installed, `cyclonedx_cli_status` is accurately recorded as `UNAVAILABLE`.

## Negative Test Verification

Validate the intentionally invalid fixture:

```powershell
go run ./cmd/cbom-export `
  --validate-only samples/invalid_cbom.json `
  --report output/invalid_validation_report.json `
  --log output/invalid_validation.log
# Exits with code 1 (FAIL)
```
