# Bundled Official CycloneDX 1.6 JSON Schemas

This directory bundles the official OWASP CycloneDX 1.6 JSON Schema and its required local companion schemas so CBOM validation works completely offline without internet access.

## Source Files & Checksums

| File | Source URL | SHA-256 Checksum |
|---|---|---|
| `bom-1.6.schema.json` | https://cyclonedx.org/schema/bom-1.6.schema.json | `1EBCB88A2C845ECB6FF7BEE7AEABDFF9422CB0347F3D6875B241BD444B7E098F` |
| `spdx.schema.json` | https://cyclonedx.org/schema/spdx.schema.json | `33863A360FC4D348E183D89C1CA7AA0877F481E7EB55BE2D4102A30386188A10` |
| `jsf-0.82.schema.json` | https://cyclonedx.org/schema/jsf-0.82.schema.json | `2FAF5EB3651F2AE5F46091A131770D8D847BBD121139D19C85FC7051BFA58C46` |
| `LICENSE` | https://raw.githubusercontent.com/CycloneDX/specification/1.6/LICENSE | `6C29F22A4A7385285C6F579EC9F33C5E989F00739D6B257243A0B082EC9447AE` |

## License

These schema files are distributed by OWASP CycloneDX under the Apache License, Version 2.0. See [`LICENSE`](./LICENSE) for full terms.

## Offline Reference Resolution

`bom-1.6.schema.json` references only two external schemas:
- `spdx.schema.json`
- `jsf-0.82.schema.json#/definitions/signature`

All external network fetches are disabled inside `internal/cbom/validator.go`; references resolve exclusively against the local files in this directory.
