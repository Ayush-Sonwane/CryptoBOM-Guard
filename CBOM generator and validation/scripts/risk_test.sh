#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$PROJECT_DIR"

RISK_BIN="./risk-engine"
INPUT="testdata/sample_findings.json"
OUT="$(mktemp)"
trap 'rm -f "$OUT"' EXIT

echo "[1/3] Building risk-engine..."
go build -o "$RISK_BIN" ./cmd/risk-engine

echo "[2/3] Running risk-engine on $INPUT..."
"$RISK_BIN" "$INPUT" --policy policy.yaml -o "$OUT"

echo "[3/3] Verifying scored output..."
python3 - "$OUT" <<'EOF'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)

if not isinstance(data, list) or not data:
    print("FAIL: output is empty or not a JSON list")
    sys.exit(1)

required = ("source", "algorithm", "key_size", "location", "service", "confidence", "risk", "reason", "replacement")
by_id = {}
for i, item in enumerate(data):
    for field in required:
        if field not in item:
            print(f"FAIL: item[{i}] missing field {field!r}")
            sys.exit(1)
    if not item["risk"]:
        print(f"FAIL: item[{i}] has empty risk")
        sys.exit(1)
    if "id" in item:
        by_id[item["id"]] = item

expectations = {
    "F-001": "high",     # SHA-1 in auth/login.py -> password rule
    "F-002": "high",     # MD5
    "F-003": "critical", # DES
    "F-004": "critical", # RSA-1024
    "F-005": "high",     # TLSv1.0
    "F-006": "medium",   # ECDH
    "F-007": "low",      # AES-128
    "F-008": "safe",     # AES-256
    "F-009": "safe",     # ML-KEM
    "F-010": "high",     # SHA1 alias -> SHA-1
    "F-011": "safe",     # TLSv1.3
}
for fid, want in expectations.items():
    got = by_id.get(fid, {}).get("risk")
    if got != want:
        print(f"FAIL: {fid} got risk {got!r}, want {want!r}")
        sys.exit(1)

if "Argon2id" not in by_id["F-001"]["replacement"]:
    print(f"FAIL: F-001 expected Argon2id replacement, got {by_id['F-001']['replacement']!r}")
    sys.exit(1)

print("All sample findings scored as expected.")
EOF

echo "PASS"
exit 0
