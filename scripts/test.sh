#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$PROJECT_DIR"

PORT=4433
LEGACY_PORT=4434
OUT_FILE="tls_findings.json"
SCORED_FILE="scored.json"
CERT_FILE="cert.pem"
KEY_FILE="key.pem"
BIN="./tls-sniffer"
RISK_BIN="./risk-engine"

SERVER_PID=""
LEGACY_SERVER_PID=""
SNIFFER_PID=""
LEGACY_SNIFFER_PID=""

cleanup() {
    set +e
    for pid in "$SNIFFER_PID" "$LEGACY_SNIFFER_PID"; do
        if [[ -n "$pid" ]]; then
            sudo kill -INT "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
    for pid in "$SERVER_PID" "$LEGACY_SERVER_PID"; do
        if [[ -n "$pid" ]]; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
    rm -f "$CERT_FILE" "$KEY_FILE"
}
trap cleanup EXIT

echo "[1/7] Building tls-sniffer and risk-engine..."
go build -o "$BIN" .
go build -o "$RISK_BIN" ./cmd/risk-engine

# Refresh sudo credentials upfront so backgrounded capture can start and stop cleanly.
sudo -v
# Refresh sudo credentials upfront so backgrounded capture can start and stop cleanly.
echo "[2/7] Generating self-signed RSA-2048 certificate..."
openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$KEY_FILE" -out "$CERT_FILE" \
    -days 30 -subj "/CN=localhost" >/dev/null 2>&1
# Refresh sudo credentials upfront so backgrounded capture can start and stop cleanly.
rm -f "$OUT_FILE" "$SCORED_FILE"
# Refresh sudo credentials upfront so backgrounded capture can start and stop cleanly.
echo "[3/7] Starting openssl s_server on port $PORT..."
openssl s_server -accept "$PORT" -cert "$CERT_FILE" -key "$KEY_FILE" -www >/dev/null 2>&1 &
SERVER_PID=$!
sleep 1
# Refresh sudo credentials upfront so backgrounded capture can start and stop cleanly.
echo "[4/7] Starting tls-sniffer on loopback interface (port $PORT)..."
sudo "$BIN" -i lo -port "$PORT" -o "$OUT_FILE" &
SNIFFER_PID=$!
sleep 1

echo "[5/7] Running TLS 1.2, TLS 1.2 (ECDHE-RSA-AES128-GCM-SHA256), and TLS 1.3 test connections..."
(printf "GET / HTTP/1.0\r\n\r\n"; sleep 0.5) | \
    openssl s_client -connect "localhost:$PORT" -tls1_2 >/dev/null 2>&1 || true

(printf "GET / HTTP/1.0\r\n\r\n"; sleep 0.5) | \
    openssl s_client -connect "localhost:$PORT" -tls1_2 -cipher ECDHE-RSA-AES128-GCM-SHA256 >/dev/null 2>&1 || true

(printf "GET / HTTP/1.0\r\n\r\n"; sleep 0.5) | \
    openssl s_client -connect "localhost:$PORT" -tls1_3 >/dev/null 2>&1 || true

sleep 1

echo "[6/7] Stopping tls-sniffer with SIGINT and verifying $OUT_FILE..."
sudo kill -INT "$SNIFFER_PID"
wait "$SNIFFER_PID" || true
SNIFFER_PID=""

if [[ ! -f "$OUT_FILE" ]]; then
    echo "FAIL: $OUT_FILE was not created"
    exit 1
fi

cat "$OUT_FILE"

python3 - "$OUT_FILE" <<'EOF'
import json
import sys

path = sys.argv[1]
with open(path, "r", encoding="utf-8") as f:
    data = json.load(f)

if not isinstance(data, list) or not data:
    print("FAIL: expected non-empty JSON array of findings")
    sys.exit(1)

expected_keys = {"source", "algorithm", "key_size", "location", "service", "confidence"}
for i, entry in enumerate(data):
    keys = set(entry.keys())
    if keys != expected_keys:
        print(f"FAIL: finding[{i}] keys {sorted(keys)} != {sorted(expected_keys)}")
        sys.exit(1)
    if "PARTIAL" in str(entry.get("algorithm", "")):
        print(f"FAIL: unexpected PARTIAL finding: {entry}")
        sys.exit(1)

def has(alg, key_size=None, check_size=False):
    for e in data:
        if e.get("algorithm") == alg:
            if not check_size or e.get("key_size") == key_size:
                return True
    return False

checks = [
    ("TLSv1.2", None, False),
    ("TLSv1.3", None, False),
    ("ECDH", 256, True),
    ("RSA", 2048, True),
    ("AES", 128, True),
]
missing = []
for alg, ks, check_ks in checks:
    if not has(alg, ks, check_ks):
        missing.append(f"{alg} (key_size={ks})" if check_ks else alg)

if missing:
    print("FAIL: missing expected findings:", ", ".join(missing))
    sys.exit(1)

print("Sniffer checks OK.")
EOF

echo "[7/7] Running risk-engine on $OUT_FILE..."
"$RISK_BIN" "$OUT_FILE" --policy policy.yaml -o "$SCORED_FILE"

python3 - "$SCORED_FILE" <<'EOF'
import json
import sys

path = sys.argv[1]
with open(path, "r", encoding="utf-8") as f:
    data = json.load(f)

if not isinstance(data, list) or not data:
    print("FAIL: scored.json is empty or not a list")
    sys.exit(1)

for i, entry in enumerate(data):
    if not entry.get("risk"):
        print(f"FAIL: scored[{i}] missing risk field: {entry}")
        sys.exit(1)

print("Risk engine checks OK.")
EOF

# Optional best-effort TLS 1.0 check (OpenSSL 3 often disables TLS 1.0).
echo "[Optional] Attempting TLS 1.0 test on port $LEGACY_PORT..."
LEGACY_OUT="$(mktemp)"
if openssl s_server -accept "$LEGACY_PORT" -cert "$CERT_FILE" -key "$KEY_FILE" -tls1 -cipher 'ALL:@SECLEVEL=0' -www >/dev/null 2>&1 &
then
    LEGACY_SERVER_PID=$!
    sleep 0.5
    if kill -0 "$LEGACY_SERVER_PID" 2>/dev/null; then
        sudo "$BIN" -i lo -port "$LEGACY_PORT" -o "$LEGACY_OUT" &
        LEGACY_SNIFFER_PID=$!
        sleep 0.5
        (printf "GET / HTTP/1.0\r\n\r\n"; sleep 0.3) | \
            openssl s_client -connect "localhost:$LEGACY_PORT" -tls1 -cipher 'ALL:@SECLEVEL=0' >/dev/null 2>&1 || true
        sleep 0.5
        sudo kill -INT "$LEGACY_SNIFFER_PID" 2>/dev/null || true
        wait "$LEGACY_SNIFFER_PID" 2>/dev/null || true
        LEGACY_SNIFFER_PID=""
        kill "$LEGACY_SERVER_PID" 2>/dev/null || true
        wait "$LEGACY_SERVER_PID" 2>/dev/null || true
        LEGACY_SERVER_PID=""
        if [[ -s "$LEGACY_OUT" ]] && grep -q '"TLSv1.0"' "$LEGACY_OUT"; then
            LEGACY_SCORED="$(mktemp)"
            "$RISK_BIN" "$LEGACY_OUT" --policy policy.yaml -o "$LEGACY_SCORED"
            echo "Optional TLS 1.0 captured and scored."
            rm -f "$LEGACY_SCORED"
        else
            echo "Optional TLS 1.0 skipped (OpenSSL refused or no TLS 1.0 handshake completed)."
        fi
    else
        echo "Optional TLS 1.0 skipped (openssl s_server rejected -tls1)."
    fi
fi
sudo rm -f "$LEGACY_OUT" 2>/dev/null || rm -f "$LEGACY_OUT" 2>/dev/null || true

echo "PASS"
exit 0
