#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$PROJECT_DIR"

PORT=4433
OUT_FILE="tls_findings.json"
CERT_FILE="cert.pem"
KEY_FILE="key.pem"
BIN="./tls-sniffer"

SERVER_PID=""
SNIFFER_PID=""

cleanup() {
    set +e
    if [[ -n "$SNIFFER_PID" ]]; then
        sudo kill -INT "$SNIFFER_PID" 2>/dev/null || true
        wait "$SNIFFER_PID" 2>/dev/null || true
    fi
    if [[ -n "$SERVER_PID" ]]; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    rm -f "$CERT_FILE" "$KEY_FILE"
}
trap cleanup EXIT

echo "[1/6] Building tls-sniffer..."
go build -o "$BIN" .

# Refresh sudo credentials upfront so backgrounded capture can be started and signaled cleanly.
sudo -v

echo "[2/6] Generating self-signed certificate..."
openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$KEY_FILE" -out "$CERT_FILE" \
    -days 30 -subj "/CN=localhost" >/dev/null 2>&1

rm -f "$OUT_FILE"
# Refresh sudo credentials upfront so backgrounded capture can be started and signaled cleanly.
echo "[3/6] Starting openssl s_server on port $PORT..."
openssl s_server -accept "$PORT" -cert "$CERT_FILE" -key "$KEY_FILE" -www >/dev/null 2>&1 &
SERVER_PID=$!
sleep 1

echo "[4/6] Starting tls-sniffer on loopback interface..."
sudo "$BIN" -i lo -port "$PORT" -o "$OUT_FILE" &
SNIFFER_PID=$!
sleep 1
# Refresh sudo credentials upfront so backgrounded capture can be started and signaled cleanly.
echo "[5/6] Running TLS 1.2 and TLS 1.3 test connections..."
(printf "GET / HTTP/1.0\r\n\r\n"; sleep 0.5) | \
    openssl s_client -connect "localhost:$PORT" -tls1_2 >/dev/null 2>&1 || true

(printf "GET / HTTP/1.0\r\n\r\n"; sleep 0.5) | \
    openssl s_client -connect "localhost:$PORT" -tls1_3 >/dev/null 2>&1 || true

sleep 1
# Refresh sudo credentials upfront so backgrounded capture can be started and signaled cleanly.
echo "[6/6] Stopping tls-sniffer with SIGINT and verifying $OUT_FILE..."
sudo kill -INT "$SNIFFER_PID"
wait "$SNIFFER_PID" || true
SNIFFER_PID=""

if [[ ! -f "$OUT_FILE" ]]; then
    echo "FAIL: $OUT_FILE was not created"
    exit 1
fi

cat "$OUT_FILE"

HAS_TLS12=0
HAS_TLS13=0
if grep -q '"TLSv1\.2 ' "$OUT_FILE"; then
    HAS_TLS12=1
fi
if grep -q '"TLSv1\.3 ' "$OUT_FILE"; then
    HAS_TLS13=1
fi

if [[ "$HAS_TLS12" -eq 1 && "$HAS_TLS13" -eq 1 ]]; then
    echo "PASS"
    exit 0
else
    echo "FAIL: expected both TLSv1.2 and TLSv1.3 findings in $OUT_FILE"
    exit 1
fi
