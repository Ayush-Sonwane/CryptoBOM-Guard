import json
import sys
from pathlib import Path

REMEDIATIONS = {
    "MD5": "Replace MD5 with SHA-256 (or SHA-3-256) for integrity; use Argon2id/bcrypt for passwords.",
    "SHA-1": "Replace SHA-1 with SHA-256 or HMAC-SHA256.",
    "DES": "Replace DES/3DES with AES-256-GCM or ChaCha20-Poly1305.",
    "RSA-1024": "Upgrade RSA-1024 to RSA-3072+ or migrate TLS key exchange to a hybrid PQC profile.",
}

def main() -> int:
    path = Path(sys.argv[1] if len(sys.argv) > 1 else "ast_findings.json")
    if not path.exists():
        print("No ast_findings.json found; nothing to remediate.")
        return 0
    findings = json.loads(path.read_text(encoding="utf-8"))
    for item in findings if isinstance(findings, list) else []:
        algo = str(item.get("algorithm", "")).upper()
        loc = f"{item.get('file', '?')}:{item.get('line', '?')}"
        advice = REMEDIATIONS.get(algo, "Review against crypto policy and replace with approved primitive.")
        print(f"[BLOCKED] {loc} ({algo or 'UNKNOWN'}) -> {advice}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
