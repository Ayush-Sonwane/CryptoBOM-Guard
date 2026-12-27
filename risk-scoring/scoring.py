"""Transparent risk scoring for CryptoBOM-Guard Member 2.

Risk = 40% algorithm exposure + 35% data sensitivity + 25% retention.
Readiness = 100 - risk. This is a documented project heuristic, not a compliance rating.
"""

ALGORITHM_EXPOSURE = {
    "MD5": 95, "SHA1": 80, "SHA-1": 80, "DES": 90,
    "3DES": 65, "TRIPLE-DES": 65, "RSA-1024": 75,
    "RSA": 35, "AES-128": 25, "AES-256": 10,
    "SHA256": 15, "SHA-256": 15, "SHA384": 10,
    "SHA512": 10, "CHACHA20-POLY1305": 10,
}
SENSITIVITY = {"low": 20, "medium": 60, "high": 100, "critical": 100}


def algorithm_score(algorithm: str | None, key_size: int | None = None) -> tuple[int, str]:
    name = (algorithm or "UNKNOWN").upper().replace(" ", "")
    score = ALGORITHM_EXPOSURE.get(name, 50)
    reason = f"{algorithm or 'Unknown algorithm'} exposure score is {score}/100."
    if name.startswith("RSA") and key_size:
        if key_size < 2048:
            score = max(score, 85)
            reason += f" RSA key size {key_size} bits is below the 2048-bit project baseline."
        else:
            reason += f" RSA key size is {key_size} bits."
    elif name.startswith("AES") and key_size:
        if key_size < 128:
            score = max(score, 85)
            reason += f" AES key size {key_size} bits is below the 128-bit project baseline."
    elif name == "UNKNOWN":
        reason += " Unknown algorithms are conservatively assigned a medium exposure score."
    return score, reason


def retention_score(days: int | None) -> tuple[int, str]:
    if days is None:
        return 60, "Retention period is unknown; a medium score is applied."
    if days <= 30:
        return 20, f"Retention is {days} days (short: 20/100)."
    if days <= 365:
        return 50, f"Retention is {days} days (moderate: 50/100)."
    return 90, f"Retention is {days} days (longer than one year: 90/100)."


def score_finding(finding: dict) -> dict:
    a_score, a_reason = algorithm_score(finding.get("algorithm"), finding.get("key_size"))
    sensitivity = (finding.get("data_sensitivity") or "medium").lower()
    s_score = SENSITIVITY.get(sensitivity, 60)
    r_score, r_reason = retention_score(finding.get("retention_days"))
    risk = round(a_score * 0.40 + s_score * 0.35 + r_score * 0.25)
    level = "CRITICAL" if risk >= 80 else "HIGH" if risk >= 60 else "MEDIUM" if risk >= 35 else "LOW"
    reasons = [a_reason, f"Data sensitivity '{sensitivity}' contributes {s_score}/100.", r_reason]
    if level in ("HIGH", "CRITICAL"):
        reasons.append("Prioritize replacement or mitigation and verify the change with a rescan.")
    else:
        reasons.append("Maintain inventory and review during the next scheduled assessment.")
    return {
        "risk_score": risk, "risk_level": level,
        "readiness_score": 100 - risk,
        "score_breakdown": {
            "algorithm_exposure": {"score": a_score, "weight": 0.40},
            "data_sensitivity": {"score": s_score, "weight": 0.35},
            "retention_period": {"score": r_score, "weight": 0.25},
        },
        "reasons": reasons,
        "calculation": f"round(({a_score} x 0.40) + ({s_score} x 0.35) + ({r_score} x 0.25)) = {risk}; readiness = 100 - {risk} = {100-risk}.",
    }
