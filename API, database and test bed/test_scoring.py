from app.scoring import score_finding


def test_weak_algorithm_high_sensitivity_long_retention_is_high_risk():
    result = score_finding({"algorithm":"MD5", "data_sensitivity":"high", "retention_days":730})
    assert result["risk_level"] in ("HIGH", "CRITICAL")
    assert result["readiness_score"] == 100 - result["risk_score"]
    assert len(result["reasons"]) >= 3


def test_unknown_values_are_handled_conservatively():
    result = score_finding({"algorithm":"UNKNOWN", "data_sensitivity":"medium", "retention_days":None})
    assert 0 <= result["risk_score"] <= 100
    assert "unknown" in " ".join(result["reasons"]).lower()
