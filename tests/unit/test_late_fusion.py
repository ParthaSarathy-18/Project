from app.fusion import LateFusionService


def test_weighted_fusion_and_contributions() -> None:
    service = LateFusionService(alert_threshold=0.6)
    result = service.fuse(network_risk=0.8, log_risk=0.4, threat_risk=0.2)

    expected = (0.4 * 0.8) + (0.4 * 0.4) + (0.2 * 0.2)
    assert abs(result.final_risk - expected) < 1e-9

    contributions = result.components
    contrib_sum = (
        contributions["network_contribution"]
        + contributions["log_contribution"]
        + contributions["threat_contribution"]
    )
    assert abs(contrib_sum - result.calibration["raw_fused"]) < 1e-9


def test_alert_severity_levels() -> None:
    service = LateFusionService(alert_threshold=0.6)

    low = service.fuse(network_risk=0.1, log_risk=0.1, threat_risk=0.1)
    assert low.severity == "low"
    assert low.alert is None

    high = service.fuse(network_risk=0.9, log_risk=0.8, threat_risk=0.4)
    assert high.severity in {"high", "critical"}
    assert high.alert is not None


def test_weight_normalization_with_invalid_values() -> None:
    service = LateFusionService(weights=(-1.0, 0.0, 0.0))
    result = service.fuse(network_risk=1.0, log_risk=0.0, threat_risk=0.0)

    # Falls back to default weights and keeps output in [0, 1].
    assert 0.0 <= result.final_risk <= 1.0
