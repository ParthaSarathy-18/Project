from app.network.network_model import NetworkRiskModel


def test_serialize_impact_direction() -> None:
    pos = NetworkRiskModel._serialize_impact(
        {"feature_name": "Flow Duration", "impact_value": 0.25, "abs_impact": 0.25}
    )
    neg = NetworkRiskModel._serialize_impact(
        {"feature_name": "Packet Length Std", "impact_value": -0.12, "abs_impact": 0.12}
    )

    assert pos["direction"] == "increase_risk"
    assert neg["direction"] == "decrease_risk"
    assert pos["abs_impact"] == 0.25
    assert neg["abs_impact"] == 0.12


def test_build_analyst_reason_has_key_signals() -> None:
    reason = NetworkRiskModel._build_analyst_reason(
        risk_score=0.74,
        top_positive=[{"feature_name": "SYN Flag Count", "impact_value": 0.21}],
        top_negative=[{"feature_name": "ACK Flag Count", "impact_value": -0.14}],
    )

    assert "high" in reason
    assert "SYN Flag Count" in reason
    assert "ACK Flag Count" in reason
