import time

from app.api.v1 import risk as risk_api
from app.core.shared_state import SharedState


def test_live_risk_response_uses_cached_snapshot(monkeypatch) -> None:
    state = SharedState()
    now = time.time()
    state.update(
        network_score=0.3,
        log_score=0.5,
        threat_score=0.2,
        final_score=0.36,
        network_features={"flow_count": 2},
        log_signals={"failed_logins": 1},
        log_monitor_status={"mode": "full"},
        threat_data={"source": "alienvault_otx", "risk_score": 0.2},
        explanation={"top_features": [{"feature_name": "Flow Duration", "impact_value": 0.1}]},
        component_status={"network": {"status": "ok"}},
        cycle_duration_ms=25.0,
        timestamp=now,
    )

    monkeypatch.setattr(risk_api, "get_shared_state", lambda: state)

    response = risk_api.get_live_risk(source_ip="0.0.0.0", include_explanation=True)

    assert response.is_ready is True
    assert response.is_stale is False
    assert response.network.risk_score == 0.3
    assert response.logs.signals["failed_logins"] == 1
    assert response.threat.data["source"] == "alienvault_otx"
    assert response.fusion.final_risk == 0.36
    assert response.component_status["network"]["status"] == "ok"
    assert response.explanation is not None
