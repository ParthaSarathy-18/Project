"""Risk assessment and alert management endpoints."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, HTTPException, Query, status
from pydantic import BaseModel, Field

from app.core.shared_state import get_shared_state
from app.database import AlertRepository
from app.fusion import LateFusionService

logger = logging.getLogger(__name__)
router = APIRouter(tags=["risk-assessment"])


class ManualTestRequest(BaseModel):
    """Manual risk score input for testing fusion logic."""

    source_ip: str = Field(..., description="Source IP address")
    network_risk: float = Field(..., ge=0.0, le=1.0, description="Network risk score [0-1]")
    log_risk: float = Field(..., ge=0.0, le=1.0, description="Log risk score [0-1]")
    threat_risk: float = Field(..., ge=0.0, le=1.0, description="Threat risk score [0-1]")
    explanation: str | None = Field(None, description="Optional explanation text")


class FusionAlertResponse(BaseModel):
    """Alert details returned by fusion logic."""

    type: str
    severity: str
    final_risk: float
    threshold: float
    timestamp: str
    components: dict[str, float] = Field(default_factory=dict)
    component_contributions: dict[str, float] = Field(default_factory=dict)
    analyst_reason: str | None = None
    message: str | None = None


class NetworkRiskSection(BaseModel):
    """Network risk response section."""

    risk_score: float
    features: dict[str, Any] = Field(default_factory=dict)


class LogRiskSection(BaseModel):
    """Log risk response section."""

    risk_score: float
    signals: dict[str, Any] = Field(default_factory=dict)
    monitor_status: dict[str, Any] = Field(default_factory=dict)


class ThreatRiskSection(BaseModel):
    """Threat-intel risk response section."""

    risk_score: float
    data: dict[str, Any] = Field(default_factory=dict)


class FusionSection(BaseModel):
    """Fusion response section."""

    final_risk: float
    severity: str
    alert: FusionAlertResponse | None = None
    components: dict[str, float] = Field(default_factory=dict)
    calibration: dict[str, float] = Field(default_factory=dict)


class LiveRiskResponse(BaseModel):
    """Live cached risk payload returned to dashboard clients."""

    source_ip: str
    is_ready: bool
    is_stale: bool
    cache_age_seconds: float | None = None
    network: NetworkRiskSection
    logs: LogRiskSection
    threat: ThreatRiskSection
    fusion: FusionSection
    last_update_timestamp: float
    last_cycle_duration_ms: float
    component_status: dict[str, Any] = Field(default_factory=dict)
    errors: list[str] = Field(default_factory=list)
    explanation: dict[str, Any] | None = None


class AlertsResponse(BaseModel):
    """Recent alerts listing response."""

    count: int
    alerts: list[dict[str, Any]]


class ManualFusionResult(BaseModel):
    """Fusion details for manual test endpoint."""

    final_risk: float
    severity: str
    components: dict[str, float] = Field(default_factory=dict)
    calibration: dict[str, float] = Field(default_factory=dict)
    alert_generated: bool
    alert: FusionAlertResponse | None = None
    alert_id: int | None = None
    alert_storage_error: str | None = None


class ManualTestResponse(BaseModel):
    """Manual test endpoint response model."""

    source_ip: str
    input: dict[str, float]
    fusion: ManualFusionResult


@router.get(
    "/live-risk",
    status_code=status.HTTP_200_OK,
    summary="Live risk assessment",
    response_model=LiveRiskResponse,
    response_model_exclude_none=True,
)
def get_live_risk(
    source_ip: str = Query(default="0.0.0.0", description="IP address for threat lookup"),
    include_explanation: bool = Query(default=True, description="Include SHAP explanations"),
) -> LiveRiskResponse:
    """Return cached live risk assessment from background monitor.

    **IMPORTANT**: This endpoint returns IMMEDIATELY with cached results
    from continuous background monitoring. It does NOT perform blocking
    operations like packet capture or log collection.

    Returns:
        Cached risk scores, latest features, and optional explanation.
    """
    try:
        shared_state = get_shared_state()
        snapshot = shared_state.get_snapshot()

        network_score = float(snapshot.get("network_score", 0.0))
        log_score = float(snapshot.get("log_score", 0.0))
        threat_score = float(snapshot.get("threat_score", 0.0))
        final_score = float(snapshot.get("final_score", 0.0))

        fusion_service = LateFusionService(alert_threshold=0.6)
        fusion_preview = fusion_service.fuse(network_score, log_score, threat_score)

        fusion_alert = fusion_preview.alert if final_score > fusion_service.alert_threshold else None
        if fusion_alert is not None:
            fusion_alert = {
                **fusion_alert,
                "final_risk": final_score,
            }

        result = LiveRiskResponse(
            source_ip=source_ip,
            is_ready=bool(snapshot.get("is_ready", False)),
            is_stale=bool(snapshot.get("is_stale", True)),
            cache_age_seconds=snapshot.get("cache_age_seconds"),
            network=NetworkRiskSection(
                risk_score=network_score,
                features=snapshot.get("last_network_features", {}),
            ),
            logs=LogRiskSection(
                risk_score=log_score,
                signals=snapshot.get("last_log_signals", {}),
                monitor_status=snapshot.get("last_log_monitor_status", {}),
            ),
            threat=ThreatRiskSection(
                risk_score=threat_score,
                data=snapshot.get("last_threat_data", {}),
            ),
            fusion=FusionSection(
                final_risk=final_score,
                severity=fusion_preview.severity,
                alert=fusion_alert,
                components=fusion_preview.components,
                calibration=fusion_preview.calibration,
            ),
            last_update_timestamp=float(snapshot.get("last_update_timestamp", 0.0)),
            last_cycle_duration_ms=float(snapshot.get("last_cycle_duration_ms", 0.0)),
            component_status=snapshot.get("component_status", {}),
            errors=list(snapshot.get("errors", []))[-10:],
            explanation=snapshot.get("last_explanation") if include_explanation else None,
        )

        logger.debug(f"Live risk returned (final={final_score:.4f})")
        return result

    except Exception as exc:
        logger.exception("Failed to return live risk")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Risk assessment failed: {exc}",
        ) from exc


@router.get(
    "/alerts",
    status_code=status.HTTP_200_OK,
    summary="Retrieve recent alerts",
    response_model=AlertsResponse,
)
def get_alerts(
    limit: int = Query(default=100, ge=1, le=1000, description="Maximum alerts to return"),
) -> AlertsResponse:
    """Retrieve most recent alerts from the database (fast, non-blocking)."""

    try:
        logger.info(f"Retrieving up to {limit} recent alerts")
        repo = AlertRepository()
        alerts = repo.get_recent_alerts(limit=limit)
        alert_dicts = [repo.to_dict(alert) for alert in alerts]
        logger.info(f"Retrieved {len(alert_dicts)} alerts")
        return AlertsResponse(
            count=len(alert_dicts),
            alerts=alert_dicts,
        )
    except Exception as exc:
        logger.exception("Alert retrieval failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Alert retrieval failed: {exc}",
        ) from exc


@router.post(
    "/manual-test",
    status_code=status.HTTP_200_OK,
    summary="Manual fusion testing",
    response_model=ManualTestResponse,
    response_model_exclude_none=True,
)
def manual_test(request: ManualTestRequest) -> ManualTestResponse:
    """Test fusion logic with manually provided risk scores.

    Allows testing the fusion engine and alert generation without
    running live capture, log monitoring, or threat API calls.
    """

    try:
        logger.info(
            f"Manual test requested: IP={request.source_ip}, "
            f"network={request.network_risk:.4f}, "
            f"log={request.log_risk:.4f}, "
            f"threat={request.threat_risk:.4f}"
        )

        fusion_service = LateFusionService(alert_threshold=0.6)
        fusion_result = fusion_service.fuse(
            request.network_risk,
            request.log_risk,
            request.threat_risk,
        )

        response = ManualTestResponse(
            source_ip=request.source_ip,
            input={
                "network_risk": float(request.network_risk),
                "log_risk": float(request.log_risk),
                "threat_risk": float(request.threat_risk),
            },
            fusion=ManualFusionResult(
                final_risk=fusion_result.final_risk,
                severity=fusion_result.severity,
                components=fusion_result.components,
                calibration=fusion_result.calibration,
                alert_generated=fusion_result.alert is not None,
                alert=fusion_result.alert,
            ),
        )

        # Persist alert if generated
        if fusion_result.alert:
            try:
                repo = AlertRepository()
                alert = repo.save_alert(
                    source_ip=request.source_ip,
                    network_risk=request.network_risk,
                    log_risk=request.log_risk,
                    threat_risk=request.threat_risk,
                    final_risk=fusion_result.final_risk,
                    explanation=request.explanation or "Manual test",
                )
                response.fusion.alert_id = alert.id
                logger.info(f"Manual test alert persisted with ID: {alert.id}")
            except Exception as exc:
                logger.error(f"Manual test alert persistence failed: {exc}")
                response.fusion.alert_storage_error = str(exc)

        logger.info(f"Manual test completed: final_risk={fusion_result.final_risk:.4f}")
        return response

    except Exception as exc:
        logger.exception("Manual test failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Manual test failed: {exc}",
        ) from exc
