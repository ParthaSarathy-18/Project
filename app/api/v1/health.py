"""Health check endpoint for service liveness verification."""

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, status
from pydantic import BaseModel, Field

from app.core.background_monitor import get_background_monitor
from app.core.shared_state import get_shared_state
from config.settings import get_settings

router = APIRouter(tags=["health"])


class HealthResponse(BaseModel):
    """Operational health payload for API and dashboards."""

    status: str
    environment: str
    version: str
    timestamp: str
    monitor_running: bool
    is_ready: bool
    is_stale: bool
    cache_age_seconds: float | None = None
    component_status: dict[str, Any] = Field(default_factory=dict)
    recent_errors: list[str] = Field(default_factory=list)


@router.get(
    "/health",
    status_code=status.HTTP_200_OK,
    summary="Health check",
    response_model=HealthResponse,
)
def health_check() -> HealthResponse:
    """Return basic liveness and runtime metadata."""

    settings = get_settings()
    snapshot = get_shared_state().get_snapshot()
    monitor_status = get_background_monitor().get_status()

    overall_status = "ok"
    if not monitor_status.get("running", False):
        overall_status = "degraded"
    if bool(snapshot.get("is_ready", False)) and bool(snapshot.get("is_stale", False)):
        overall_status = "degraded"

    return HealthResponse(
        status=overall_status,
        environment=settings.app_env,
        version=settings.app_version,
        timestamp=datetime.now(timezone.utc).isoformat(),
        monitor_running=bool(monitor_status.get("running", False)),
        is_ready=bool(snapshot.get("is_ready", False)),
        is_stale=bool(snapshot.get("is_stale", True)),
        cache_age_seconds=snapshot.get("cache_age_seconds"),
        component_status=snapshot.get("component_status", {}),
        recent_errors=list(snapshot.get("errors", []))[-5:],
    )
