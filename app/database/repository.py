"""Repository service for alert storage and retrieval."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from app.database.models import Alert
from app.database.session import get_db_session


class AlertRepository:
    """Manage alert record persistence."""

    def __init__(self, session: Session | None = None) -> None:
        """Initialize repository with optional session override.

        Args:
            session: Optional session. If omitted, creates a new session per operation.
        """

        self._session = session

    def save_alert(
        self,
        source_ip: str,
        network_risk: float,
        log_risk: float,
        threat_risk: float,
        final_risk: float,
        explanation: str | None = None,
        timestamp: datetime | None = None,
    ) -> Alert:
        """Persist a new alert record to the database.

        Args:
            source_ip: Source IP address associated with the alert.
            network_risk: Network component risk score.
            log_risk: Log component risk score.
            threat_risk: Threat intelligence risk score.
            final_risk: Weighted fusion risk score.
            explanation: Optional human-readable explanation.
            timestamp: Optional timestamp override.

        Returns:
            The persisted Alert instance with assigned ID.
        """

        alert = Alert(
            source_ip=source_ip,
            network_risk=network_risk,
            log_risk=log_risk,
            threat_risk=threat_risk,
            final_risk=final_risk,
            explanation=explanation,
        )
        if timestamp is not None:
            alert.timestamp = timestamp

        session = self._session or get_db_session()
        try:
            session.add(alert)
            session.commit()
            session.refresh(alert)
            return alert
        finally:
            if self._session is None:
                session.close()

    def get_recent_alerts(self, limit: int = 100) -> list[Alert]:
        """Retrieve most recent alerts ordered by timestamp descending.

        Args:
            limit: Maximum number of alerts to return.

        Returns:
            List of Alert instances.
        """

        session = self._session or get_db_session()
        try:
            return list(
                session.query(Alert)
                .order_by(Alert.timestamp.desc())
                .limit(limit)
                .all()
            )
        finally:
            if self._session is None:
                session.close()

    def to_dict(self, alert: Alert) -> dict[str, Any]:
        """Convert an Alert model instance to a JSON-serializable dictionary."""

        return {
            "id": alert.id,
            "timestamp": alert.timestamp.isoformat(),
            "source_ip": alert.source_ip,
            "network_risk": alert.network_risk,
            "log_risk": alert.log_risk,
            "threat_risk": alert.threat_risk,
            "final_risk": alert.final_risk,
            "explanation": alert.explanation,
        }
