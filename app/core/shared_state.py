"""Global shared state for continuous monitoring results.

This module maintains a thread-safe cache of the latest risk assessment
computed by background monitoring threads. API routes read from this
shared state instead of performing expensive computations.
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class SharedState:
    """Thread-safe shared state for background monitoring results."""

    network_score: float = 0.0
    log_score: float = 0.0
    threat_score: float = 0.0
    final_score: float = 0.0
    last_network_features: dict[str, Any] = field(default_factory=dict)
    last_log_signals: dict[str, Any] = field(default_factory=dict)
    last_log_monitor_status: dict[str, Any] = field(default_factory=dict)
    last_threat_data: dict[str, Any] = field(default_factory=dict)
    last_explanation: dict[str, Any] | None = None
    last_update_timestamp: float = 0.0
    last_cycle_duration_ms: float = 0.0
    stale_after_seconds: float = 30.0
    is_ready: bool = False
    component_status: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def update(
        self,
        network_score: float,
        log_score: float,
        threat_score: float,
        final_score: float,
        network_features: dict[str, Any] | None = None,
        log_signals: dict[str, Any] | None = None,
        log_monitor_status: dict[str, Any] | None = None,
        threat_data: dict[str, Any] | None = None,
        explanation: dict[str, Any] | None = None,
        component_status: dict[str, Any] | None = None,
        cycle_duration_ms: float | None = None,
        timestamp: float = 0.0,
    ) -> None:
        """Update shared state in thread-safe manner."""
        with self._lock:
            self.network_score = network_score
            self.log_score = log_score
            self.threat_score = threat_score
            self.final_score = final_score
            if network_features is not None:
                self.last_network_features = network_features
            if log_signals is not None:
                self.last_log_signals = log_signals
            if log_monitor_status is not None:
                self.last_log_monitor_status = log_monitor_status
            if threat_data is not None:
                self.last_threat_data = threat_data
            if explanation is not None:
                self.last_explanation = explanation
            if component_status is not None:
                self.component_status = component_status
            if cycle_duration_ms is not None:
                self.last_cycle_duration_ms = float(max(0.0, cycle_duration_ms))
            if timestamp > 0:
                self.last_update_timestamp = timestamp
            self.is_ready = True

    def add_error(self, error_message: str) -> None:
        """Append error message to error log."""
        with self._lock:
            self.errors.append(error_message)
            if len(self.errors) > 100:
                self.errors = self.errors[-100:]

    def get_snapshot(self) -> dict[str, Any]:
        """Return thread-safe snapshot of current state."""
        with self._lock:
            age_seconds: float | None = None
            if self.last_update_timestamp > 0:
                age_seconds = max(0.0, time.time() - self.last_update_timestamp)

            is_stale = True
            if age_seconds is not None:
                is_stale = age_seconds > self.stale_after_seconds

            return {
                "network_score": self.network_score,
                "log_score": self.log_score,
                "threat_score": self.threat_score,
                "final_score": self.final_score,
                "last_network_features": self.last_network_features.copy(),
                "last_log_signals": self.last_log_signals.copy(),
                "last_log_monitor_status": self.last_log_monitor_status.copy(),
                "last_threat_data": self.last_threat_data.copy(),
                "last_explanation": self.last_explanation.copy()
                if isinstance(self.last_explanation, dict)
                else self.last_explanation,
                "last_update_timestamp": self.last_update_timestamp,
                "last_cycle_duration_ms": self.last_cycle_duration_ms,
                "is_ready": self.is_ready,
                "is_stale": is_stale,
                "cache_age_seconds": age_seconds,
                "component_status": self.component_status.copy(),
                "errors": self.errors.copy(),
            }


# Global singleton instance
_shared_state = SharedState()


def get_shared_state() -> SharedState:
    """Return global shared state instance."""
    return _shared_state
