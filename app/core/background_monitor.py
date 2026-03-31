"""Background monitoring service for continuous risk assessment.

This module runs a background thread that continuously monitors network,
logs, and threat intelligence, updating the shared state with latest
risk scores. API routes immediately return cached results.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any

from app.core.shared_state import get_shared_state
from app.database import AlertRepository
from app.fusion import FusionResult, LateFusionService
from app.logs import LogRiskModel, WindowsSecurityEventMonitor
from app.network import NetworkRiskModel, PacketCaptureService
from app.threat import OTXThreatIntelService
from config.settings import get_settings

logger = logging.getLogger(__name__)


class BackgroundMonitor:
    """Run continuous background monitoring with non-blocking updates."""

    def __init__(
        self,
        source_ip: str = "0.0.0.0",
        capture_window_seconds: int = 10,
        log_lookback_minutes: int = 60,
        update_interval_seconds: float = 10.0,
    ) -> None:
        """Initialize background monitor.

        Args:
            source_ip: IP address for threat intelligence.
            capture_window_seconds: Packet capture window for flow analysis.
            log_lookback_minutes: Windows log lookback period.
            update_interval_seconds: How often to run full assessment cycle.
        """
        self.source_ip = source_ip
        self.capture_window_seconds = capture_window_seconds
        self.log_lookback_minutes = log_lookback_minutes
        self.update_interval_seconds = update_interval_seconds
        self.running = False
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._state_lock = threading.Lock()

        settings = get_settings()
        self.shared_state = get_shared_state()

        # Initialize component services
        logger.info("Initializing background monitor components...")
        try:
            self.packet_capture = PacketCaptureService()
        except Exception as exc:
            logger.warning(f"Packet capture unavailable: {exc}")
            self.packet_capture = None

        try:
            self.network_model = NetworkRiskModel()
            logger.info("Network model loaded successfully")
        except FileNotFoundError:
            logger.warning("Network model not found - will use fallback scoring")
            self.network_model = None
        except Exception as exc:
            logger.warning(f"Network model failed to initialize: {exc}")
            self.network_model = None

        if WindowsSecurityEventMonitor is None:
            logger.warning("Windows security log monitor unavailable (pywin32 missing)")
            self.log_monitor = None
        else:
            try:
                self.log_monitor = WindowsSecurityEventMonitor()
            except Exception as exc:
                logger.warning(f"Failed to initialize log monitor: {exc}")
                self.log_monitor = None

        try:
            self.log_model = LogRiskModel()
            logger.info("Log model loaded successfully")
        except (FileNotFoundError, ImportError) as exc:
            logger.warning(f"Log model unavailable: {exc}")
            self.log_model = None

        self.threat_service = OTXThreatIntelService(
            api_key=settings.otx_api_key,
            timeout_seconds=settings.otx_timeout_seconds,
        )
        self.fusion_service = LateFusionService(alert_threshold=0.6)
        self.alert_repo = AlertRepository()

    def start(self) -> None:
        """Start background monitoring thread."""
        with self._state_lock:
            if self.running:
                logger.warning("Background monitor already running")
                return

            self.running = True
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._monitor_loop,
                daemon=True,
                name="CyberAttackMonitorThread",
            )
            self._thread.start()
        logger.info("Background monitor started")

    def stop(self) -> None:
        """Stop background monitoring thread."""
        with self._state_lock:
            if not self.running:
                return

            self.running = False
            self._stop_event.set()
            thread = self._thread

        if thread:
            thread.join(timeout=5.0)
        logger.info("Background monitor stopped")

    def get_status(self) -> dict[str, Any]:
        """Expose lightweight monitor status for health endpoints."""

        return {
            "running": self.running,
            "update_interval_seconds": self.update_interval_seconds,
            "source_ip": self.source_ip,
        }

    def _monitor_loop(self) -> None:
        """Main background monitoring loop.

        Runs continuously, updating shared state at fixed intervals.
        Exceptions are logged but do not crash the thread.
        """
        logger.info(
            f"Background monitor loop started (interval={self.update_interval_seconds}s)"
        )
        last_threat_update = 0.0

        while not self._stop_event.is_set():
            try:
                start_time = time.time()
                previous_snapshot = self.shared_state.get_snapshot()

                # Collect and assess all risk sources
                (
                    network_score,
                    network_features,
                    explanation,
                    network_status,
                ) = self._collect_network_risk()
                (
                    log_score,
                    log_signals,
                    log_monitor_status,
                    log_status,
                ) = self._collect_log_risk()

                # Update threat intel less frequently (API rate limiting)
                threat_score, threat_data, threat_status = self._collect_threat_risk(
                    force=time.time() - last_threat_update > 60.0
                )
                if threat_score is not None:
                    last_threat_update = time.time()

                # Use previous known values when a source is temporarily unavailable.
                network_score = (
                    float(network_score)
                    if network_score is not None
                    else float(previous_snapshot.get("network_score", 0.0))
                )
                log_score = (
                    float(log_score)
                    if log_score is not None
                    else float(previous_snapshot.get("log_score", 0.0))
                )
                threat_score = (
                    float(threat_score)
                    if threat_score is not None
                    else float(previous_snapshot.get("threat_score", 0.0))
                )

                try:
                    fusion_result = self.fusion_service.fuse(network_score, log_score, threat_score)
                    final_score = fusion_result.final_risk
                    fusion_status = {
                        "status": "ok",
                        "severity": fusion_result.severity,
                    }
                except Exception as exc:
                    logger.error(f"Fusion failed in monitor loop: {exc}")
                    self.shared_state.add_error(f"Fusion (non-critical): {exc}")
                    final_score = max(network_score, log_score, threat_score)
                    fallback_severity = self.fusion_service._severity_level(final_score)
                    fusion_result = FusionResult(
                        final_risk=final_score,
                        alert=None,
                        severity=fallback_severity,
                    )
                    fusion_status = {
                        "status": "degraded",
                        "message": str(exc),
                    }

                component_status = {
                    "network": network_status,
                    "logs": log_status,
                    "threat": threat_status,
                    "fusion": fusion_status,
                }

                cycle_duration_ms = (time.time() - start_time) * 1000.0

                # Update shared state
                self.shared_state.update(
                    network_score=network_score,
                    log_score=log_score,
                    threat_score=threat_score,
                    final_score=final_score,
                    network_features=network_features,
                    log_signals=log_signals,
                    log_monitor_status=log_monitor_status,
                    threat_data=threat_data,
                    explanation=explanation,
                    component_status=component_status,
                    cycle_duration_ms=cycle_duration_ms,
                    timestamp=time.time(),
                )

                logger.debug(
                    f"Monitor update: network={network_score:.4f}, "
                    f"log={log_score:.4f}, threat={threat_score:.4f}, "
                    f"final={final_score:.4f}"
                )

                # Persist alert if generated
                if fusion_result.alert:
                    try:
                        self.alert_repo.save_alert(
                            source_ip=self.source_ip,
                            network_risk=network_score,
                            log_risk=log_score,
                            threat_risk=threat_score,
                            final_risk=final_score,
                            explanation=(
                                f"Background monitor alert (severity={fusion_result.severity}, "
                                f"final={final_score:.4f})"
                            ),
                        )
                        logger.warning(f"Alert generated: final_risk={final_score:.4f}")
                    except Exception as exc:
                        logger.error(f"Failed to persist alert: {exc}")
                        self.shared_state.add_error(f"Alert persistence failed: {exc}")

                # Sleep until next update, accounting for execution time
                elapsed = time.time() - start_time
                sleep_time = max(0.1, self.update_interval_seconds - elapsed)
                self._stop_event.wait(timeout=sleep_time)

            except Exception as exc:
                logger.exception("Error in background monitor loop")
                self.shared_state.add_error(f"Monitor error: {exc}")
                if self._stop_event.wait(timeout=1.0):
                    break

    def _collect_network_risk(
        self,
    ) -> tuple[float | None, dict[str, Any], dict[str, Any] | None, dict[str, Any]]:
        """Collect network risk score using flow-based feature extraction."""
        if self.packet_capture is None:
            return (
                None,
                {},
                None,
                {
                    "status": "unavailable",
                    "message": "Packet capture service unavailable",
                },
            )

        network_features: dict[str, Any] = {}
        try:
            # Capture packets and extract flow features
            network_features = self.packet_capture.capture_window(self.capture_window_seconds)

            if self.network_model is None:
                return (
                    0.0,
                    network_features,
                    None,
                    {
                        "status": "degraded",
                        "message": "Network model unavailable; using safe fallback score",
                    },
                )

            # Log flow statistics
            flow_count = int(network_features.get("flow_count", 0))
            logger.info(f"Active flows captured: {flow_count}")

            # Predict risk from flows
            network_risk = self.network_model.predict_risk(network_features)
            explanation: dict[str, Any] | None = None
            try:
                explanation = self.network_model.explain_prediction(network_features)
            except Exception as exc:
                logger.debug(f"SHAP explanation skipped: {exc}")
            logger.info(f"Network risk score: {network_risk:.4f}")
            return (
                network_risk,
                network_features,
                explanation,
                {
                    "status": "ok",
                    "flow_count": flow_count,
                },
            )

        except Exception as exc:
            logger.warning(f"Network risk collection warning: {exc}")
            self.shared_state.add_error(f"Network risk (non-critical): {exc}")
            return (
                None,
                network_features,
                None,
                {
                    "status": "error",
                    "message": str(exc),
                },
            )
        finally:
            # Always clear flow cache each cycle to prevent unbounded memory growth.
            if self.packet_capture is not None:
                self.packet_capture.clear_flows()

    def _collect_log_risk(
        self,
    ) -> tuple[float | None, dict[str, Any], dict[str, Any], dict[str, Any]]:
        """Collect log risk score (non-blocking)."""
        if self.log_monitor is None:
            unavailable_status = {
                "mode": "unavailable",
                "primary_log_type": "Security",
                "active_log_type": "none",
                "fallback_log_types": ["System", "Application"],
                "message": "Windows log monitor unavailable",
            }
            return None, {}, unavailable_status, {
                "status": "unavailable",
                "message": "Windows log monitor unavailable",
            }

        try:
            events = self.log_monitor.collect_events(lookback_minutes=self.log_lookback_minutes)
            signals = self.log_monitor.extract_signals(events)
            sequences = signals.get("time_windowed_sequences", [])
            monitor_status = self.log_monitor.get_status()

            abnormal_count = signals["abnormal_frequency_events"]["count"]
            log_signal_snapshot = {
                "failed_logins": signals["failed_login_attempts"]["count"],
                "suspicious_processes": signals["suspicious_process_creation"]["count"],
                "abnormal_windows": abnormal_count,
                "abnormal_frequency": abnormal_count,
                "total_sequences": len(sequences),
            }

            if self.log_model is None:
                return 0.0, log_signal_snapshot, monitor_status, {
                    "status": "degraded",
                    "message": "Log model unavailable; using safe fallback score",
                }

            log_risk = self.log_model.predict_risk(sequences)
            logger.debug(f"Log risk: {log_risk:.4f}")
            return log_risk, log_signal_snapshot, monitor_status, {
                "status": "ok",
                "sequence_count": len(sequences),
            }

        except ImportError:
            logger.debug("Log monitoring requires Windows/pywin32")
            monitor_status = {
                "mode": "unavailable",
                "primary_log_type": "Security",
                "active_log_type": "none",
                "fallback_log_types": ["System", "Application"],
                "message": "pywin32 unavailable",
            }
            return None, {}, monitor_status, {
                "status": "unavailable",
                "message": "pywin32 unavailable",
            }
        except Exception as exc:
            logger.warning(f"Log risk collection warning: {exc}")
            self.shared_state.add_error(f"Log risk (non-critical): {exc}")
            monitor_status = {
                "mode": "unavailable",
                "primary_log_type": "Security",
                "active_log_type": "none",
                "fallback_log_types": ["System", "Application"],
                "message": str(exc),
            }
            return None, {}, monitor_status, {
                "status": "error",
                "message": str(exc),
            }

    def _collect_threat_risk(
        self, force: bool = False
    ) -> tuple[float | None, dict[str, Any], dict[str, Any]]:
        """Collect threat risk score (only if force=True to reduce API calls)."""
        if not force:
            snapshot = self.shared_state.get_snapshot()
            return None, snapshot.get("last_threat_data", {}), {
                "status": "cached",
                "message": "Using cached threat intelligence score",
            }

        try:
            threat_data = self.threat_service.get_ip_threat_score(self.source_ip)
            threat_risk = threat_data.get("risk_score", 0.0)
            logger.debug(f"Threat risk: {threat_risk:.4f}")
            return threat_risk, threat_data, {
                "status": "ok",
                "error": threat_data.get("error"),
            }

        except Exception as exc:
            logger.error(f"Threat risk collection failed: {exc}")
            self.shared_state.add_error(f"Threat risk: {exc}")
            snapshot = self.shared_state.get_snapshot()
            return None, snapshot.get("last_threat_data", {}), {
                "status": "error",
                "message": str(exc),
            }


# Global monitor instance
_background_monitor: BackgroundMonitor | None = None


def get_background_monitor() -> BackgroundMonitor:
    """Return or create global background monitor instance."""
    global _background_monitor
    if _background_monitor is None:
        _background_monitor = BackgroundMonitor()
    return _background_monitor
