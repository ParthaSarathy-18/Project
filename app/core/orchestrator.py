"""Orchestrator service integrating all risk assessment components."""

from __future__ import annotations

import logging
from typing import Any

from app.database import AlertRepository
from app.fusion import LateFusionService
from app.logs import LogRiskModel, WindowsSecurityEventMonitor
from app.network import NetworkRiskModel, PacketCaptureService
from app.threat import OTXThreatIntelService
from config.settings import get_settings

logger = logging.getLogger(__name__)


class RiskOrchestrator:
    """Coordinate live risk assessment across network, logs, and threat intel."""

    def __init__(
        self,
        source_ip: str = "0.0.0.0",
        capture_window_seconds: int = 5,
        log_lookback_minutes: int = 60,
    ) -> None:
        """Initialize orchestrator with component services.

        Args:
            source_ip: IP address to query for threat intelligence.
            capture_window_seconds: Network packet capture duration.
            log_lookback_minutes: Windows log lookback period.
        """

        self.source_ip = source_ip
        self.capture_window_seconds = capture_window_seconds
        self.log_lookback_minutes = log_lookback_minutes

        settings = get_settings()

        # Initialize component services
        self.packet_capture = PacketCaptureService()
        
        try:
            self.network_model = NetworkRiskModel()
        except FileNotFoundError:
            logger.warning("Network model not found - will use fallback risk scoring")
            self.network_model = None
        
        if WindowsSecurityEventMonitor is None:
            logger.warning("Windows security event monitor unavailable (pywin32 missing)")
            self.log_monitor = None
        else:
            try:
                self.log_monitor = WindowsSecurityEventMonitor()
            except Exception as exc:
                logger.warning(f"Failed to initialize windows log monitor: {exc}")
                self.log_monitor = None
        
        try:
            self.log_model = LogRiskModel()
        except (FileNotFoundError, ImportError) as exc:
            logger.warning(f"Log model unavailable: {exc}")
            self.log_model = None
        
        self.threat_service = OTXThreatIntelService(
            api_key=settings.otx_api_key,
            timeout_seconds=settings.otx_timeout_seconds,
        )
        self.fusion_service = LateFusionService(alert_threshold=0.6)
        self.alert_repo = AlertRepository()

    def assess_live_risk(self, include_explanation: bool = True) -> dict[str, Any]:
        """Execute full risk assessment pipeline.

        Args:
            include_explanation: Whether to include SHAP explanations for network model.

        Returns:
            Complete risk assessment with component scores, fusion result, and optional explanation.
        """

        logger.info("Starting live risk assessment")
        result: dict[str, Any] = {
            "source_ip": self.source_ip,
            "network": {},
            "logs": {},
            "threat": {},
            "fusion": {},
            "explanation": None,
            "errors": [],
        }

        # Network risk assessment
        try:
            network_features = self.packet_capture.capture_window(self.capture_window_seconds)
            
            if self.network_model is None:
                network_risk = 0.0
                result["network"] = {
                    "risk_score": 0.0,
                    "features": network_features,
                    "error": "Network model not loaded",
                }
                result["errors"].append("Network model not available")
            else:
                network_risk = self.network_model.predict_risk(network_features)
                result["network"] = {
                    "risk_score": network_risk,
                    "features": network_features,
                }

                if include_explanation:
                    try:
                        explanation = self.network_model.explain_prediction(network_features)
                        result["explanation"] = explanation
                    except Exception as exc:
                        logger.warning(f"SHAP explanation failed: {exc}")
                        result["errors"].append(f"SHAP explanation unavailable: {exc}")

            logger.info(f"Network risk assessed: {network_risk:.4f}")
        except FileNotFoundError as exc:
            logger.error(f"Network model not found: {exc}")
            result["network"] = {"risk_score": 0.0, "error": str(exc)}
            result["errors"].append(f"Network model: {exc}")
            network_risk = 0.0
        except Exception as exc:
            logger.error(f"Network assessment failed: {exc}")
            result["network"] = {"risk_score": 0.0, "error": str(exc)}
            result["errors"].append(f"Network assessment: {exc}")
            network_risk = 0.0

        # Log risk assessment
        try:
            if self.log_monitor is None:
                raise ImportError("Windows security event monitor unavailable")

            events = self.log_monitor.collect_events(lookback_minutes=self.log_lookback_minutes)
            signals = self.log_monitor.extract_signals(events)
            sequences = signals.get("time_windowed_sequences", [])
            
            if self.log_model is None:
                log_risk = 0.0
                result["logs"] = {
                    "risk_score": 0.0,
                    "signals": {
                        "failed_logins": signals["failed_login_attempts"]["count"],
                        "suspicious_processes": signals["suspicious_process_creation"]["count"],
                        "abnormal_windows": signals["abnormal_frequency_events"]["count"],
                        "total_sequences": len(sequences),
                    },
                    "error": "Log model not loaded",
                }
                result["errors"].append("Log model not available")
            else:
                log_risk = self.log_model.predict_risk(sequences)
                result["logs"] = {
                    "risk_score": log_risk,
                    "signals": {
                        "failed_logins": signals["failed_login_attempts"]["count"],
                        "suspicious_processes": signals["suspicious_process_creation"]["count"],
                        "abnormal_windows": signals["abnormal_frequency_events"]["count"],
                        "total_sequences": len(sequences),
                    },
                }
            logger.info(f"Log risk assessed: {log_risk:.4f}")
        except FileNotFoundError as exc:
            logger.error(f"Log model not found: {exc}")
            result["logs"] = {"risk_score": 0.0, "error": str(exc)}
            result["errors"].append(f"Log model: {exc}")
            log_risk = 0.0
        except ImportError as exc:
            logger.warning(f"Log monitoring unavailable (pywin32 required): {exc}")
            result["logs"] = {"risk_score": 0.0, "error": "pywin32 not available"}
            result["errors"].append("Log monitoring requires pywin32 on Windows")
            log_risk = 0.0
        except Exception as exc:
            logger.error(f"Log assessment failed: {exc}")
            result["logs"] = {"risk_score": 0.0, "error": str(exc)}
            result["errors"].append(f"Log assessment: {exc}")
            log_risk = 0.0

        # Threat intelligence assessment
        try:
            threat_data = self.threat_service.get_ip_threat_score(self.source_ip)
            threat_risk = threat_data.get("risk_score", 0.0)
            result["threat"] = threat_data
            logger.info(f"Threat risk assessed: {threat_risk:.4f}")
        except Exception as exc:
            logger.error(f"Threat assessment failed: {exc}")
            result["threat"] = {"risk_score": 0.0, "error": str(exc)}
            result["errors"].append(f"Threat assessment: {exc}")
            threat_risk = 0.0

        # Fusion and alerting
        try:
            fusion_result = self.fusion_service.fuse(network_risk, log_risk, threat_risk)
            result["fusion"] = {
                "final_risk": fusion_result.final_risk,
                "alert_generated": fusion_result.alert is not None,
                "alert": fusion_result.alert,
            }
            logger.info(f"Final fused risk: {fusion_result.final_risk:.4f}")

            # Persist alert if generated
            if fusion_result.alert:
                try:
                    explanation_text = self._build_explanation_text(result)
                    alert = self.alert_repo.save_alert(
                        source_ip=self.source_ip,
                        network_risk=network_risk,
                        log_risk=log_risk,
                        threat_risk=threat_risk,
                        final_risk=fusion_result.final_risk,
                        explanation=explanation_text,
                    )
                    result["fusion"]["alert_id"] = alert.id
                    logger.info(f"Alert persisted with ID: {alert.id}")
                except Exception as exc:
                    logger.error(f"Alert persistence failed: {exc}")
                    result["errors"].append(f"Alert storage: {exc}")

        except Exception as exc:
            logger.error(f"Fusion failed: {exc}")
            result["fusion"] = {"final_risk": 0.0, "error": str(exc)}
            result["errors"].append(f"Fusion: {exc}")

        return result

    @staticmethod
    def _build_explanation_text(result: dict[str, Any]) -> str:
        """Build human-readable explanation from assessment result."""

        parts = [f"Source IP: {result['source_ip']}"]

        network_risk = result["network"].get("risk_score", 0.0)
        log_risk = result["logs"].get("risk_score", 0.0)
        threat_risk = result["threat"].get("risk_score", 0.0)

        parts.append(f"Network risk: {network_risk:.4f}")
        parts.append(f"Log risk: {log_risk:.4f}")
        parts.append(f"Threat risk: {threat_risk:.4f}")

        if result.get("explanation"):
            top_features = result["explanation"].get("top_features", [])
            if top_features:
                parts.append("Top network features:")
                for feat in top_features[:3]:
                    parts.append(f"  - {feat['feature_name']}: {feat['impact_value']:.4f}")

        return " | ".join(parts)
