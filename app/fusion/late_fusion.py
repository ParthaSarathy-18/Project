"""Late fusion logic for combining model risk signals into a final decision."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from math import isfinite
from typing import Any


@dataclass(slots=True)
class FusionResult:
    """Structured output of risk fusion and optional alerting."""

    final_risk: float
    alert: dict[str, Any] | None
    severity: str = "low"
    components: dict[str, float] = field(default_factory=dict)
    calibration: dict[str, float] = field(default_factory=dict)


class LateFusionService:
    """Combine risk scores from network, logs, and threat intelligence."""

    def __init__(
        self,
        alert_threshold: float = 0.6,
        weights: tuple[float, float, float] = (0.4, 0.4, 0.2),
        calibration_scale: float = 1.0,
        calibration_offset: float = 0.0,
    ) -> None:
        """Initialize fusion configuration.

        Args:
            alert_threshold: Threshold above which an alert is generated.
            weights: Source weights in order (network, logs, threat).
            calibration_scale: Multiplicative calibration applied to fused score.
            calibration_offset: Additive calibration applied to fused score.
        """

        self.alert_threshold = alert_threshold
        self.network_weight, self.log_weight, self.threat_weight = self._normalize_weights(weights)
        self.calibration_scale = float(calibration_scale)
        self.calibration_offset = float(calibration_offset)

    def fuse(self, network_risk: float, log_risk: float, threat_risk: float) -> FusionResult:
        """Apply weighted late fusion and generate alert when threshold is exceeded.

        Formula:
            final_risk = 0.4 * network_risk + 0.4 * log_risk + 0.2 * threat_risk
        """

        network = self._clip01(network_risk)
        log = self._clip01(log_risk)
        threat = self._clip01(threat_risk)

        weighted_network = self.network_weight * network
        weighted_log = self.log_weight * log
        weighted_threat = self.threat_weight * threat

        raw_fused = weighted_network + weighted_log + weighted_threat
        final_risk = self._calibrate(raw_fused)
        severity = self._severity_level(final_risk)

        total_weighted = weighted_network + weighted_log + weighted_threat
        if total_weighted > 0.0:
            network_share = weighted_network / total_weighted
            log_share = weighted_log / total_weighted
            threat_share = weighted_threat / total_weighted
        else:
            network_share = 0.0
            log_share = 0.0
            threat_share = 0.0

        components = {
            "network_risk": network,
            "log_risk": log,
            "threat_risk": threat,
            "network_contribution": weighted_network,
            "log_contribution": weighted_log,
            "threat_contribution": weighted_threat,
            "network_share": network_share,
            "log_share": log_share,
            "threat_share": threat_share,
        }
        calibration = {
            "raw_fused": raw_fused,
            "scale": self.calibration_scale,
            "offset": self.calibration_offset,
            "calibrated_fused": final_risk,
        }

        alert = self._build_alert(final_risk, severity, components)
        return FusionResult(
            final_risk=final_risk,
            alert=alert,
            severity=severity,
            components=components,
            calibration=calibration,
        )

    def _build_alert(
        self,
        final_risk: float,
        severity: str,
        components: dict[str, float],
    ) -> dict[str, Any] | None:
        """Create alert object when final risk is above threshold."""

        if final_risk <= self.alert_threshold:
            return None

        analyst_reason = self._build_analyst_reason(components)

        return {
            "type": "CYBER_THREAT_ALERT",
            "severity": severity,
            "final_risk": final_risk,
            "threshold": self.alert_threshold,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "components": {
                "network_risk": components["network_risk"],
                "log_risk": components["log_risk"],
                "threat_risk": components["threat_risk"],
            },
            "component_contributions": {
                "network": components["network_contribution"],
                "logs": components["log_contribution"],
                "threat": components["threat_contribution"],
            },
            "analyst_reason": analyst_reason,
            "message": "Combined risk exceeded configured threshold.",
        }

    def _calibrate(self, raw_fused: float) -> float:
        """Apply simple linear calibration and clip result to [0, 1]."""

        calibrated = (raw_fused * self.calibration_scale) + self.calibration_offset
        return self._clip01(calibrated)

    def _build_analyst_reason(self, components: dict[str, float]) -> str:
        """Create analyst-friendly summary describing dominant contributors."""

        dominant = sorted(
            (
                ("network", components["network_share"]),
                ("logs", components["log_share"]),
                ("threat", components["threat_share"]),
            ),
            key=lambda item: item[1],
            reverse=True,
        )

        top_source, top_share = dominant[0]
        second_source, second_share = dominant[1]
        return (
            f"Dominant contributors were {top_source} ({top_share * 100:.1f}%) "
            f"and {second_source} ({second_share * 100:.1f}%)."
        )

    def _severity_level(self, score: float) -> str:
        """Map risk score to qualitative severity bucket."""

        if score >= 0.85:
            return "critical"
        if score >= 0.65:
            return "high"
        if score >= self.alert_threshold:
            return "medium"
        return "low"

    @staticmethod
    def _normalize_weights(weights: tuple[float, float, float]) -> tuple[float, float, float]:
        """Normalize source weights to sum to 1.0, with safe defaults."""

        clean = [float(w) if isfinite(float(w)) and float(w) >= 0.0 else 0.0 for w in weights]
        total = sum(clean)
        if total <= 0.0:
            return (0.4, 0.4, 0.2)
        return (clean[0] / total, clean[1] / total, clean[2] / total)

    @staticmethod
    def _clip01(value: float) -> float:
        """Clamp numeric input into the [0, 1] range."""

        return float(max(0.0, min(1.0, float(value))))
