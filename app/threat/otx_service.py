"""AlienVault OTX integration for IP-based threat intelligence."""

from __future__ import annotations

from typing import Any

import httpx


class OTXThreatIntelService:
    """Fetch IP reputation from AlienVault OTX and compute risk score."""

    BASE_URL = "https://otx.alienvault.com/api/v1"

    def __init__(self, api_key: str = "", timeout_seconds: float = 8.0) -> None:
        """Initialize OTX service client.

        Args:
            api_key: Optional AlienVault OTX API key.
            timeout_seconds: Request timeout used for outbound API calls.
        """

        self.api_key = api_key
        self.timeout_seconds = timeout_seconds

    def get_ip_threat_score(self, ip_address: str) -> dict[str, Any]:
        """Fetch pulse count for an IP and return normalized risk score.

        Args:
            ip_address: Target IPv4 or IPv6 address.

        Returns:
            Structured dictionary containing pulse count and risk score.
            Risk score is normalized to [0, 1].
        """

        url = f"{self.BASE_URL}/indicators/IPv4/{ip_address}/general"
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["X-OTX-API-KEY"] = self.api_key

        try:
            with httpx.Client(timeout=self.timeout_seconds) as client:
                response = client.get(url, headers=headers)
                response.raise_for_status()

            payload = response.json()
            pulse_count = self._extract_pulse_count(payload)
            risk_score = self._normalize_pulse_count(pulse_count)

            return {
                "ip_address": ip_address,
                "pulse_count": pulse_count,
                "risk_score": risk_score,
                "source": "alienvault_otx",
                "error": None,
            }

        except httpx.TimeoutException:
            return self._error_response(ip_address, "OTX request timed out")
        except httpx.HTTPStatusError as exc:
            return self._error_response(
                ip_address,
                f"OTX API responded with status {exc.response.status_code}",
            )
        except httpx.RequestError as exc:
            return self._error_response(ip_address, f"OTX request failed: {exc}")
        except ValueError:
            return self._error_response(ip_address, "Invalid JSON response from OTX API")

    @staticmethod
    def _extract_pulse_count(payload: dict[str, Any]) -> int:
        """Extract pulse count from OTX response payload."""

        pulse_info = payload.get("pulse_info", {})
        if isinstance(pulse_info, dict):
            count = pulse_info.get("count", 0)
            return int(count) if count is not None else 0
        return 0

    @staticmethod
    def _normalize_pulse_count(pulse_count: int) -> float:
        """Normalize pulse count into a [0, 1] threat risk score.

        Uses a saturating function to avoid overly large pulse counts dominating
        downstream fusion logic.
        """

        if pulse_count <= 0:
            return 0.0
        normalized = pulse_count / (pulse_count + 10.0)
        return float(max(0.0, min(1.0, normalized)))

    def _error_response(self, ip_address: str, message: str) -> dict[str, Any]:
        """Return safe fallback output for API and timeout failures."""

        return {
            "ip_address": ip_address,
            "pulse_count": 0,
            "risk_score": 0.0,
            "source": "alienvault_otx",
            "error": message,
        }
