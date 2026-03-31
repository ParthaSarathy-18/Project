import os
import time

import httpx
import pytest

BASE_URL = "http://127.0.0.1:8000/api/v1"


@pytest.mark.integration
def test_simulation_produces_detector_visible_change() -> None:
    if os.getenv("RUN_INTEGRATION", "0") != "1":
        pytest.skip("Set RUN_INTEGRATION=1 to run live integration tests")

    with httpx.Client(timeout=10.0) as client:
        baseline_resp = client.get(f"{BASE_URL}/live-risk?source_ip=0.0.0.0&include_explanation=false")
        baseline_resp.raise_for_status()
        baseline = baseline_resp.json()

        baseline_risk = float(baseline.get("fusion", {}).get("final_risk", 0.0))
        baseline_flow_count = int(baseline.get("network", {}).get("features", {}).get("flow_count", 0))

        start_resp = client.post(
            f"{BASE_URL}/attack/start",
            json={
                "attack_type": "connection_burst",
                "target_ip": "127.0.0.1",
                "duration": 15,
                "intensity": "high",
                "dry_run": False,
                "seed": 2026,
            },
        )
        start_resp.raise_for_status()
        payload = start_resp.json()
        attack_id = payload["attack_id"]

        max_risk = baseline_risk
        max_flow_count = baseline_flow_count

        deadline = time.time() + 25.0
        while time.time() < deadline:
            time.sleep(2.0)

            risk_resp = client.get(
                f"{BASE_URL}/live-risk?source_ip=0.0.0.0&include_explanation=false"
            )
            risk_resp.raise_for_status()
            risk_data = risk_resp.json()

            current_risk = float(risk_data.get("fusion", {}).get("final_risk", 0.0))
            current_flow_count = int(
                risk_data.get("network", {}).get("features", {}).get("flow_count", 0)
            )

            max_risk = max(max_risk, current_risk)
            max_flow_count = max(max_flow_count, current_flow_count)

            status_resp = client.get(f"{BASE_URL}/attack/status/{attack_id}")
            status_resp.raise_for_status()
            status_data = status_resp.json()
            if status_data.get("status") in {"completed", "stopped", "failed"}:
                break

        # Try to stop in case run is still active.
        client.post(f"{BASE_URL}/attack/stop/{attack_id}")

        risk_delta = max_risk - baseline_risk
        flow_delta = max_flow_count - baseline_flow_count

        assert (
            risk_delta >= 0.03 or flow_delta >= 10
        ), f"Expected clear detector change, got risk_delta={risk_delta:.4f}, flow_delta={flow_delta}"
