import time

import pytest

from app.attack.attack_service import AttackSimulator


def test_safe_and_unsafe_targets() -> None:
    assert AttackSimulator.is_safe_target("127.0.0.1")
    assert AttackSimulator.is_safe_target("192.168.1.10")
    assert AttackSimulator.is_safe_target("10.0.0.8")
    assert AttackSimulator.is_safe_target("172.16.5.20")

    assert not AttackSimulator.is_safe_target("8.8.8.8")
    assert not AttackSimulator.is_safe_target("1.1.1.1")
    assert not AttackSimulator.is_safe_target("224.0.0.1")
    assert not AttackSimulator.is_safe_target("example.com")


def test_duration_is_clamped() -> None:
    assert AttackSimulator.normalize_duration(1) == AttackSimulator.MIN_DURATION_SECONDS
    assert AttackSimulator.normalize_duration(999) == AttackSimulator.MAX_DURATION_SECONDS


def test_profile_resolution_supports_aliases() -> None:
    assert AttackSimulator.resolve_profile_id("syn_flood") == "syn_burst"
    assert AttackSimulator.resolve_profile_id("ddos") == "connection_burst"
    assert AttackSimulator.resolve_profile_id("port_sweep") == "port_sweep"


@pytest.mark.parametrize("intensity", ["low", "medium", "high"])
def test_intensity_validation(intensity: str) -> None:
    assert AttackSimulator.normalize_intensity(intensity) == intensity


@pytest.mark.parametrize("invalid", ["ultra", "", "med"])
def test_invalid_intensity_raises(invalid: str) -> None:
    with pytest.raises(ValueError, match="Invalid intensity"):
        AttackSimulator.normalize_intensity(invalid)


def test_parallel_attack_limit() -> None:
    simulator = AttackSimulator()

    for idx in range(AttackSimulator.MAX_PARALLEL_ATTACKS):
        simulator._active_runs[f"sim-{idx}"] = object()  # type: ignore[assignment]

    with pytest.raises(ValueError, match="Too many active simulations"):
        simulator.start_attack("syn_burst", "127.0.0.1", duration=10)


def test_target_rate_limit() -> None:
    simulator = AttackSimulator()
    simulator._last_target_start["127.0.0.1"] = time.time()

    with pytest.raises(ValueError, match="Rate limit"):
        simulator.start_attack("connection_burst", "127.0.0.1", duration=10)


def test_dry_run_lifecycle_cleanup() -> None:
    simulator = AttackSimulator()
    result = simulator.start_attack(
        attack_type="connection_burst",
        target_ip="127.0.0.1",
        duration=5,
        intensity="low",
        dry_run=True,
        seed=2026,
    )

    attack_id = result["attack_id"]
    assert result["status"] == "attack_started"

    stop_result = simulator.stop_attack(attack_id)
    assert stop_result["status"] in {"stop_requested", "not_found"}

    # Allow run thread to process stop and cleanup.
    deadline = time.time() + 2.0
    while time.time() < deadline:
        status = simulator.get_status(attack_id=attack_id)
        if status.get("status") in {"completed", "stopped", "failed"}:
            break
        time.sleep(0.05)

    final_status = simulator.get_status(attack_id=attack_id)
    assert final_status.get("status") in {"completed", "stopped", "failed"}
