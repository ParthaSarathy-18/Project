"""Attack simulation API endpoints."""

import ipaddress
import logging
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, Field, field_validator

from app.attack.attack_service import AttackSimulator, get_attack_simulator

logger = logging.getLogger(__name__)
router = APIRouter(tags=["attack-simulation"])


class AttackRequest(BaseModel):
    """Request model for starting an attack simulation."""

    attack_type: str = Field(..., description="Simulation profile or legacy alias")
    target_ip: str = Field(
        ...,
        description="Target IP address (must be localhost or private LAN)",
        examples=["127.0.0.1", "192.168.1.1", "10.0.0.1"]
    )
    duration: int = Field(
        default=30,
        ge=AttackSimulator.MIN_DURATION_SECONDS,
        le=AttackSimulator.MAX_DURATION_SECONDS,
        description="Attack duration in seconds (safety-limited for lab validation)"
    )
    intensity: Literal["low", "medium", "high"] = Field(
        default="medium",
        description="Traffic intensity profile",
    )
    dry_run: bool = Field(
        default=False,
        description="If true, no traffic is sent; metadata progression only",
    )
    seed: int | None = Field(
        default=None,
        description="Optional deterministic seed for repeatable profile timing",
    )

    @field_validator("attack_type")
    @classmethod
    def validate_attack_type(cls, v: str) -> str:
        """Validate attack profile ID or alias."""

        try:
            AttackSimulator.resolve_profile_id(v)
        except ValueError as exc:
            supported = ", ".join(AttackSimulator.supported_attack_types())
            raise ValueError(f"Unknown profile '{v}'. Supported values: {supported}") from exc
        return v

    @field_validator("target_ip")
    @classmethod
    def validate_ip_format(cls, v: str) -> str:
        """Validate IP address format."""
        try:
            ipaddress.ip_address(v)
        except ValueError as exc:
            raise ValueError("Invalid IP address format") from exc

        if not AttackSimulator.is_safe_target(v):
            raise ValueError(
                "Unsafe target IP. Only localhost and private lab network ranges are allowed."
            )
        
        return v


@router.post(
    "/start",
    status_code=status.HTTP_200_OK,
    summary="Start attack simulation",
    description="""
    ⚠️  **FOR EDUCATIONAL AND TESTING PURPOSES ONLY**
    
    Starts a simulated cyber attack against the specified target IP.
    
    **Safety Restrictions:**
    - Target IP must be localhost (127.0.0.0/8) or private LAN (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
    - Public IP addresses are blocked
    - Duration capped at 60 seconds
    
    **Attack Types:**
    - `connection_burst` / `ddos`
    - `syn_burst` / `syn_flood`
    - `udp_burst` / `udp_flood`
    - `http_burst` / `http_flood`
    - `slow_connection` / `slowloris`
    - `port_sweep` / `port_scan`
    - `auth_failure_burst` / `brute_force`
    - `dns_query_burst` / `dns_flood`
    
    All attacks run in background threads and generate real network traffic
    that should be detected by the monitoring system.
    """,
)
def start_attack(request: AttackRequest):
    """Start an attack simulation.

    Args:
        request: Attack configuration including type and target.

    Returns:
        Attack status and details.

    Raises:
        HTTPException: If attack type is invalid or target IP is not allowed.
    """
    logger.warning(
        f"⚠️  Attack simulation requested: {request.attack_type} -> {request.target_ip}"
    )
    logger.warning("THIS IS FOR EDUCATIONAL TESTING ONLY")

    try:
        simulator = get_attack_simulator()
        
        # Start the attack (runs in background thread)
        result = simulator.start_attack(
            attack_type=request.attack_type,
            target_ip=request.target_ip,
            duration=request.duration,
            intensity=request.intensity,
            dry_run=request.dry_run,
            seed=request.seed,
        )
        
        logger.info(f"Attack simulation started: {result}")
        return result

    except ValueError as exc:
        logger.error(f"Invalid attack request: {exc}")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc)
        ) from exc
    except Exception as exc:
        logger.error(f"Error starting attack: {exc}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to start attack simulation: {str(exc)}"
        ) from exc


@router.get(
    "/status",
    status_code=status.HTTP_200_OK,
    summary="Get simulator status",
)
def get_simulator_status() -> dict[str, Any]:
    """Get active and recently completed simulator run status."""

    simulator = get_attack_simulator()
    return simulator.get_status()


@router.get(
    "/status/{attack_id}",
    status_code=status.HTTP_200_OK,
    summary="Get simulation run status",
)
def get_simulation_run_status(attack_id: str) -> dict[str, Any]:
    """Get status for a specific simulation run."""

    simulator = get_attack_simulator()
    payload = simulator.get_status(attack_id=attack_id)
    if payload.get("status") == "not_found":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=payload["message"])
    return payload


@router.post(
    "/stop/{attack_id}",
    status_code=status.HTTP_200_OK,
    summary="Stop a running simulation",
)
def stop_simulation_run(attack_id: str) -> dict[str, Any]:
    """Request stop for a running simulation run."""

    simulator = get_attack_simulator()
    payload = simulator.stop_attack(attack_id=attack_id)
    if payload.get("status") == "not_found":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=payload["message"])
    return payload


@router.get(
    "/types",
    status_code=status.HTTP_200_OK,
    summary="List available attack types",
)
def list_attack_types():
    """List all available attack simulation types and their descriptions.

    Returns:
        Dictionary of attack types with descriptions.
    """
    return {
        "attack_types": AttackSimulator.get_profile_catalog(),
        "legacy_aliases": AttackSimulator.PROFILE_ALIASES,
        "intensity_levels": ["low", "medium", "high"],
        "allowed_targets": [
            "Localhost (127.0.0.0/8)",
            "Private Class A (10.0.0.0/8)",
            "Private Class B (172.16.0.0/12)",
            "Private Class C (192.168.0.0/16)",
        ],
        "lab_only_warning": AttackSimulator.LAB_ONLY_WARNING,
    }
