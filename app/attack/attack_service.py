"""Lab-only traffic simulation profiles for defensive validation.

The simulator generates controlled local traffic patterns to help verify that the
risk pipeline detects meaningful changes over time. It is intentionally limited
to loopback and RFC1918 private IPv4 targets.
"""

from __future__ import annotations

import ipaddress
import logging
import random
import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class StageSpec:
    """Single stage in a multi-phase simulation run."""

    name: str
    duration_seconds: int
    burst_multiplier: float
    pause_multiplier: float


@dataclass(slots=True)
class SimulationProfile:
    """Configuration describing one simulator profile."""

    profile_id: str
    name: str
    description: str
    base_burst_size: int
    base_pause_ms: int
    target_ports: tuple[int, ...]


@dataclass
class SimulationRun:
    """Mutable runtime state for an active simulation."""

    attack_id: str
    profile_id: str
    profile_name: str
    profile_description: str
    target_ip: str
    intensity: str
    dry_run: bool
    seed: int
    requested_duration_seconds: int
    duration_seconds: int
    stages: list[StageSpec]
    started_at: float
    end_at: float
    current_stage: str = "pending"
    status: str = "starting"
    stage_events: list[dict[str, Any]] = field(default_factory=list)
    metrics: dict[str, float | int] = field(default_factory=dict)
    state: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    stop_event: threading.Event = field(default_factory=threading.Event)
    open_sockets: list[socket.socket] = field(default_factory=list)
    lock: threading.Lock = field(default_factory=threading.Lock)
    thread: threading.Thread | None = None
    ended_at: float | None = None


class AttackSimulator:
    """Lab-only simulator with staged and observable traffic profiles."""

    MIN_DURATION_SECONDS = 5
    MAX_DURATION_SECONDS = 60
    MAX_PARALLEL_ATTACKS = 3
    MIN_TARGET_START_INTERVAL_SECONDS = 2.0
    MAX_HISTORY_ITEMS = 100

    LAB_ONLY_WARNING = (
        "LAB-ONLY DEFENSIVE VALIDATION TOOL. Public/external targets are blocked by design."
    )

    INTENSITY_MULTIPLIERS = {
        "low": 0.7,
        "medium": 1.0,
        "high": 1.4,
    }

    STAGE_TEMPLATE: tuple[tuple[str, float, float, float], ...] = (
        ("warm_up", 0.20, 0.45, 1.50),
        ("escalation", 0.25, 0.85, 1.10),
        ("peak", 0.35, 1.55, 0.55),
        ("cooldown", 0.20, 0.60, 1.35),
    )

    # Strictly loopback + RFC1918 private IPv4 ranges.
    SAFE_NETWORKS = [
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
    ]

    PROFILE_DEFINITIONS: dict[str, SimulationProfile] = {
        "connection_burst": SimulationProfile(
            profile_id="connection_burst",
            name="Connection Burst",
            description="Bursty TCP connection attempts with high failure ratio spikes.",
            base_burst_size=70,
            base_pause_ms=95,
            target_ports=(22, 80, 443, 8080, 3306, 5432),
        ),
        "syn_burst": SimulationProfile(
            profile_id="syn_burst",
            name="SYN-like Burst",
            description="Rapid short-timeout TCP handshakes that resemble SYN-heavy behavior.",
            base_burst_size=90,
            base_pause_ms=70,
            target_ports=(22, 80, 443, 445, 8080),
        ),
        "udp_burst": SimulationProfile(
            profile_id="udp_burst",
            name="UDP Burst",
            description="Controlled UDP datagram bursts across mixed service and random high ports.",
            base_burst_size=100,
            base_pause_ms=60,
            target_ports=(53, 67, 68, 123, 161, 500),
        ),
        "http_burst": SimulationProfile(
            profile_id="http_burst",
            name="HTTP Request Burst",
            description="Short request storms with varied paths and methods to trigger app-layer anomalies.",
            base_burst_size=45,
            base_pause_ms=110,
            target_ports=(80, 8080, 8000, 3000),
        ),
        "slow_connection": SimulationProfile(
            profile_id="slow_connection",
            name="Slow Connection Pattern",
            description="Long-lived partial HTTP header sends to emulate slow-drip connection pressure.",
            base_burst_size=20,
            base_pause_ms=250,
            target_ports=(80, 8080),
        ),
        "port_sweep": SimulationProfile(
            profile_id="port_sweep",
            name="Port Sweep",
            description="Ordered/stepped TCP probing over a broad local port range.",
            base_burst_size=60,
            base_pause_ms=120,
            target_ports=(1,),
        ),
        "auth_failure_burst": SimulationProfile(
            profile_id="auth_failure_burst",
            name="Authentication Failure Burst",
            description="Repeated auth-service connection probes to create failure-heavy telemetry.",
            base_burst_size=55,
            base_pause_ms=90,
            target_ports=(22, 445, 3389, 5985),
        ),
        "dns_query_burst": SimulationProfile(
            profile_id="dns_query_burst",
            name="DNS Query Burst",
            description="High-rate local DNS-style queries using synthetic internal hostnames.",
            base_burst_size=110,
            base_pause_ms=75,
            target_ports=(53, 5353),
        ),
    }

    # Backward compatibility aliases for existing API/UI identifiers.
    PROFILE_ALIASES: dict[str, str] = {
        "ddos": "connection_burst",
        "syn_flood": "syn_burst",
        "udp_flood": "udp_burst",
        "http_flood": "http_burst",
        "slowloris": "slow_connection",
        "port_scan": "port_sweep",
        "brute_force": "auth_failure_burst",
        "dns_flood": "dns_query_burst",
    }

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active_runs: dict[str, SimulationRun] = {}
        self._completed_runs: list[dict[str, Any]] = []
        self._last_target_start: dict[str, float] = {}

        self._profile_handlers: dict[str, Callable[[SimulationRun, int, random.Random], None]] = {
            "connection_burst": self._run_connection_burst,
            "syn_burst": self._run_syn_burst,
            "udp_burst": self._run_udp_burst,
            "http_burst": self._run_http_burst,
            "slow_connection": self._run_slow_connection,
            "port_sweep": self._run_port_sweep,
            "auth_failure_burst": self._run_auth_failure_burst,
            "dns_query_burst": self._run_dns_query_burst,
        }

        logger.warning(self.LAB_ONLY_WARNING)

    @classmethod
    def supported_attack_types(cls) -> list[str]:
        """Return supported profile IDs and legacy aliases."""

        keys = set(cls.PROFILE_DEFINITIONS.keys()) | set(cls.PROFILE_ALIASES.keys())
        return sorted(keys)

    @classmethod
    def get_profile_catalog(cls) -> list[dict[str, Any]]:
        """Return profile catalog including legacy aliases for compatibility."""

        alias_lookup: dict[str, list[str]] = {profile_id: [] for profile_id in cls.PROFILE_DEFINITIONS}
        for alias, canonical in cls.PROFILE_ALIASES.items():
            alias_lookup.setdefault(canonical, []).append(alias)

        catalog: list[dict[str, Any]] = []
        for profile in cls.PROFILE_DEFINITIONS.values():
            catalog.append(
                {
                    "id": profile.profile_id,
                    "name": profile.name,
                    "description": profile.description,
                    "default_duration": 20,
                    "supported_intensity": ["low", "medium", "high"],
                    "aliases": sorted(alias_lookup.get(profile.profile_id, [])),
                }
            )
        return catalog

    @classmethod
    def resolve_profile_id(cls, attack_type: str) -> str:
        """Resolve requested type to canonical profile ID."""

        normalized = str(attack_type).strip().lower().replace("-", "_")
        if normalized in cls.PROFILE_DEFINITIONS:
            return normalized
        if normalized in cls.PROFILE_ALIASES:
            return cls.PROFILE_ALIASES[normalized]
        raise ValueError(f"Unknown simulation profile: {attack_type}")

    @classmethod
    def normalize_intensity(cls, intensity: str) -> str:
        """Normalize and validate intensity level."""

        normalized = str(intensity).strip().lower()
        if normalized not in cls.INTENSITY_MULTIPLIERS:
            raise ValueError("Invalid intensity. Use one of: low, medium, high")
        return normalized

    @staticmethod
    def is_safe_target(target_ip: str) -> bool:
        """Verify target is loopback or RFC1918 private IPv4 only."""

        try:
            ip_obj = ipaddress.ip_address(target_ip)
        except ValueError:
            return False

        if not isinstance(ip_obj, ipaddress.IPv4Address):
            return False
        if ip_obj.is_unspecified or ip_obj.is_multicast or ip_obj.is_reserved:
            return False

        if ip_obj.is_loopback:
            return True
        return any(ip_obj in network for network in AttackSimulator.SAFE_NETWORKS[1:])

    @classmethod
    def normalize_duration(cls, duration: int) -> int:
        """Clamp duration to safe policy limits."""

        return max(cls.MIN_DURATION_SECONDS, min(cls.MAX_DURATION_SECONDS, int(duration)))

    def start_attack(
        self,
        attack_type: str,
        target_ip: str,
        duration: int = 30,
        intensity: str = "medium",
        dry_run: bool = False,
        seed: int | None = None,
    ) -> dict[str, Any]:
        """Start a simulation run with staged progression and observability metadata."""

        if not self.is_safe_target(target_ip):
            raise ValueError("Unsafe target - only localhost and RFC1918 private IPv4 ranges are allowed")

        profile_id = self.resolve_profile_id(attack_type)
        intensity_level = self.normalize_intensity(intensity)
        safe_duration = self.normalize_duration(duration)
        run_seed = int(seed) if seed is not None else int(time.time() * 1000) % 1_000_000_000

        now = time.time()
        with self._lock:
            if len(self._active_runs) >= self.MAX_PARALLEL_ATTACKS:
                raise ValueError(
                    f"Too many active simulations. Maximum concurrent runs: {self.MAX_PARALLEL_ATTACKS}"
                )

            last_start = self._last_target_start.get(target_ip, 0.0)
            if (now - last_start) < self.MIN_TARGET_START_INTERVAL_SECONDS:
                raise ValueError(
                    "Rate limit triggered for this target. Wait before starting another simulation."
                )

            profile = self.PROFILE_DEFINITIONS[profile_id]
            attack_id = f"sim-{int(now * 1000)}-{random.randint(1000, 9999)}"
            stages = self._build_stages(safe_duration)

            run = SimulationRun(
                attack_id=attack_id,
                profile_id=profile.profile_id,
                profile_name=profile.name,
                profile_description=profile.description,
                target_ip=target_ip,
                intensity=intensity_level,
                dry_run=bool(dry_run),
                seed=run_seed,
                requested_duration_seconds=int(duration),
                duration_seconds=safe_duration,
                stages=stages,
                started_at=now,
                end_at=now + safe_duration,
                metrics=self._new_metrics(),
                state={
                    "next_port": 1,
                    "slow_sockets": [],
                    "burst_sizes": [],
                },
            )

            self._active_runs[attack_id] = run
            self._last_target_start[target_ip] = now

        run.thread = threading.Thread(
            target=self._execute_run,
            args=(run,),
            daemon=True,
            name=f"AttackSimulator-{attack_id}",
        )
        run.thread.start()

        logger.warning(
            "[SIM START] id=%s profile=%s target=%s intensity=%s duration=%ss dry_run=%s seed=%s",
            run.attack_id,
            run.profile_id,
            run.target_ip,
            run.intensity,
            run.duration_seconds,
            run.dry_run,
            run.seed,
        )

        return {
            "status": "attack_started",
            "attack_id": run.attack_id,
            "type": run.profile_id,
            "requested_type": attack_type,
            "target": run.target_ip,
            "duration": run.duration_seconds,
            "requested_duration": run.requested_duration_seconds,
            "intensity": run.intensity,
            "dry_run": run.dry_run,
            "seed": run.seed,
            "phases": [
                {
                    "name": stage.name,
                    "duration_seconds": stage.duration_seconds,
                    "burst_multiplier": stage.burst_multiplier,
                    "pause_multiplier": stage.pause_multiplier,
                }
                for stage in run.stages
            ],
            "safety_notice": self.LAB_ONLY_WARNING,
            "description": run.profile_description,
        }

    def stop_attack(self, attack_id: str, join_timeout_seconds: float = 2.0) -> dict[str, Any]:
        """Request stop for a running simulation."""

        with self._lock:
            run = self._active_runs.get(attack_id)

        if run is None:
            return {
                "status": "not_found",
                "attack_id": attack_id,
                "message": "No active simulation found for this attack_id",
            }

        run.stop_event.set()
        if run.thread and run.thread.is_alive():
            run.thread.join(timeout=join_timeout_seconds)

        return {
            "status": "stop_requested",
            "attack_id": attack_id,
            "message": "Simulation stop requested",
        }

    def get_status(self, attack_id: str | None = None) -> dict[str, Any]:
        """Return simulator status, optionally scoped to one run."""

        with self._lock:
            active_runs = list(self._active_runs.values())
            completed = list(self._completed_runs)

        if attack_id is not None:
            for run in active_runs:
                if run.attack_id == attack_id:
                    return self._active_run_payload(run)
            for summary in reversed(completed):
                if summary.get("attack_id") == attack_id:
                    return summary
            return {
                "status": "not_found",
                "attack_id": attack_id,
                "message": "Simulation run not found",
            }

        return {
            "status": "ok",
            "lab_only": True,
            "safety_notice": self.LAB_ONLY_WARNING,
            "active_runs": [self._active_run_payload(run) for run in active_runs],
            "recent_completed_runs": completed[-10:],
            "limits": {
                "max_parallel_runs": self.MAX_PARALLEL_ATTACKS,
                "min_duration_seconds": self.MIN_DURATION_SECONDS,
                "max_duration_seconds": self.MAX_DURATION_SECONDS,
                "target_rate_limit_seconds": self.MIN_TARGET_START_INTERVAL_SECONDS,
            },
        }

    # Backward-compatible wrappers used by legacy tests/scripts.
    def syn_flood(self, target_ip: str, duration: int = 30) -> dict[str, Any]:
        return self.start_attack("syn_burst", target_ip, duration)

    def udp_flood(self, target_ip: str, duration: int = 30) -> dict[str, Any]:
        return self.start_attack("udp_burst", target_ip, duration)

    def port_scan(self, target_ip: str, duration: int = 30) -> dict[str, Any]:
        return self.start_attack("port_sweep", target_ip, duration)

    def slowloris(self, target_ip: str, duration: int = 30) -> dict[str, Any]:
        return self.start_attack("slow_connection", target_ip, duration)

    def http_flood(self, target_ip: str, duration: int = 30) -> dict[str, Any]:
        return self.start_attack("http_burst", target_ip, duration)

    def brute_force_login(self, target_ip: str, duration: int = 30) -> dict[str, Any]:
        return self.start_attack("auth_failure_burst", target_ip, duration)

    def dns_query_flood(self, target_ip: str, duration: int = 30) -> dict[str, Any]:
        return self.start_attack("dns_query_burst", target_ip, duration)

    def tcp_connection_flood(self, target_ip: str, duration: int = 30) -> dict[str, Any]:
        return self.start_attack("connection_burst", target_ip, duration)

    def _execute_run(self, run: SimulationRun) -> None:
        """Execute one simulation run through warm-up/escalation/peak/cooldown stages."""

        rng = random.Random(run.seed)
        run.status = "running"
        handler = self._profile_handlers[run.profile_id]

        try:
            for stage in run.stages:
                if run.stop_event.is_set():
                    break

                run.current_stage = stage.name
                run.stage_events.append(
                    {
                        "event": "stage_start",
                        "stage": stage.name,
                        "timestamp": time.time(),
                    }
                )

                logger.info(
                    "[SIM STAGE] id=%s stage=%s burst_multiplier=%.2f pause_multiplier=%.2f",
                    run.attack_id,
                    stage.name,
                    stage.burst_multiplier,
                    stage.pause_multiplier,
                )

                if stage.name == "peak":
                    logger.warning(
                        "[SIM PEAK] id=%s profile=%s intensity=%s target=%s",
                        run.attack_id,
                        run.profile_id,
                        run.intensity,
                        run.target_ip,
                    )

                stage_end = min(time.time() + stage.duration_seconds, run.end_at)
                while time.time() < stage_end and not run.stop_event.is_set():
                    burst_size = self._compute_burst_size(run, stage, rng)
                    handler(run, burst_size, rng)
                    self._record_burst(run, burst_size)

                    pause_seconds = self._compute_pause_seconds(run, stage, rng)
                    run.stop_event.wait(timeout=pause_seconds)

            run.status = "stopped" if run.stop_event.is_set() else "completed"

        except Exception as exc:
            logger.exception("Simulation run failed: id=%s", run.attack_id)
            run.status = "failed"
            run.errors.append(str(exc))

        finally:
            run.ended_at = time.time()
            self._cleanup_run(run)

    def _compute_burst_size(self, run: SimulationRun, stage: StageSpec, rng: random.Random) -> int:
        profile = self.PROFILE_DEFINITIONS[run.profile_id]
        intensity_multiplier = self.INTENSITY_MULTIPLIERS[run.intensity]
        raw = profile.base_burst_size * intensity_multiplier * stage.burst_multiplier
        # Add deterministic jitter to create short burst spikes and valleys.
        jitter = rng.uniform(0.80, 1.30)
        return max(3, int(raw * jitter))

    def _compute_pause_seconds(self, run: SimulationRun, stage: StageSpec, rng: random.Random) -> float:
        profile = self.PROFILE_DEFINITIONS[run.profile_id]
        intensity_multiplier = self.INTENSITY_MULTIPLIERS[run.intensity]
        base_ms = profile.base_pause_ms * stage.pause_multiplier / max(0.6, intensity_multiplier)
        jitter = rng.uniform(0.70, 1.35)
        return max(0.01, (base_ms * jitter) / 1000.0)

    def _record_burst(self, run: SimulationRun, burst_size: int) -> None:
        self._inc_metric(run, "burst_cycles", 1)
        self._inc_metric(run, "packet_burst_size_total", burst_size)

        with run.lock:
            burst_sizes = run.state.setdefault("burst_sizes", [])
            burst_sizes.append(burst_size)
            if len(burst_sizes) > 1000:
                del burst_sizes[:200]

    def _new_metrics(self) -> dict[str, float | int]:
        return {
            "burst_cycles": 0,
            "packet_burst_size_total": 0,
            "connection_attempts": 0,
            "connection_failures": 0,
            "connections_successful": 0,
            "tcp_like_attempts": 0,
            "udp_packets_sent": 0,
            "http_requests_sent": 0,
            "dns_queries_sent": 0,
            "auth_like_attempts": 0,
            "ports_scanned": 0,
            "slow_connections_opened": 0,
            "bytes_sent": 0,
            "latency_samples": 0,
            "latency_total_ms": 0.0,
            "latency_max_ms": 0.0,
        }

    def _inc_metric(self, run: SimulationRun, key: str, value: float | int) -> None:
        with run.lock:
            current = run.metrics.get(key, 0)
            run.metrics[key] = current + value

    def _record_latency(self, run: SimulationRun, latency_ms: float) -> None:
        self._inc_metric(run, "latency_samples", 1)
        self._inc_metric(run, "latency_total_ms", float(latency_ms))
        with run.lock:
            run.metrics["latency_max_ms"] = max(float(run.metrics["latency_max_ms"]), float(latency_ms))

    def _register_socket(self, run: SimulationRun, sock: socket.socket) -> None:
        with run.lock:
            run.open_sockets.append(sock)

    def _remove_socket(self, run: SimulationRun, sock: socket.socket) -> None:
        with run.lock:
            if sock in run.open_sockets:
                run.open_sockets.remove(sock)

    def _close_socket(self, run: SimulationRun, sock: socket.socket) -> None:
        try:
            sock.close()
        except OSError:
            pass
        finally:
            self._remove_socket(run, sock)

    def _tcp_probe(
        self,
        run: SimulationRun,
        target_ip: str,
        port: int,
        timeout_seconds: float,
        payload: bytes | None = None,
        recv_reply: bool = False,
    ) -> None:
        self._inc_metric(run, "connection_attempts", 1)
        self._inc_metric(run, "tcp_like_attempts", 1)

        if run.dry_run:
            # Dry-run emits metadata only and does not touch the network.
            self._inc_metric(run, "connection_failures", 1)
            self._record_latency(run, timeout_seconds * 1000)
            return

        start = time.perf_counter()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(timeout_seconds)
        self._register_socket(run, sock)

        try:
            result = sock.connect_ex((target_ip, port))
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            self._record_latency(run, elapsed_ms)

            if result != 0:
                self._inc_metric(run, "connection_failures", 1)
                return

            self._inc_metric(run, "connections_successful", 1)
            if payload:
                sent = sock.send(payload)
                self._inc_metric(run, "bytes_sent", int(sent))
            if recv_reply:
                try:
                    sock.recv(64)
                except OSError:
                    pass
        except OSError:
            self._inc_metric(run, "connection_failures", 1)
            self._record_latency(run, timeout_seconds * 1000)
        finally:
            self._close_socket(run, sock)

    def _udp_send(
        self,
        run: SimulationRun,
        target_ip: str,
        port: int,
        payload: bytes,
        timeout_seconds: float = 0.2,
    ) -> None:
        if run.dry_run:
            self._inc_metric(run, "udp_packets_sent", 1)
            self._inc_metric(run, "bytes_sent", len(payload))
            return

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout_seconds)
        self._register_socket(run, sock)

        try:
            sent = sock.sendto(payload, (target_ip, port))
            self._inc_metric(run, "udp_packets_sent", 1)
            self._inc_metric(run, "bytes_sent", int(sent))
        except OSError:
            self._inc_metric(run, "connection_failures", 1)
        finally:
            self._close_socket(run, sock)

    def _run_connection_burst(self, run: SimulationRun, burst_size: int, rng: random.Random) -> None:
        profile = self.PROFILE_DEFINITIONS[run.profile_id]
        for idx in range(burst_size):
            # Mix expected service ports with likely-closed high ports to create
            # clear spikes in connection attempts and failure rates.
            if idx % 4 == 0:
                port = rng.randint(42000, 55000)
            else:
                port = profile.target_ports[idx % len(profile.target_ports)]
            self._tcp_probe(run, run.target_ip, port, timeout_seconds=0.04)

    def _run_syn_burst(self, run: SimulationRun, burst_size: int, rng: random.Random) -> None:
        profile = self.PROFILE_DEFINITIONS[run.profile_id]
        for idx in range(burst_size):
            if idx % 5 == 0:
                port = rng.randint(30000, 45000)
            else:
                port = profile.target_ports[idx % len(profile.target_ports)]
            self._tcp_probe(run, run.target_ip, port, timeout_seconds=0.015)

    def _run_udp_burst(self, run: SimulationRun, burst_size: int, rng: random.Random) -> None:
        profile = self.PROFILE_DEFINITIONS[run.profile_id]
        for idx in range(burst_size):
            if idx % 3 == 0:
                port = rng.randint(20000, 60000)
            else:
                port = profile.target_ports[idx % len(profile.target_ports)]
            payload_size = rng.randint(128, 1100)
            payload = b"U" * payload_size
            self._udp_send(run, run.target_ip, port, payload)

    def _run_http_burst(self, run: SimulationRun, burst_size: int, rng: random.Random) -> None:
        profile = self.PROFILE_DEFINITIONS[run.profile_id]
        methods = ["GET", "HEAD", "OPTIONS"]
        paths = ["/", "/health", "/api/v1/health", "/metrics", "/status"]

        for idx in range(burst_size):
            method = methods[idx % len(methods)]
            path = paths[rng.randint(0, len(paths) - 1)]
            port = profile.target_ports[idx % len(profile.target_ports)]
            request = (
                f"{method} {path} HTTP/1.1\r\n"
                f"Host: {run.target_ip}\r\n"
                "Connection: close\r\n"
                "User-Agent: CEWS-Lab-Simulator/1.0\r\n\r\n"
            ).encode("ascii")
            self._inc_metric(run, "http_requests_sent", 1)
            self._tcp_probe(
                run,
                run.target_ip,
                port,
                timeout_seconds=0.20,
                payload=request,
                recv_reply=True,
            )

    def _run_slow_connection(self, run: SimulationRun, burst_size: int, rng: random.Random) -> None:
        profile = self.PROFILE_DEFINITIONS[run.profile_id]

        if run.dry_run:
            self._inc_metric(run, "slow_connections_opened", max(1, burst_size // 5))
            self._inc_metric(run, "connection_attempts", burst_size)
            self._inc_metric(run, "connection_failures", max(1, burst_size // 3))
            self._record_latency(run, 180.0)
            return

        with run.lock:
            slow_sockets: list[socket.socket] = run.state.setdefault("slow_sockets", [])

        target_pool_size = max(4, min(28, burst_size // 3))

        while len(slow_sockets) < target_pool_size and not run.stop_event.is_set():
            port = profile.target_ports[len(slow_sockets) % len(profile.target_ports)]
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.settimeout(1.2)
            self._register_socket(run, sock)
            self._inc_metric(run, "connection_attempts", 1)

            start = time.perf_counter()
            try:
                result = sock.connect_ex((run.target_ip, port))
                elapsed_ms = (time.perf_counter() - start) * 1000.0
                self._record_latency(run, elapsed_ms)
                if result != 0:
                    self._inc_metric(run, "connection_failures", 1)
                    self._close_socket(run, sock)
                    continue

                self._inc_metric(run, "connections_successful", 1)
                sock.send(b"GET / HTTP/1.1\r\nHost: lab\r\n")
                slow_sockets.append(sock)
                self._inc_metric(run, "slow_connections_opened", 1)
            except OSError:
                self._inc_metric(run, "connection_failures", 1)
                self._close_socket(run, sock)

        dead: list[socket.socket] = []
        for sock in list(slow_sockets):
            try:
                fragment = f"X-Lab-Delay: {rng.randint(100, 999)}\r\n".encode("ascii")
                sent = sock.send(fragment)
                self._inc_metric(run, "bytes_sent", int(sent))
            except OSError:
                dead.append(sock)

        for sock in dead:
            if sock in slow_sockets:
                slow_sockets.remove(sock)
            self._close_socket(run, sock)

    def _run_port_sweep(self, run: SimulationRun, burst_size: int, rng: random.Random) -> None:
        del rng
        next_port = int(run.state.get("next_port", 1))
        for _ in range(burst_size):
            self._tcp_probe(run, run.target_ip, next_port, timeout_seconds=0.03)
            self._inc_metric(run, "ports_scanned", 1)
            next_port += 1
            if next_port > 1024:
                next_port = 1
        run.state["next_port"] = next_port

    def _run_auth_failure_burst(self, run: SimulationRun, burst_size: int, rng: random.Random) -> None:
        profile = self.PROFILE_DEFINITIONS[run.profile_id]
        payload = b"USER lab_test\r\nPASS invalid\r\n"

        for idx in range(burst_size):
            if idx % 6 == 0:
                port = rng.randint(20000, 45000)
            else:
                port = profile.target_ports[idx % len(profile.target_ports)]
            self._inc_metric(run, "auth_like_attempts", 1)
            self._tcp_probe(
                run,
                run.target_ip,
                port,
                timeout_seconds=0.08,
                payload=payload,
            )

    def _run_dns_query_burst(self, run: SimulationRun, burst_size: int, rng: random.Random) -> None:
        profile = self.PROFILE_DEFINITIONS[run.profile_id]
        for idx in range(burst_size):
            label = f"node{rng.randint(1000, 9999)}.lab.local"
            payload = self._create_dns_query(label, rng)
            port = profile.target_ports[idx % len(profile.target_ports)]
            self._inc_metric(run, "dns_queries_sent", 1)
            self._udp_send(run, run.target_ip, port, payload)

    @staticmethod
    def _create_dns_query(domain: str, rng: random.Random) -> bytes:
        """Create minimal synthetic DNS A-query payload."""

        query_id = rng.randint(0, 65535)
        flags = 0x0100
        qdcount = 1
        ancount = 0
        nscount = 0
        arcount = 0

        header = struct.pack("!HHHHHH", query_id, flags, qdcount, ancount, nscount, arcount)

        question = b""
        for part in domain.split("."):
            encoded = part.encode("ascii", errors="ignore")[:63]
            question += bytes([len(encoded)]) + encoded
        question += b"\x00"
        question += struct.pack("!HH", 1, 1)

        return header + question

    def _cleanup_run(self, run: SimulationRun) -> None:
        """Close all sockets, finalize summary, and move run to completed history."""

        with run.lock:
            # Close stage-managed slow sockets first.
            slow_sockets = list(run.state.get("slow_sockets", []))
            run.state["slow_sockets"] = []

        for sock in slow_sockets:
            self._close_socket(run, sock)

        # Close any remaining tracked sockets.
        with run.lock:
            open_sockets = list(run.open_sockets)
        for sock in open_sockets:
            self._close_socket(run, sock)

        run.stage_events.append(
            {
                "event": "run_end",
                "stage": run.current_stage,
                "timestamp": time.time(),
                "status": run.status,
            }
        )

        summary = self._build_summary(run)

        with self._lock:
            self._active_runs.pop(run.attack_id, None)
            self._completed_runs.append(summary)
            if len(self._completed_runs) > self.MAX_HISTORY_ITEMS:
                self._completed_runs = self._completed_runs[-self.MAX_HISTORY_ITEMS :]

        logger.warning(
            "[SIM END] id=%s profile=%s status=%s connections=%s failures=%s avg_latency_ms=%.2f",
            run.attack_id,
            run.profile_id,
            run.status,
            int(summary["metrics"].get("connection_attempts", 0)),
            int(summary["metrics"].get("connection_failures", 0)),
            float(summary["metrics"].get("avg_latency_ms", 0.0)),
        )

    def _build_summary(self, run: SimulationRun) -> dict[str, Any]:
        with run.lock:
            metrics = dict(run.metrics)
            stage_events = list(run.stage_events)
            burst_sizes = list(run.state.get("burst_sizes", []))

        latency_samples = int(metrics.get("latency_samples", 0))
        latency_total = float(metrics.get("latency_total_ms", 0.0))
        avg_latency = (latency_total / latency_samples) if latency_samples else 0.0

        metrics["avg_latency_ms"] = round(avg_latency, 3)
        metrics["connection_failure_rate"] = (
            round(
                float(metrics.get("connection_failures", 0))
                / max(1, int(metrics.get("connection_attempts", 0))),
                4,
            )
        )
        metrics["avg_burst_size"] = (
            round(sum(burst_sizes) / len(burst_sizes), 2) if burst_sizes else 0.0
        )
        metrics["max_burst_size"] = max(burst_sizes) if burst_sizes else 0

        ended_at = run.ended_at or time.time()

        return {
            "status": run.status,
            "attack_id": run.attack_id,
            "scenario": run.profile_id,
            "scenario_name": run.profile_name,
            "target": run.target_ip,
            "intensity": run.intensity,
            "dry_run": run.dry_run,
            "seed": run.seed,
            "requested_duration": run.requested_duration_seconds,
            "duration_seconds": run.duration_seconds,
            "started_at": run.started_at,
            "ended_at": ended_at,
            "runtime_seconds": round(max(0.0, ended_at - run.started_at), 3),
            "final_stage": run.current_stage,
            "stage_events": stage_events,
            "metrics": metrics,
            "errors": list(run.errors),
            "lab_only": True,
            "safety_notice": self.LAB_ONLY_WARNING,
        }

    def _active_run_payload(self, run: SimulationRun) -> dict[str, Any]:
        with run.lock:
            metrics = dict(run.metrics)

        now = time.time()
        remaining = max(0.0, run.end_at - now)
        latency_samples = int(metrics.get("latency_samples", 0))
        latency_total = float(metrics.get("latency_total_ms", 0.0))
        avg_latency = (latency_total / latency_samples) if latency_samples else 0.0

        return {
            "status": run.status,
            "attack_id": run.attack_id,
            "scenario": run.profile_id,
            "scenario_name": run.profile_name,
            "target": run.target_ip,
            "intensity": run.intensity,
            "dry_run": run.dry_run,
            "current_stage": run.current_stage,
            "started_at": run.started_at,
            "remaining_seconds": round(remaining, 2),
            "duration_seconds": run.duration_seconds,
            "active_threads": 1 if run.thread and run.thread.is_alive() else 0,
            "metrics": {
                "connection_attempts": int(metrics.get("connection_attempts", 0)),
                "connection_failures": int(metrics.get("connection_failures", 0)),
                "udp_packets_sent": int(metrics.get("udp_packets_sent", 0)),
                "http_requests_sent": int(metrics.get("http_requests_sent", 0)),
                "dns_queries_sent": int(metrics.get("dns_queries_sent", 0)),
                "burst_cycles": int(metrics.get("burst_cycles", 0)),
                "avg_latency_ms": round(avg_latency, 3),
            },
            "safety": {
                "target_is_safe": self.is_safe_target(run.target_ip),
                "max_parallel_runs": self.MAX_PARALLEL_ATTACKS,
                "lab_only": True,
            },
            "safety_notice": self.LAB_ONLY_WARNING,
        }

    def _build_stages(self, total_duration: int) -> list[StageSpec]:
        """Build deterministic warm-up -> escalation -> peak -> cooldown timeline."""

        planned: list[StageSpec] = []
        remaining = int(total_duration)

        for idx, (name, ratio, burst_mul, pause_mul) in enumerate(self.STAGE_TEMPLATE):
            if idx == len(self.STAGE_TEMPLATE) - 1:
                seconds = max(1, remaining)
            else:
                seconds = max(1, int(total_duration * ratio))
                remaining -= seconds
            planned.append(
                StageSpec(
                    name=name,
                    duration_seconds=seconds,
                    burst_multiplier=burst_mul,
                    pause_multiplier=pause_mul,
                )
            )

        # Fix rounding drift so total stage duration equals requested duration.
        stage_total = sum(stage.duration_seconds for stage in planned)
        drift = total_duration - stage_total
        if drift != 0:
            planned[-1].duration_seconds = max(1, planned[-1].duration_seconds + drift)

        return planned


# Singleton
_simulator: AttackSimulator | None = None



def get_attack_simulator() -> AttackSimulator:
    """Get or create the global simulator instance."""

    global _simulator
    if _simulator is None:
        _simulator = AttackSimulator()
    return _simulator
