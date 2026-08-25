"""
Nexus Engine: Autonomous Spend Shield & Panic Button Engine
Protects tenants from DDoS attacks, viral traffic billing spikes, and bot scrapers.
Automatically shifts to edge caching during 5x traffic surges and provides a 1-click
emergency Panic Button for read-only database lockdown.
"""

from __future__ import annotations

import collections
import enum
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple


class ShieldMode(str, enum.Enum):
    NORMAL = "NORMAL"
    AUTO_MITIGATION = "AUTO_MITIGATION"
    PANIC_READ_ONLY = "PANIC_READ_ONLY"


class DatabaseLockedReadOnlyError(Exception):
    """Raised when a mutation is attempted while tenant is in PANIC_READ_ONLY mode."""
    pass


@dataclass
class AnomalyEvent:
    timestamp: float
    reason: str
    traffic_rate_rps: float
    baseline_rate_rps: float
    ip_address: Optional[str] = None
    path: Optional[str] = None


@dataclass
class TenantShieldState:
    tenant_id: str
    mode: ShieldMode = ShieldMode.NORMAL
    baseline_rps: float = 10.0
    surge_multiplier_threshold: float = 5.0
    panic_activated_at: Optional[float] = None
    panic_reason: Optional[str] = None
    total_requests_protected: int = 0
    total_cache_hits_served: int = 0
    estimated_dollars_saved: float = 0.0
    known_bot_ips: Set[str] = field(default_factory=set)


class TrafficAnomalyDetector:
    """Sliding-window request rate analyzer and scraper anomaly detector."""

    def __init__(self, window_seconds: float = 10.0, min_samples_for_baseline: int = 20):
        self.window_seconds = window_seconds
        self.min_samples_for_baseline = min_samples_for_baseline
        self._requests: collections.deque[float] = collections.deque()
        self._ip_counts: Dict[str, int] = collections.defaultdict(int)
        self._baseline_rps: float = 10.0
        self._lock = threading.RLock()

    def record_request(self, timestamp: float, ip_address: Optional[str] = None) -> None:
        with self._lock:
            self._requests.append(timestamp)
            if ip_address:
                self._ip_counts[ip_address] += 1
            self._prune(timestamp)

    def _prune(self, current_time: float) -> None:
        cutoff = current_time - self.window_seconds
        while self._requests and self._requests[0] < cutoff:
            self._requests.popleft()

    def get_current_rps(self, current_time: Optional[float] = None) -> float:
        with self._lock:
            now = current_time or time.time()
            self._prune(now)
            if not self._requests:
                return 0.0
            return len(self._requests) / self.window_seconds

    def update_baseline(self, rps: float) -> None:
        with self._lock:
            # Exponential moving average
            self._baseline_rps = (0.8 * self._baseline_rps) + (0.2 * max(1.0, rps))

    def detect_surge_or_anomaly(self, current_time: Optional[float] = None, surge_threshold: float = 5.0) -> Tuple[bool, str, float]:
        with self._lock:
            now = current_time or time.time()
            current_rps = self.get_current_rps(now)

            if len(self._requests) >= self.min_samples_for_baseline:
                if current_rps >= (self._baseline_rps * surge_threshold):
                    return True, f"Traffic surge detected: {current_rps:.1f} RPS is {current_rps/self._baseline_rps:.1f}x baseline ({self._baseline_rps:.1f} RPS)", current_rps

            # Detect single IP aggressive scraper (>60% of window traffic)
            if self._requests and len(self._requests) > 30:
                for ip, count in self._ip_counts.items():
                    if count / len(self._requests) > 0.60:
                        return True, f"Aggressive scraper detected from IP {ip} ({count} reqs in {self.window_seconds}s)", current_rps

            return False, "Normal traffic", current_rps


class SpendShieldManager:
    """
    Central Autonomous Spend Shield and Panic Button controller.
    Protects tenants from runaway compute and bandwidth overages.
    """

    def __init__(self, default_surge_threshold: float = 5.0, cost_per_compute_invocation_usd: float = 0.00005):
        self.default_surge_threshold = default_surge_threshold
        self.cost_per_compute_invocation_usd = cost_per_compute_invocation_usd
        self._tenants: Dict[str, TenantShieldState] = {}
        self._detectors: Dict[str, TrafficAnomalyDetector] = {}
        self._anomaly_history: Dict[str, List[AnomalyEvent]] = collections.defaultdict(list)
        self._cached_edge_responses: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.RLock()

    def _get_or_create_tenant(self, tenant_id: str) -> Tuple[TenantShieldState, TrafficAnomalyDetector]:
        if tenant_id not in self._tenants:
            self._tenants[tenant_id] = TenantShieldState(tenant_id=tenant_id, surge_multiplier_threshold=self.default_surge_threshold)
            self._detectors[tenant_id] = TrafficAnomalyDetector()
        return self._tenants[tenant_id], self._detectors[tenant_id]

    def set_baseline_rps(self, tenant_id: str, baseline_rps: float) -> None:
        with self._lock:
            state, detector = self._get_or_create_tenant(tenant_id)
            state.baseline_rps = baseline_rps
            detector.update_baseline(baseline_rps)

    def cache_edge_response(self, path: str, response_body: Any, headers: Optional[Dict[str, str]] = None) -> None:
        """Stores pre-rendered static edge response for emergency fallback."""
        with self._lock:
            self._cached_edge_responses[path] = {
                "body": response_body,
                "headers": headers or {"Content-Type": "application/json", "X-Nexus-Shield": "EDGE_CACHE"},
                "cached_at": time.time()
            }

    def record_request(
        self,
        tenant_id: str,
        path: str = "/",
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        current_time: Optional[float] = None
    ) -> Dict[str, Any]:
        """
        Processes an incoming request. Evaluates rate metrics, checks for anomalies,
        and determines whether to serve from edge cache or execute live compute.
        """
        now = current_time or time.time()
        with self._lock:
            state, detector = self._get_or_create_tenant(tenant_id)
            detector.record_request(now, ip_address=ip_address)
            state.total_requests_protected += 1

            # 1. Check if Panic Button is engaged
            if state.mode == ShieldMode.PANIC_READ_ONLY:
                state.total_cache_hits_served += 1
                state.estimated_dollars_saved += self.cost_per_compute_invocation_usd
                return {
                    "mode": ShieldMode.PANIC_READ_ONLY,
                    "serve_cached_edge": True,
                    "reason": state.panic_reason or "Panic Button Activated",
                    "estimated_savings_usd": state.estimated_dollars_saved
                }

            # 2. Check for Autonomous Surge Anomaly
            is_anomaly, reason, current_rps = detector.detect_surge_or_anomaly(
                current_time=now,
                surge_threshold=state.surge_multiplier_threshold
            )

            if is_anomaly:
                if state.mode != ShieldMode.AUTO_MITIGATION:
                    state.mode = ShieldMode.AUTO_MITIGATION
                    self._anomaly_history[tenant_id].append(AnomalyEvent(
                        timestamp=now,
                        reason=reason,
                        traffic_rate_rps=current_rps,
                        baseline_rate_rps=state.baseline_rps,
                        ip_address=ip_address,
                        path=path
                    ))

                state.total_cache_hits_served += 1
                state.estimated_dollars_saved += self.cost_per_compute_invocation_usd
                return {
                    "mode": ShieldMode.AUTO_MITIGATION,
                    "serve_cached_edge": True,
                    "reason": reason,
                    "current_rps": current_rps,
                    "estimated_savings_usd": state.estimated_dollars_saved
                }
            else:
                # Return to normal if anomaly has cleared
                if state.mode == ShieldMode.AUTO_MITIGATION and current_rps < (state.baseline_rps * 2.0):
                    state.mode = ShieldMode.NORMAL

                return {
                    "mode": state.mode,
                    "serve_cached_edge": False,
                    "current_rps": current_rps,
                    "estimated_savings_usd": state.estimated_dollars_saved
                }

    def verify_database_write_permission(self, tenant_id: str) -> None:
        """Enforces that write operations are rejected with 423 Locked when Panic Button is active."""
        with self._lock:
            state, _ = self._get_or_create_tenant(tenant_id)
            if state.mode == ShieldMode.PANIC_READ_ONLY:
                raise DatabaseLockedReadOnlyError(
                    f"Tenant '{tenant_id}' is locked in emergency READ_ONLY mode by Spend Shield Panic Button. "
                    f"Reason: {state.panic_reason}. Mutations are rejected to protect database state."
                )

    def activate_panic_button(self, tenant_id: str, reason: str = "Emergency cost and traffic lockdown") -> Dict[str, Any]:
        """Engages the 1-Click Panic Button immediately locking DB to READ_ONLY and shielding compute."""
        with self._lock:
            state, _ = self._get_or_create_tenant(tenant_id)
            state.mode = ShieldMode.PANIC_READ_ONLY
            state.panic_activated_at = time.time()
            state.panic_reason = reason
            return {
                "tenant_id": tenant_id,
                "status": "LOCKED_READ_ONLY",
                "mode": ShieldMode.PANIC_READ_ONLY.value,
                "activated_at": state.panic_activated_at,
                "reason": reason
            }

    def deactivate_panic_button(self, tenant_id: str) -> Dict[str, Any]:
        """Restores normal live read/write database and compute operations."""
        with self._lock:
            state, _ = self._get_or_create_tenant(tenant_id)
            state.mode = ShieldMode.NORMAL
            state.panic_activated_at = None
            state.panic_reason = None
            return {
                "tenant_id": tenant_id,
                "status": "NORMAL",
                "mode": ShieldMode.NORMAL.value
            }

    def get_shield_status(self, tenant_id: str) -> Dict[str, Any]:
        with self._lock:
            state, detector = self._get_or_create_tenant(tenant_id)
            return {
                "tenant_id": tenant_id,
                "mode": state.mode.value,
                "baseline_rps": state.baseline_rps,
                "current_rps": detector.get_current_rps(),
                "total_requests_protected": state.total_requests_protected,
                "total_cache_hits_served": state.total_cache_hits_served,
                "estimated_dollars_saved_usd": round(state.estimated_dollars_saved, 4),
                "anomalies_recorded": len(self._anomaly_history.get(tenant_id, [])),
                "is_panic_locked": (state.mode == ShieldMode.PANIC_READ_ONLY)
            }
