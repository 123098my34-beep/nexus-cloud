"""
Nexus Engine: OpenTelemetry-Compatible Distributed Tracing & Observability Pipeline
Collects structured span events, tracks SLIs/SLOs, monitors error budgets,
and computes multi-window burn-rate alerts.
"""

from __future__ import annotations

import collections
import enum
import math
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple


class SpanStatus(str, enum.Enum):
    OK = "OK"
    ERROR = "ERROR"
    UNSET = "UNSET"


class SLIMetricType(str, enum.Enum):
    AVAILABILITY = "AVAILABILITY"
    LATENCY = "LATENCY"
    CORRECTNESS = "CORRECTNESS"


class SLOAlertLevel(str, enum.Enum):
    HEALTHY = "HEALTHY"
    ELEVATED = "ELEVATED"
    WARNING_BURN = "WARNING_BURN"
    CRITICAL_BURN = "CRITICAL_BURN"


@dataclass
class TraceSpan:
    name: str
    trace_id: str = field(default_factory=lambda: secrets.token_hex(16))
    span_id: str = field(default_factory=lambda: secrets.token_hex(8))
    parent_id: Optional[str] = None
    start_time: float = field(default_factory=time.time)
    end_time: Optional[float] = None
    duration_ms: float = 0.0
    status: SpanStatus = SpanStatus.UNSET
    attributes: Dict[str, Any] = field(default_factory=dict)
    events: List[Dict[str, Any]] = field(default_factory=list)
    error_message: Optional[str] = None

    def end(self, status: SpanStatus = SpanStatus.OK, error: Optional[str] = None) -> None:
        self.end_time = time.time()
        self.duration_ms = max(0.0, (self.end_time - self.start_time) * 1000.0)
        self.status = status
        if error:
            self.error_message = error
            self.status = SpanStatus.ERROR

    def add_event(self, name: str, attributes: Optional[Dict[str, Any]] = None) -> None:
        self.events.append({
            "name": name,
            "timestamp": time.time(),
            "attributes": attributes or {}
        })

    def to_dict(self) -> Dict[str, Any]:
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "parent_id": self.parent_id,
            "name": self.name,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "duration_ms": round(self.duration_ms, 3),
            "status": self.status.value,
            "attributes": self.attributes,
            "events": self.events,
            "error_message": self.error_message,
        }


class SpanContextManager:
    """Context manager for tracing blocks of code synchronously or asynchronously."""

    def __init__(
        self,
        tracer: Tracer,
        name: str,
        attributes: Optional[Dict[str, Any]] = None,
        parent_span: Optional[TraceSpan] = None,
    ) -> None:
        self.tracer = tracer
        self.span = TraceSpan(
            name=name,
            trace_id=parent_span.trace_id if parent_span else secrets.token_hex(16),
            parent_id=parent_span.span_id if parent_span else None,
            attributes=attributes or {},
        )

    def __enter__(self) -> TraceSpan:
        return self.span

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        if exc_type is not None:
            self.span.end(status=SpanStatus.ERROR, error=str(exc_val))
        else:
            if self.span.status == SpanStatus.UNSET:
                self.span.end(status=SpanStatus.OK)
        self.tracer.record_span(self.span)


class Tracer:
    """Distributed tracing manager supporting nested span hierarchies."""

    def __init__(self, service_name: str = "nexus-engine") -> None:
        self.service_name = service_name
        self._lock = threading.RLock()
        self._spans: List[TraceSpan] = []

    def start_span(
        self,
        name: str,
        attributes: Optional[Dict[str, Any]] = None,
        parent_span: Optional[TraceSpan] = None,
    ) -> SpanContextManager:
        attrs = {"service.name": self.service_name, **(attributes or {})}
        return SpanContextManager(self, name, attrs, parent_span)

    def record_span(self, span: TraceSpan) -> None:
        with self._lock:
            self._spans.append(span)

    def get_spans(self) -> List[TraceSpan]:
        with self._lock:
            return list(self._spans)

    def get_trace_tree(self, trace_id: str) -> List[TraceSpan]:
        with self._lock:
            return [s for s in self._spans if s.trace_id == trace_id]

    def clear(self) -> None:
        with self._lock:
            self._spans.clear()


@dataclass
class SLOTarget:
    name: str
    metric_type: SLIMetricType
    target_percent: float = 99.9  # e.g. 99.9% target
    latency_threshold_ms: float = 50.0  # For LATENCY metric
    window_seconds: float = 3600.0  # 1 hour window default


@dataclass
class SLOResult:
    slo_name: str
    metric_type: SLIMetricType
    target_percent: float
    actual_percent: float
    total_events: int
    good_events: int
    bad_events: int
    error_budget_remaining_percent: float
    burn_rate: float
    alert_level: SLOAlertLevel
    is_sli_met: bool


class TelemetryPipeline:
    """
    Observability pipeline aggregating spans, metrics, and error budget tracking.
    """

    def __init__(self, buffer_size: int = 10000) -> None:
        self._lock = threading.RLock()
        self.tracer = Tracer()
        self._span_buffer: collections.deque[TraceSpan] = collections.deque(maxlen=buffer_size)
        self._slos: Dict[str, SLOTarget] = {}

    def register_slo(self, slo: SLOTarget) -> None:
        with self._lock:
            self._slos[slo.name] = slo

    def ingest_span(self, span: TraceSpan) -> None:
        with self._lock:
            self.tracer.record_span(span)
            self._span_buffer.append(span)

    def calculate_percentiles(self, filter_name: Optional[str] = None) -> Dict[str, float]:
        """Calculates latency percentiles (p50, p90, p95, p99, avg, max)."""
        with self._lock:
            spans = [s for s in self._span_buffer if filter_name is None or s.name == filter_name]
            if not spans:
                return {"p50": 0.0, "p90": 0.0, "p95": 0.0, "p99": 0.0, "avg": 0.0, "max": 0.0}

            durations = sorted(s.duration_ms for s in spans)
            n = len(durations)

            def get_pct(p: float) -> float:
                idx = min(n - 1, max(0, int(math.ceil(p * n)) - 1))
                return durations[idx]

            return {
                "p50": round(get_pct(0.50), 2),
                "p90": round(get_pct(0.90), 2),
                "p95": round(get_pct(0.95), 2),
                "p99": round(get_pct(0.99), 2),
                "avg": round(sum(durations) / n, 2),
                "max": round(durations[-1], 2),
                "count": n,
            }

    def evaluate_slo(self, slo_name: str, now: Optional[float] = None) -> SLOResult:
        """
        Evaluates an SLO target across the configured time window.
        Calculates:
        - Actual SLI percentage
        - Remaining Error Budget: (1 - actual_error_rate / allowable_error_rate) * 100%
        - Multi-Window Burn Rate: (actual_error_rate / allowable_error_rate)
        """
        with self._lock:
            slo = self._slos.get(slo_name)
            if not slo:
                raise KeyError(f"SLO '{slo_name}' not registered.")

            current_time = now if now is not None else time.time()
            window_start = current_time - slo.window_seconds

            # Filter spans within window
            window_spans = [
                s for s in self._span_buffer
                if s.end_time is not None and s.end_time >= window_start
            ]

            total_events = len(window_spans)
            if total_events == 0:
                return SLOResult(
                    slo_name=slo.name,
                    metric_type=slo.metric_type,
                    target_percent=slo.target_percent,
                    actual_percent=100.0,
                    total_events=0,
                    good_events=0,
                    bad_events=0,
                    error_budget_remaining_percent=100.0,
                    burn_rate=0.0,
                    alert_level=SLOAlertLevel.HEALTHY,
                    is_sli_met=True,
                )

            # Evaluate Good vs Bad Events based on Metric Type
            if slo.metric_type == SLIMetricType.AVAILABILITY:
                good_events = sum(1 for s in window_spans if s.status == SpanStatus.OK)
            elif slo.metric_type == SLIMetricType.LATENCY:
                good_events = sum(
                    1 for s in window_spans
                    if s.status == SpanStatus.OK and s.duration_ms <= slo.latency_threshold_ms
                )
            else:  # CORRECTNESS
                good_events = sum(
                    1 for s in window_spans
                    if s.status == SpanStatus.OK and s.attributes.get("invariants_passed", True)
                )

            bad_events = total_events - good_events
            actual_percent = (good_events / total_events) * 100.0
            actual_error_rate = bad_events / total_events

            allowable_error_rate = max(0.0001, (100.0 - slo.target_percent) / 100.0)

            # Burn Rate Calculation: actual_error_rate / allowable_error_rate
            burn_rate = actual_error_rate / allowable_error_rate

            # Error Budget Remaining: max(0%, (1 - burn_rate) * 100%)
            budget_remaining = max(0.0, (1.0 - (actual_error_rate / allowable_error_rate)) * 100.0)

            # Multi-window Alert Thresholds (Google SRE standard)
            if burn_rate >= 14.4:
                alert_level = SLOAlertLevel.CRITICAL_BURN
            elif burn_rate >= 6.0:
                alert_level = SLOAlertLevel.WARNING_BURN
            elif burn_rate >= 1.0:
                alert_level = SLOAlertLevel.ELEVATED
            else:
                alert_level = SLOAlertLevel.HEALTHY

            return SLOResult(
                slo_name=slo.name,
                metric_type=slo.metric_type,
                target_percent=slo.target_percent,
                actual_percent=round(actual_percent, 3),
                total_events=total_events,
                good_events=good_events,
                bad_events=bad_events,
                error_budget_remaining_percent=round(budget_remaining, 2),
                burn_rate=round(burn_rate, 2),
                alert_level=alert_level,
                is_sli_met=actual_percent >= slo.target_percent,
            )
