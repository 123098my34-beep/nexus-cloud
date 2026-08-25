"""
Nexus Platform - Resilience Mesh Subsystem
Circuit Breakers, Full-Jitter Exponential Retries, and Dead-Letter Queue (DLQ).

Guarantees:
1. Circuit Breaker State Machine: CLOSED (normal), OPEN (fast-fail fallback), HALF_OPEN (trial recovery).
2. Full-Jitter Exponential Backoff: Eliminates thundering herd retry storms against third-party or DB outages.
3. Dead-Letter Queue (DLQ): Captures unrecoverable failures with diagnostics and deterministic 1-click replay.
"""

import time
import random
import uuid
import datetime
import traceback
import threading
from typing import Dict, List, Optional, Callable, TypeVar, Any, Tuple
from dataclasses import dataclass, field
from enum import Enum

T = TypeVar("T")


class CircuitState(Enum):
    CLOSED = "CLOSED"       # Healthy, traffic flows normally
    OPEN = "OPEN"           # Tripped/Failing, fast-fails immediately with fallback
    HALF_OPEN = "HALF_OPEN" # Probing recovery with limited canary traffic


class ReplayStatus(Enum):
    PENDING = "PENDING"
    REPLAYED_SUCCESS = "REPLAYED_SUCCESS"
    REPLAYED_FAILED = "REPLAYED_FAILED"


class CircuitBreakerOpenError(Exception):
    """Raised when an operation is attempted on an OPEN circuit without a fallback."""
    pass


class MaxRetriesExceededError(Exception):
    """Raised when an operation exceeds maximum retry attempts."""
    pass


@dataclass
class CircuitMetrics:
    total_calls: int = 0
    successful_calls: int = 0
    failed_calls: int = 0
    rejected_calls: int = 0
    consecutive_failures: int = 0
    consecutive_successes: int = 0
    last_state_change: float = field(default_factory=time.time)


class CircuitBreaker:
    """
    Thread-safe implementation of the Circuit Breaker pattern.
    """

    def __init__(
        self,
        name: str,
        failure_threshold: int = 5,
        recovery_cooldown_seconds: float = 5.0,
        half_open_success_threshold: int = 2,
        on_state_change: Optional[Callable[[str, CircuitState, CircuitState], None]] = None
    ):
        self.name = name
        self.failure_threshold = failure_threshold
        self.recovery_cooldown_seconds = recovery_cooldown_seconds
        self.half_open_success_threshold = half_open_success_threshold
        self.on_state_change = on_state_change

        self._lock = threading.RLock()
        self._state = CircuitState.CLOSED
        self.metrics = CircuitMetrics()
        self._last_failure_time: float = 0.0

    @property
    def state(self) -> CircuitState:
        with self._lock:
            # Check if cooldown has elapsed while in OPEN state
            if self._state == CircuitState.OPEN:
                if (time.time() - self._last_failure_time) >= self.recovery_cooldown_seconds:
                    self._transition_to(CircuitState.HALF_OPEN)
            return self._state

    def _transition_to(self, new_state: CircuitState):
        old_state = self._state
        if old_state != new_state:
            self._state = new_state
            self.metrics.last_state_change = time.time()
            if new_state == CircuitState.HALF_OPEN:
                self.metrics.consecutive_successes = 0
            elif new_state == CircuitState.CLOSED:
                self.metrics.consecutive_failures = 0
                self.metrics.consecutive_successes = 0

            if self.on_state_change:
                try:
                    self.on_state_change(self.name, old_state, new_state)
                except Exception:
                    pass

    def call(self, fn: Callable[..., T], *args, fallback: Optional[Callable[..., T]] = None, **kwargs) -> T:
        """
        Executes fn protected by the circuit breaker.
        """
        with self._lock:
            current_state = self.state
            self.metrics.total_calls += 1

            if current_state == CircuitState.OPEN:
                self.metrics.rejected_calls += 1
                if fallback:
                    return fallback(*args, **kwargs)
                raise CircuitBreakerOpenError(f"Circuit Breaker '{self.name}' is OPEN. Fast-failing execution.")

        # Execute target function
        try:
            result = fn(*args, **kwargs)
            self._on_success()
            return result
        except Exception as e:
            self._on_failure()
            if fallback:
                return fallback(*args, **kwargs)
            raise e

    def _on_success(self):
        with self._lock:
            self.metrics.successful_calls += 1
            self.metrics.consecutive_failures = 0

            if self._state == CircuitState.HALF_OPEN:
                self.metrics.consecutive_successes += 1
                if self.metrics.consecutive_successes >= self.half_open_success_threshold:
                    self._transition_to(CircuitState.CLOSED)

    def _on_failure(self):
        with self._lock:
            self.metrics.failed_calls += 1
            self.metrics.consecutive_failures += 1
            self.metrics.consecutive_successes = 0
            self._last_failure_time = time.time()

            if self._state in (CircuitState.CLOSED, CircuitState.HALF_OPEN):
                if self.metrics.consecutive_failures >= self.failure_threshold or self._state == CircuitState.HALF_OPEN:
                    self._transition_to(CircuitState.OPEN)

    def force_state(self, state: CircuitState):
        """Allows test setups to force circuit state."""
        with self._lock:
            self._transition_to(state)


class RetryExecutor:
    """
    Executes callable tasks with full-jitter exponential backoff.
    """

    @staticmethod
    def calculate_jitter_backoff(
        attempt: int,
        base_delay_ms: float = 50.0,
        max_delay_ms: float = 2000.0
    ) -> float:
        """
        Full Jitter Formula: UniformRandom(0, min(max_delay, base_delay * 2^attempt)).
        """
        exp_delay = min(max_delay_ms, base_delay_ms * (2 ** attempt))
        # Random sleep between 0 and exp_delay in seconds
        return random.uniform(0, exp_delay) / 1000.0

    @classmethod
    def execute_with_retry(
        cls,
        fn: Callable[..., T],
        *args,
        max_attempts: int = 3,
        base_delay_ms: float = 10.0,
        max_delay_ms: float = 200.0,
        retryable_exceptions: Tuple[type, ...] = (Exception,),
        **kwargs
    ) -> T:
        """
        Executes fn up to max_attempts with randomized full-jitter backoff delays.
        """
        last_exception = None
        for attempt in range(max_attempts):
            try:
                return fn(*args, **kwargs)
            except retryable_exceptions as e:
                last_exception = e
                if attempt < max_attempts - 1:
                    sleep_sec = cls.calculate_jitter_backoff(attempt, base_delay_ms, max_delay_ms)
                    time.sleep(sleep_sec)
                else:
                    break

        raise MaxRetriesExceededError(f"Operation failed after {max_attempts} attempts: {last_exception}") from last_exception


@dataclass
class DeadLetterMessage:
    id: str
    tenant_id: str
    source_service: str
    operation_name: str
    payload: Dict[str, Any]
    error_type: str
    error_message: str
    stack_trace: str
    attempt_count: int
    created_at: str
    replay_status: ReplayStatus = ReplayStatus.PENDING
    replayed_at: Optional[str] = None
    replay_error: Optional[str] = None


class DeadLetterQueue:
    """
    Thread-safe Dead-Letter Queue storing poisoned/failed tasks for auditing and deterministic 1-click replay.
    """

    def __init__(self):
        self._lock = threading.RLock()
        self.messages: Dict[str, DeadLetterMessage] = {}

    def capture_failure(
        self,
        tenant_id: str,
        source_service: str,
        operation_name: str,
        payload: Dict[str, Any],
        exception: Exception,
        attempt_count: int
    ) -> DeadLetterMessage:
        """Stores a dead-letter message with stack trace and metadata."""
        msg_id = str(uuid.uuid4())
        dlq_msg = DeadLetterMessage(
            id=msg_id,
            tenant_id=tenant_id,
            source_service=source_service,
            operation_name=operation_name,
            payload=payload,
            error_type=type(exception).__name__,
            error_message=str(exception),
            stack_trace=traceback.format_exc(),
            attempt_count=attempt_count,
            created_at=datetime.datetime.now(datetime.timezone.utc).isoformat()
        )
        with self._lock:
            self.messages[msg_id] = dlq_msg
        return dlq_msg

    def list_messages(self, tenant_id: Optional[str] = None) -> List[DeadLetterMessage]:
        with self._lock:
            if tenant_id:
                return [m for m in self.messages.values() if m.tenant_id == tenant_id]
            return list(self.messages.values())

    def replay_message(self, message_id: str, handler_fn: Callable[[Dict[str, Any]], bool]) -> bool:
        """Attempts to reprocess a dead letter message using the target handler."""
        with self._lock:
            msg = self.messages.get(message_id)
            if not msg:
                raise ValueError(f"Dead letter message {message_id} not found")

            now = datetime.datetime.now(datetime.timezone.utc).isoformat()
            try:
                success = handler_fn(msg.payload)
                if success:
                    msg.replay_status = ReplayStatus.REPLAYED_SUCCESS
                    msg.replayed_at = now
                    msg.replay_error = None
                    return True
                else:
                    msg.replay_status = ReplayStatus.REPLAYED_FAILED
                    msg.replayed_at = now
                    msg.replay_error = "Handler returned False on replay"
                    return False
            except Exception as e:
                msg.replay_status = ReplayStatus.REPLAYED_FAILED
                msg.replayed_at = now
                msg.replay_error = str(e)
                return False
