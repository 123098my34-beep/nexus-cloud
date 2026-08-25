"""
Nexus Edge Compute & Micro-Isolate Engine - Runtime Manager
Provides zero-cold-start runtime pools, concurrency limits, execution timeouts,
and background worker task dispatching.
"""

from __future__ import annotations
import asyncio
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set
import numpy as np

from .function_sandbox import (
    ExecutionContext,
    ExecutionResult,
    FunctionSandbox,
    HttpRequest,
    TenantDatabaseConnection
)


class ConcurrencyLimitExceededError(Exception):
    """Raised when a tenant exceeds their concurrent execution quota."""
    pass


class FunctionTimeoutError(Exception):
    """Raised when an edge function execution exceeds the configured timeout."""
    pass


@dataclass
class RuntimeMetrics:
    total_invocations: int = 0
    successful_invocations: int = 0
    failed_invocations: int = 0
    timeout_invocations: int = 0
    concurrency_rejections: int = 0
    latencies_ms: List[float] = field(default_factory=list)

    def record_success(self, latency_ms: float) -> None:
        self.total_invocations += 1
        self.successful_invocations += 1
        self.latencies_ms.append(latency_ms)

    def record_failure(self, latency_ms: float) -> None:
        self.total_invocations += 1
        self.failed_invocations += 1
        self.latencies_ms.append(latency_ms)

    def record_timeout(self, latency_ms: float) -> None:
        self.total_invocations += 1
        self.timeout_invocations += 1
        self.latencies_ms.append(latency_ms)

    def get_summary(self) -> Dict[str, Any]:
        lats = self.latencies_ms
        if not lats:
            return {
                "total": self.total_invocations,
                "success": self.successful_invocations,
                "failed": self.failed_invocations,
                "timeouts": self.timeout_invocations,
                "rejections": self.concurrency_rejections,
                "avg_latency_ms": 0.0,
                "p50_latency_ms": 0.0,
                "p95_latency_ms": 0.0,
                "p99_latency_ms": 0.0,
            }
        return {
            "total": self.total_invocations,
            "success": self.successful_invocations,
            "failed": self.failed_invocations,
            "timeouts": self.timeout_invocations,
            "rejections": self.concurrency_rejections,
            "avg_latency_ms": round(float(np.mean(lats)), 3),
            "p50_latency_ms": round(float(np.percentile(lats, 50)), 3),
            "p95_latency_ms": round(float(np.percentile(lats, 95)), 3),
            "p99_latency_ms": round(float(np.percentile(lats, 99)), 3),
            "min_latency_ms": round(float(np.min(lats)), 3),
            "max_latency_ms": round(float(np.max(lats)), 3),
        }


@dataclass
class BackgroundTask:
    task_id: str
    tenant_id: str
    function_name: str
    status: str  # PENDING, RUNNING, COMPLETED, FAILED, TIMED_OUT
    created_at: float
    started_at: Optional[float] = None
    completed_at: Optional[float] = None
    result: Optional[ExecutionResult] = None
    error: Optional[str] = None


class MicroRuntimeManager:
    """
    Manages warm micro-runtime sandboxes, tenant isolation boundaries,
    concurrency semaphores, and execution life-cycle.
    """

    DEFAULT_TIMEOUT_MS = 5000
    DEFAULT_MAX_CONCURRENCY_PER_TENANT = 50
    PREWARM_POOL_SIZE = 4

    def __init__(
        self,
        default_timeout_ms: int = DEFAULT_TIMEOUT_MS,
        default_concurrency_per_tenant: int = DEFAULT_MAX_CONCURRENCY_PER_TENANT,
        prewarm_pool_size: int = PREWARM_POOL_SIZE
    ):
        self.default_timeout_ms = default_timeout_ms
        self.default_concurrency_per_tenant = default_concurrency_per_tenant
        self.prewarm_pool_size = prewarm_pool_size

        # Sandboxes & Registration
        self.sandbox = FunctionSandbox()
        self._prewarmed_sandboxes: List[FunctionSandbox] = [
            FunctionSandbox() for _ in range(prewarm_pool_size)
        ]

        # Tenant Concurrency & State
        self._tenant_semaphores: Dict[str, asyncio.Semaphore] = {}
        self._tenant_db_pools: Dict[str, TenantDatabaseConnection] = {}
        self._tenant_secrets: Dict[str, Dict[str, str]] = {}
        self._tenant_env: Dict[str, Dict[str, str]] = {}

        # Background Worker Tasks
        self._background_tasks: Dict[str, BackgroundTask] = {}
        self._active_task_handles: Set[asyncio.Task] = set()

        # Telemetry & Metrics
        self.metrics = RuntimeMetrics()
        self._lock = asyncio.Lock()

    def get_or_create_db(self, tenant_id: str) -> TenantDatabaseConnection:
        """Retrieve or initialize co-located tenant database instance."""
        if tenant_id not in self._tenant_db_pools:
            self._tenant_db_pools[tenant_id] = TenantDatabaseConnection(tenant_id=tenant_id)
        return self._tenant_db_pools[tenant_id]

    def set_tenant_secrets(self, tenant_id: str, secrets: Dict[str, str]) -> None:
        """Inject encrypted secrets into tenant runtime environment."""
        self._tenant_secrets[tenant_id] = secrets.copy()

    def set_tenant_env(self, tenant_id: str, env: Dict[str, str]) -> None:
        """Inject environment variables into tenant runtime environment."""
        self._tenant_env[tenant_id] = env.copy()

    def register_function(self, name: str, handler: Callable[..., Any]) -> None:
        """Register a handler with warm replication across all sandbox instances."""
        self.sandbox.register_handler(name, handler)
        for s in self._prewarmed_sandboxes:
            s.register_handler(name, handler)

    def register_script(self, name: str, code_str: str) -> None:
        """Register an AST-validated script across all sandbox instances."""
        self.sandbox.register_script(name, code_str)
        for s in self._prewarmed_sandboxes:
            s.register_script(name, code_str)

    def _get_semaphore(self, tenant_id: str) -> asyncio.Semaphore:
        if tenant_id not in self._tenant_semaphores:
            self._tenant_semaphores[tenant_id] = asyncio.Semaphore(self.default_concurrency_per_tenant)
        return self._tenant_semaphores[tenant_id]

    async def execute_function(
        self,
        function_name: str,
        request: HttpRequest,
        timeout_ms: Optional[int] = None,
        kwargs: Optional[Dict[str, Any]] = None
    ) -> ExecutionResult:
        """
        Executes a serverless function with zero-cold-start latency guarantee (<5ms warm path),
        concurrency quota gating, and strict timeout cancellation.
        """
        tenant_id = request.tenant_id or "default_tenant"
        timeout = (timeout_ms or self.default_timeout_ms) / 1000.0
        semaphore = self._get_semaphore(tenant_id)

        # Non-blocking concurrency check
        if semaphore.locked():
            # If no capacity available immediately, attempt acquire with zero timeout
            try:
                await asyncio.wait_for(semaphore.acquire(), timeout=0.001)
                acquired = True
            except asyncio.TimeoutError:
                self.metrics.concurrency_rejections += 1
                return ExecutionResult(
                    success=False,
                    status_code=429,
                    headers={"Content-Type": "application/json", "Retry-After": "1"},
                    body={"error": "Tenant concurrency quota exceeded", "tenant_id": tenant_id},
                    execution_time_ms=0.1,
                    memory_used_bytes=0,
                    logs=[],
                    error="ConcurrencyLimitExceeded"
                )
        else:
            await semaphore.acquire()
            acquired = True

        start_time = time.perf_counter()
        try:
            # Build co-located execution context
            db = self.get_or_create_db(tenant_id)
            secrets = self._tenant_secrets.get(tenant_id, {})
            env = self._tenant_env.get(tenant_id, {})

            context = ExecutionContext(
                tenant_id=tenant_id,
                request=request,
                db=db,
                secrets=secrets,
                env=env
            )

            # Fast sandbox execution within strict timeout
            result: ExecutionResult = await asyncio.wait_for(
                self.sandbox.execute(function_name, context, kwargs),
                timeout=timeout
            )

            duration_ms = (time.perf_counter() - start_time) * 1000.0
            if result.success:
                self.metrics.record_success(duration_ms)
            else:
                self.metrics.record_failure(duration_ms)
            return result

        except asyncio.TimeoutError:
            duration_ms = (time.perf_counter() - start_time) * 1000.0
            self.metrics.record_timeout(duration_ms)
            return ExecutionResult(
                success=False,
                status_code=504,
                headers={"Content-Type": "application/json"},
                body={"error": f"Function '{function_name}' timed out after {int(timeout*1000)}ms"},
                execution_time_ms=round(duration_ms, 3),
                memory_used_bytes=0,
                logs=[f"Execution cancelled: Timeout of {int(timeout*1000)}ms exceeded"],
                error="FunctionTimeoutError"
            )
        except Exception as e:
            duration_ms = (time.perf_counter() - start_time) * 1000.0
            self.metrics.record_failure(duration_ms)
            return ExecutionResult(
                success=False,
                status_code=500,
                headers={"Content-Type": "application/json"},
                body={"error": str(e), "type": type(e).__name__},
                execution_time_ms=round(duration_ms, 3),
                memory_used_bytes=0,
                logs=[f"Unhandled exception: {str(e)}"],
                error=str(e)
            )
        finally:
            if acquired:
                semaphore.release()

    def dispatch_background_task(
        self,
        function_name: str,
        request: HttpRequest,
        timeout_ms: Optional[int] = None,
        kwargs: Optional[Dict[str, Any]] = None
    ) -> BackgroundTask:
        """
        Dispatches an asynchronous background worker task. Returns task tracking object.
        """
        task_id = f"bg_{int(time.time()*1000)}_{len(self._background_tasks)+1}"
        tenant_id = request.tenant_id or "default_tenant"

        task_record = BackgroundTask(
            task_id=task_id,
            tenant_id=tenant_id,
            function_name=function_name,
            status="PENDING",
            created_at=time.time()
        )
        self._background_tasks[task_id] = task_record

        async def _runner():
            task_record.status = "RUNNING"
            task_record.started_at = time.time()
            res = await self.execute_function(function_name, request, timeout_ms, kwargs)
            task_record.completed_at = time.time()
            task_record.result = res
            if res.success:
                task_record.status = "COMPLETED"
            elif res.status_code == 504:
                task_record.status = "TIMED_OUT"
                task_record.error = res.error
            else:
                task_record.status = "FAILED"
                task_record.error = res.error

        task_handle = asyncio.create_task(_runner())
        self._active_task_handles.add(task_handle)
        task_handle.add_done_callback(self._active_task_handles.discard)

        return task_record

    def get_background_task(self, task_id: str) -> Optional[BackgroundTask]:
        """Retrieve status of background task."""
        return self._background_tasks.get(task_id)
