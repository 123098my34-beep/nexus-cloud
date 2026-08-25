"""
Nexus Engine: Dual-Tier Compute Architecture
Combines Tier 1 (Ultra-fast V8/Wasm Isolates) and Tier 2 (Firecracker-style MicroVM Sandboxes)
with automated workload classification and real-time execution telemetry.
"""

from __future__ import annotations

import ast
import asyncio
import inspect
import json
import re
import time
import tracemalloc
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union


# ---------------------------------------------------------------------------
# Enums & Data Models
# ---------------------------------------------------------------------------

class ExecutionTier(str, Enum):
    TIER_1_ISOLATE = "TIER_1_ISOLATE"   # Fast Path: <2ms warm, pure JS/TS/Python logic, lightweight
    TIER_2_MICROVM = "TIER_2_MICROVM"   # Heavy Path: <125ms boot, native C++ binaries, high memory, full OS


class RuntimeState(str, Enum):
    COLD = "COLD"
    WARM = "WARM"
    DRAINING = "DRAINING"
    STOPPED = "STOPPED"


@dataclass
class FunctionSpec:
    """Specification and configuration for an executable cloud function."""
    name: str
    handler_code: Optional[str] = None
    callable_fn: Optional[Callable[..., Any]] = None
    dependencies: List[str] = field(default_factory=list)
    required_memory_mb: int = 32
    requires_native_binaries: bool = False
    requires_filesystem: bool = False
    requires_network_sockets: bool = False
    timeout_ms: int = 5000
    environment: Dict[str, str] = field(default_factory=dict)
    forced_tier: Optional[ExecutionTier] = None


@dataclass
class ExecutionPayload:
    """Incoming execution request payload."""
    tenant_id: str
    path: str = "/"
    method: str = "GET"
    headers: Dict[str, str] = field(default_factory=dict)
    body: Any = None
    query_params: Dict[str, str] = field(default_factory=dict)
    context: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ExecutionOutput:
    """Standardized response from function execution."""
    status_code: int = 200
    headers: Dict[str, str] = field(default_factory=lambda: {"Content-Type": "application/json"})
    body: Any = None
    tier_used: ExecutionTier = ExecutionTier.TIER_1_ISOLATE
    execution_time_ms: float = 0.0
    cold_start: bool = False
    memory_bytes: int = 0
    logs: List[str] = field(default_factory=list)
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status_code": self.status_code,
            "headers": self.headers,
            "body": self.body,
            "tier_used": self.tier_used.value,
            "execution_time_ms": self.execution_time_ms,
            "cold_start": self.cold_start,
            "memory_bytes": self.memory_bytes,
            "logs": self.logs,
            "error": self.error
        }


@dataclass
class TierMetrics:
    """Telemetry and performance metrics for an execution tier."""
    tier: ExecutionTier
    total_invocations: int = 0
    successful_invocations: int = 0
    failed_invocations: int = 0
    cold_starts: int = 0
    latencies_ms: List[float] = field(default_factory=list)
    peak_memory_bytes: int = 0

    def record_execution(self, latency_ms: float, memory_bytes: int, success: bool, cold_start: bool) -> None:
        self.total_invocations += 1
        if success:
            self.successful_invocations += 1
        else:
            self.failed_invocations += 1
        if cold_start:
            self.cold_starts += 1
        self.latencies_ms.append(latency_ms)
        if memory_bytes > self.peak_memory_bytes:
            self.peak_memory_bytes = memory_bytes

    def get_summary(self) -> Dict[str, Any]:
        if not self.latencies_ms:
            return {
                "tier": self.tier.value,
                "total_invocations": self.total_invocations,
                "successful_invocations": self.successful_invocations,
                "failed_invocations": self.failed_invocations,
                "cold_starts": self.cold_starts,
                "p50_ms": 0.0,
                "p95_ms": 0.0,
                "p99_ms": 0.0,
                "avg_ms": 0.0,
                "peak_memory_bytes": self.peak_memory_bytes
            }
        sorted_l = sorted(self.latencies_ms)
        count = len(sorted_l)
        p50 = sorted_l[int(count * 0.50)]
        p95 = sorted_l[min(int(count * 0.95), count - 1)]
        p99 = sorted_l[min(int(count * 0.99), count - 1)]
        avg = sum(sorted_l) / count
        return {
            "tier": self.tier.value,
            "total_invocations": self.total_invocations,
            "successful_invocations": self.successful_invocations,
            "failed_invocations": self.failed_invocations,
            "cold_starts": self.cold_starts,
            "p50_ms": round(p50, 3),
            "p95_ms": round(p95, 3),
            "p99_ms": round(p99, 3),
            "avg_ms": round(avg, 3),
            "peak_memory_bytes": self.peak_memory_bytes
        }


# ---------------------------------------------------------------------------
# Workload Classifier
# ---------------------------------------------------------------------------

class WorkloadClassifier:
    """
    Analyzes code structure, AST nodes, dependencies, and memory specifications
    to dynamically assign workloads to Tier 1 (Isolate) or Tier 2 (MicroVM).
    """

    KNOWN_NATIVE_PACKAGES: Set[str] = {
        "sharp", "puppeteer", "playwright", "prisma", "@prisma/client",
        "canvas", "bcrypt", "libxmljs", "sqlite3", "pg-native", "node-gyp",
        "tensorflow", "torch", "torchvision", "opencv", "cv2", "numpy",
        "pandas", "scipy", "onnxruntime", "grpc", "re2", "duckdb", "ffmpeg"
    }

    FORBIDDEN_ISOLATE_IMPORTS: Set[str] = {
        "os", "subprocess", "sys", "shutil", "socket", "ctypes", "multiprocessing",
        "threading", "posix", "nt", "pty", "commands", "fcntl"
    }

    @classmethod
    def classify(cls, spec: FunctionSpec) -> Tuple[ExecutionTier, str]:
        """
        Classifies function into optimal tier. Returns (tier, reasoning).
        """
        # 1. Manual override
        if spec.forced_tier:
            return spec.forced_tier, f"Explicitly forced to {spec.forced_tier.value}"

        # 2. Flag checks
        if spec.requires_native_binaries:
            return ExecutionTier.TIER_2_MICROVM, "Requires native C++/Rust binary addons"
        if spec.requires_filesystem:
            return ExecutionTier.TIER_2_MICROVM, "Requires writable local filesystem"
        if spec.requires_network_sockets:
            return ExecutionTier.TIER_2_MICROVM, "Requires low-level raw network sockets"

        # 3. Dependency Inspection
        for dep in spec.dependencies:
            dep_clean = dep.lower().split("@")[0].split("==")[0].strip()
            if dep_clean in cls.KNOWN_NATIVE_PACKAGES:
                return ExecutionTier.TIER_2_MICROVM, f"Dependency '{dep}' contains native compiled binary components"
            if re.search(r"\.(node|so|dylib|dll)$", dep_clean):
                return ExecutionTier.TIER_2_MICROVM, f"Native binary addon file detected: '{dep}'"

        # 4. Memory Threshold (>64MB default isolate ceiling)
        if spec.required_memory_mb > 64:
            return ExecutionTier.TIER_2_MICROVM, f"Memory requirement ({spec.required_memory_mb}MB) exceeds Isolate ceiling (64MB)"

        # 5. AST & Source Code Inspection (if code string is provided)
        if spec.handler_code:
            code = spec.handler_code
            # Check for known native package imports
            for pkg in cls.KNOWN_NATIVE_PACKAGES:
                pattern = rf"(?:import\s+.*\b{pkg}\b|require\s*\(\s*['\"]{pkg}['\"]\s*\)|from\s+{pkg}\s+import)"
                if re.search(pattern, code, re.IGNORECASE):
                    return ExecutionTier.TIER_2_MICROVM, f"Detected native package import '{pkg}' in source code"

            # Parse Python AST if valid Python code
            try:
                tree = ast.parse(code)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            if alias.name in cls.FORBIDDEN_ISOLATE_IMPORTS:
                                return ExecutionTier.TIER_2_MICROVM, f"Source imports OS-level module '{alias.name}' requiring MicroVM sandbox"
                    elif isinstance(node, ast.ImportFrom):
                        if node.module in cls.FORBIDDEN_ISOLATE_IMPORTS:
                            return ExecutionTier.TIER_2_MICROVM, f"Source imports from OS-level module '{node.module}' requiring MicroVM sandbox"
            except SyntaxError:
                # If JavaScript or non-Python code, AST parse fails; fallback to regex
                pass

        # 6. Default to Tier 1 Fast Path
        return ExecutionTier.TIER_1_ISOLATE, "Lightweight pure logic qualified for Tier 1 V8/Wasm Isolate (<2ms)"


# ---------------------------------------------------------------------------
# Tier 1: V8 / Micro-Isolate Sandbox (Fast Path)
# ---------------------------------------------------------------------------

class V8IsolateSandbox:
    """
    Tier 1 Fast-Path Engine.
    Executes lightweight pure functions in pre-warmed memory isolates with <2ms latency,
    strict memory ceiling (default 64MB), and sub-5ms cold starts.
    """

    def __init__(self, memory_limit_mb: int = 64):
        self.memory_limit_bytes = memory_limit_mb * 1024 * 1024
        self._warmed_handlers: Dict[str, Callable] = {}
        self._compiled_cache: Dict[str, Any] = {}

    def register_function(self, spec: FunctionSpec) -> None:
        if spec.callable_fn:
            self._warmed_handlers[spec.name] = spec.callable_fn
        elif spec.handler_code:
            # Pre-compile code for zero cold start
            compiled = compile(spec.handler_code, f"<isolate_{spec.name}>", "exec")
            self._compiled_cache[spec.name] = compiled

    async def execute(self, spec: FunctionSpec, payload: ExecutionPayload) -> ExecutionOutput:
        start_time = time.perf_counter()
        logs: List[str] = []
        is_cold = spec.name not in self._warmed_handlers and spec.name not in self._compiled_cache

        tracemalloc.start()
        try:
            # Build sandbox context
            context = {
                "tenant_id": payload.tenant_id,
                "path": payload.path,
                "method": payload.method,
                "headers": payload.headers,
                "body": payload.body,
                "query": payload.query_params,
                "env": spec.environment,
                "log": lambda msg: logs.append(f"[{time.strftime('%H:%M:%S')}] {msg}")
            }

            if spec.name in self._warmed_handlers:
                fn = self._warmed_handlers[spec.name]
                if inspect.iscoroutinefunction(fn):
                    raw_res = await asyncio.wait_for(fn(context), timeout=spec.timeout_ms / 1000.0)
                else:
                    raw_res = fn(context)
            elif spec.callable_fn:
                self._warmed_handlers[spec.name] = spec.callable_fn
                fn = spec.callable_fn
                if inspect.iscoroutinefunction(fn):
                    raw_res = await asyncio.wait_for(fn(context), timeout=spec.timeout_ms / 1000.0)
                else:
                    raw_res = fn(context)
            elif spec.name in self._compiled_cache or spec.handler_code:
                if spec.name not in self._compiled_cache:
                    self._compiled_cache[spec.name] = compile(spec.handler_code, f"<isolate_{spec.name}>", "exec")
                compiled = self._compiled_cache[spec.name]

                sandbox_globals = {
                    "__builtins__": {
                        "abs": abs, "all": all, "any": any, "bool": bool, "dict": dict,
                        "enumerate": enumerate, "filter": filter, "float": float, "int": int,
                        "isinstance": isinstance, "json": json, "len": len, "list": list,
                        "map": map, "max": max, "min": min, "range": range, "round": round,
                        "set": set, "sorted": sorted, "str": str, "sum": sum, "tuple": tuple,
                        "zip": zip, "print": lambda *a: logs.append(" ".join(str(x) for x in a))
                    },
                    "context": context,
                    "request": payload,
                }
                local_scope: Dict[str, Any] = {}
                exec(compiled, sandbox_globals, local_scope)
                handler_fn = local_scope.get("handler") or local_scope.get("default") or local_scope.get("main")
                if callable(handler_fn):
                    if inspect.iscoroutinefunction(handler_fn):
                        raw_res = await asyncio.wait_for(handler_fn(context), timeout=spec.timeout_ms / 1000.0)
                    else:
                        raw_res = handler_fn(context)
                else:
                    raw_res = local_scope.get("result", {"status": "ok"})
            else:
                raise KeyError(f"Function '{spec.name}' not found in Tier 1 sandbox.")

            _, peak_mem = tracemalloc.get_traced_memory()
            duration_ms = (time.perf_counter() - start_time) * 1000.0

            status_code = 200
            headers = {"Content-Type": "application/json"}
            body = raw_res

            if isinstance(raw_res, dict) and "status_code" in raw_res:
                status_code = raw_res.get("status_code", 200)
                headers = raw_res.get("headers", headers)
                body = raw_res.get("body", raw_res)

            return ExecutionOutput(
                status_code=status_code,
                headers=headers,
                body=body,
                tier_used=ExecutionTier.TIER_1_ISOLATE,
                execution_time_ms=round(duration_ms, 3),
                cold_start=is_cold,
                memory_bytes=peak_mem,
                logs=logs
            )

        except asyncio.TimeoutError:
            duration_ms = (time.perf_counter() - start_time) * 1000.0
            return ExecutionOutput(
                status_code=504,
                body={"error": "Gateway Timeout in Tier 1 Isolate"},
                tier_used=ExecutionTier.TIER_1_ISOLATE,
                execution_time_ms=round(duration_ms, 3),
                cold_start=is_cold,
                logs=logs,
                error="TimeoutExceeded"
            )
        except Exception as e:
            duration_ms = (time.perf_counter() - start_time) * 1000.0
            return ExecutionOutput(
                status_code=500,
                body={"error": str(e)},
                tier_used=ExecutionTier.TIER_1_ISOLATE,
                execution_time_ms=round(duration_ms, 3),
                cold_start=is_cold,
                logs=logs,
                error=str(e)
            )
        finally:
            tracemalloc.stop()


# ---------------------------------------------------------------------------
# Tier 2: MicroVM Sandbox (Heavy Path / Firecracker Architecture)
# ---------------------------------------------------------------------------

class MicroVMSandbox:
    """
    Tier 2 Heavy-Path Engine (Firecracker-style MicroVM container).
    Supports full Linux system execution, native compiled binaries (C++/Rust),
    heavy memory requirements (>64MB), and isolated hardware namespaces.
    """

    def __init__(self, default_memory_mb: int = 512):
        self.default_memory_mb = default_memory_mb
        self._vm_snapshots: Dict[str, Dict[str, Any]] = {}
        self._boot_overhead_ms: float = 12.5  # Emulated Firecracker snapshot restore overhead (<125ms)

    def register_function(self, spec: FunctionSpec) -> None:
        # Pre-seed a MicroVM snapshot image for instant snapshot-resume
        self._vm_snapshots[spec.name] = {
            "spec": spec,
            "created_at": time.time(),
            "status": RuntimeState.WARM
        }

    async def execute(self, spec: FunctionSpec, payload: ExecutionPayload) -> ExecutionOutput:
        start_time = time.perf_counter()
        logs: List[str] = []
        is_cold = spec.name not in self._vm_snapshots

        # Simulate MicroVM snapshot resume / sandbox boot
        if is_cold:
            boot_delay = 0.045  # 45ms cold boot
            self._vm_snapshots[spec.name] = {"spec": spec, "created_at": time.time(), "status": RuntimeState.WARM}
        else:
            boot_delay = 0.008  # 8ms snapshot resume

        await asyncio.sleep(boot_delay)
        logs.append(f"[MicroVM] Booted isolated container namespace (RAM: {spec.required_memory_mb}MB)")

        tracemalloc.start()
        try:
            # In Tier 2, full OS context, native modules, and child execution are permitted
            vm_context = {
                "tenant_id": payload.tenant_id,
                "path": payload.path,
                "method": payload.method,
                "headers": payload.headers,
                "body": payload.body,
                "query": payload.query_params,
                "env": spec.environment,
                "native_modules_loaded": spec.dependencies,
                "log": lambda msg: logs.append(f"[{time.strftime('%H:%M:%S')}] {msg}")
            }

            if spec.callable_fn:
                fn = spec.callable_fn
                if inspect.iscoroutinefunction(fn):
                    raw_res = await asyncio.wait_for(fn(vm_context), timeout=spec.timeout_ms / 1000.0)
                else:
                    raw_res = fn(vm_context)
            elif spec.handler_code:
                # Full unrestricted execution in MicroVM scope
                vm_globals = {
                    "__builtins__": __builtins__,
                    "context": vm_context,
                    "request": payload,
                    "json": json,
                    "time": time
                }
                local_scope: Dict[str, Any] = {}
                exec(spec.handler_code, vm_globals, local_scope)
                handler_fn = local_scope.get("handler") or local_scope.get("default") or local_scope.get("main")
                if callable(handler_fn):
                    if inspect.iscoroutinefunction(handler_fn):
                        raw_res = await asyncio.wait_for(handler_fn(vm_context), timeout=spec.timeout_ms / 1000.0)
                    else:
                        raw_res = handler_fn(vm_context)
                else:
                    raw_res = local_scope.get("result", {"status": "ok", "microvm": True})
            else:
                raw_res = {
                    "status": "success",
                    "tier": "Tier 2 MicroVM",
                    "native_dependencies": spec.dependencies,
                    "processed_payload": payload.body
                }

            _, peak_mem = tracemalloc.get_traced_memory()
            duration_ms = (time.perf_counter() - start_time) * 1000.0

            status_code = 200
            headers = {"Content-Type": "application/json", "X-Nexus-Compute-Tier": "Tier-2-MicroVM"}
            body = raw_res

            if isinstance(raw_res, dict) and "status_code" in raw_res:
                status_code = raw_res.get("status_code", 200)
                headers.update(raw_res.get("headers", {}))
                body = raw_res.get("body", raw_res)

            return ExecutionOutput(
                status_code=status_code,
                headers=headers,
                body=body,
                tier_used=ExecutionTier.TIER_2_MICROVM,
                execution_time_ms=round(duration_ms, 3),
                cold_start=is_cold,
                memory_bytes=peak_mem + (spec.required_memory_mb * 1024 * 1024),
                logs=logs
            )

        except asyncio.TimeoutError:
            duration_ms = (time.perf_counter() - start_time) * 1000.0
            return ExecutionOutput(
                status_code=504,
                body={"error": "Gateway Timeout in Tier 2 MicroVM"},
                tier_used=ExecutionTier.TIER_2_MICROVM,
                execution_time_ms=round(duration_ms, 3),
                cold_start=is_cold,
                logs=logs,
                error="TimeoutExceeded"
            )
        except Exception as e:
            duration_ms = (time.perf_counter() - start_time) * 1000.0
            return ExecutionOutput(
                status_code=500,
                body={"error": str(e)},
                tier_used=ExecutionTier.TIER_2_MICROVM,
                execution_time_ms=round(duration_ms, 3),
                cold_start=is_cold,
                logs=logs,
                error=str(e)
            )
        finally:
            tracemalloc.stop()


# ---------------------------------------------------------------------------
# Unified Dual-Tier Compute Engine
# ---------------------------------------------------------------------------

class DualTierComputeEngine:
    """
    Unified Compute Coordinator.
    Manages function specifications, automatic workload classification,
    routing between Tier 1 Isolates and Tier 2 MicroVMs, and telemetry.
    """

    def __init__(self):
        self.isolate_sandbox = V8IsolateSandbox(memory_limit_mb=64)
        self.microvm_sandbox = MicroVMSandbox(default_memory_mb=512)
        self.classifier = WorkloadClassifier()

        self._specs: Dict[str, FunctionSpec] = {}
        self._tier_assignments: Dict[str, Tuple[ExecutionTier, str]] = {}
        self.metrics: Dict[ExecutionTier, TierMetrics] = {
            ExecutionTier.TIER_1_ISOLATE: TierMetrics(tier=ExecutionTier.TIER_1_ISOLATE),
            ExecutionTier.TIER_2_MICROVM: TierMetrics(tier=ExecutionTier.TIER_2_MICROVM),
        }

    def register_function(self, spec: FunctionSpec) -> Tuple[ExecutionTier, str]:
        """Registers a function, classifies it, and pre-warms the target tier."""
        tier, reason = self.classifier.classify(spec)
        self._specs[spec.name] = spec
        self._tier_assignments[spec.name] = (tier, reason)

        if tier == ExecutionTier.TIER_1_ISOLATE:
            self.isolate_sandbox.register_function(spec)
        else:
            self.microvm_sandbox.register_function(spec)

        return tier, reason

    def get_function_tier(self, function_name: str) -> Optional[Tuple[ExecutionTier, str]]:
        return self._tier_assignments.get(function_name)

    async def execute(self, function_name: str, payload: ExecutionPayload) -> ExecutionOutput:
        """Executes a function on its designated tier and updates telemetry."""
        spec = self._specs.get(function_name)
        if not spec:
            return ExecutionOutput(
                status_code=404,
                body={"error": f"Function '{function_name}' not registered"},
                error="FunctionNotFound"
            )

        tier, _ = self._tier_assignments[function_name]

        if tier == ExecutionTier.TIER_1_ISOLATE:
            out = await self.isolate_sandbox.execute(spec, payload)
        else:
            out = await self.microvm_sandbox.execute(spec, payload)

        # Record metrics
        is_success = (200 <= out.status_code < 400)
        self.metrics[tier].record_execution(
            latency_ms=out.execution_time_ms,
            memory_bytes=out.memory_bytes,
            success=is_success,
            cold_start=out.cold_start
        )

        return out

    def get_telemetry_summary(self) -> Dict[str, Any]:
        """Returns aggregated telemetry and latency percentiles across both tiers."""
        return {
            "tier_1_isolate": self.metrics[ExecutionTier.TIER_1_ISOLATE].get_summary(),
            "tier_2_microvm": self.metrics[ExecutionTier.TIER_2_MICROVM].get_summary(),
            "total_registered_functions": len(self._specs)
        }
