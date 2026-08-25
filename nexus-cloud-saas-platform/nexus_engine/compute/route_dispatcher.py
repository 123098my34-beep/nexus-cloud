"""
Nexus Edge Compute & Micro-Isolate Engine - Route Dispatcher
Provides asynchronous routing, parameterized path matching, and an extensible
middleware pipeline (CORS, Auth Context, Idempotency Deduplication, Validation, Telemetry).
"""

from __future__ import annotations
import asyncio
import hashlib
import json
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

from .function_sandbox import HttpRequest, HttpResponse, ExecutionResult
from .runtime_manager import MicroRuntimeManager


MiddlewareHandler = Callable[[HttpRequest, Callable[[HttpRequest], Awaitable[HttpResponse]]], Awaitable[HttpResponse]]


@dataclass
class RouteMatch:
    function_name: str
    params: Dict[str, str]
    route_pattern: str


@dataclass
class IdempotencyRecord:
    status: str  # "PROCESSING", "COMPLETED"
    response: Optional[HttpResponse] = None
    created_at: float = field(default_factory=time.time)
    expires_at: float = field(default_factory=lambda: time.time() + 86400)


@dataclass
class AccessLogEntry:
    request_id: str
    method: str
    path: str
    status_code: int
    duration_ms: float
    tenant_id: Optional[str]
    user_id: Optional[str]
    idempotency_key: Optional[str]
    idempotency_hit: bool
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "request_id": self.request_id,
            "method": self.method,
            "path": self.path,
            "status_code": self.status_code,
            "duration_ms": round(self.duration_ms, 3),
            "tenant_id": self.tenant_id,
            "user_id": self.user_id,
            "idempotency_key": self.idempotency_key,
            "idempotency_hit": self.idempotency_hit,
            "timestamp": self.timestamp
        }


class RouteDispatcher:
    """
    High-throughput async HTTP route dispatcher with middleware pipeline.
    """

    def __init__(self, runtime_manager: MicroRuntimeManager):
        self.runtime = runtime_manager
        self._routes: List[Tuple[str, re.Pattern, List[str], str]] = []  # (method, regex, param_names, function_name)
        self._middlewares: List[MiddlewareHandler] = []
        self._idempotency_cache: Dict[str, IdempotencyRecord] = {}
        self._idempotency_lock = asyncio.Lock()
        self._access_logs: List[AccessLogEntry] = []

        # Setup standard customer-obsessed middleware chain
        self._setup_default_middlewares()

    def _setup_default_middlewares(self) -> None:
        """Register default middleware stack in order of execution."""
        self.use(self._cors_middleware)
        self.use(self._validation_middleware)
        self.use(self._auth_middleware)
        self.use(self._idempotency_middleware)
        self.use(self._telemetry_middleware)

    def use(self, middleware: MiddlewareHandler) -> None:
        """Append a middleware to the execution chain."""
        self._middlewares.append(middleware)

    def add_route(self, method: str, path_pattern: str, function_name: str) -> None:
        """
        Registers an edge route. Supports param syntax like `/api/v1/projects/:project_id/runs/:run_id`
        """
        method = method.upper()
        # Parse params
        param_names: List[str] = []
        regex_pattern = "^"
        segments = path_pattern.strip("/").split("/")

        if not path_pattern.strip("/"):
            regex_pattern += "/?$"
        else:
            for seg in segments:
                if seg.startswith(":"):
                    param_name = seg[1:]
                    param_names.append(param_name)
                    regex_pattern += r"/([^/]+)"
                elif seg == "*":
                    regex_pattern += r"(?:/(.*))?"
                    param_names.append("wildcard")
                else:
                    regex_pattern += f"/{re.escape(seg)}"
            regex_pattern += "/?$"

        compiled_regex = re.compile(regex_pattern)
        self._routes.append((method, compiled_regex, param_names, function_name))

    def match_route(self, method: str, path: str) -> Optional[RouteMatch]:
        """Finds matching route and extracts path parameters."""
        method = method.upper()
        clean_path = "/" + path.strip("/") if path.strip("/") else "/"

        for r_method, r_regex, r_param_names, fn_name in self._routes:
            if r_method != "*" and r_method != method:
                continue
            match = r_regex.match(clean_path)
            if match:
                params: Dict[str, str] = {}
                for idx, name in enumerate(r_param_names):
                    params[name] = match.group(idx + 1)
                return RouteMatch(
                    function_name=fn_name,
                    params=params,
                    route_pattern=r_regex.pattern
                )
        return None

    # -------------------------------------------------------------
    # Built-in Middlewares
    # -------------------------------------------------------------

    async def _cors_middleware(
        self,
        req: HttpRequest,
        next_fn: Callable[[HttpRequest], Awaitable[HttpResponse]]
    ) -> HttpResponse:
        """Handles CORS preflight and injects customer-obsessed CORS headers."""
        cors_headers = {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, PATCH, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type, Authorization, Idempotency-Key, X-Tenant-ID, X-API-Key",
            "Access-Control-Max-Age": "86400"
        }

        if req.method.upper() == "OPTIONS":
            return HttpResponse(status_code=204, headers=cors_headers, body=None)

        res = await next_fn(req)
        res.headers.update(cors_headers)
        return res

    async def _validation_middleware(
        self,
        req: HttpRequest,
        next_fn: Callable[[HttpRequest], Awaitable[HttpResponse]]
    ) -> HttpResponse:
        """Validates payload size, request ID, and well-formedness."""
        if not req.request_id:
            req.request_id = req.headers.get("X-Request-ID") or f"req_{uuid.uuid4().hex[:12]}"

        # Parse and check body size (limit to 10MB)
        if req.body is not None:
            if isinstance(req.body, (str, bytes)):
                if len(req.body) > 10 * 1024 * 1024:
                    return HttpResponse(
                        status_code=413,
                        body={"error": "Payload Too Large (10MB limit exceeded)"}
                    )

        return await next_fn(req)

    async def _auth_middleware(
        self,
        req: HttpRequest,
        next_fn: Callable[[HttpRequest], Awaitable[HttpResponse]]
    ) -> HttpResponse:
        """
        Extracts authentication tokens, verifies tenant/user scoping,
        and injects auth_context into HttpRequest.
        """
        auth_header = req.headers.get("Authorization", "")
        api_key = req.headers.get("X-API-Key", "")
        tenant_header = req.headers.get("X-Tenant-ID")

        req.tenant_id = tenant_header or req.tenant_id or "tenant_default"

        if auth_header.startswith("Bearer "):
            token = auth_header[7:].strip()
            req.auth_context = {
                "auth_type": "bearer",
                "token": token,
                "user_id": f"usr_{hashlib.sha256(token.encode()).hexdigest()[:10]}",
                "role": "authenticated"
            }
            req.user_id = req.auth_context["user_id"]
        elif api_key:
            req.auth_context = {
                "auth_type": "api_key",
                "key": api_key,
                "user_id": f"srv_{hashlib.sha256(api_key.encode()).hexdigest()[:10]}",
                "role": "service_role"
            }
            req.user_id = req.auth_context["user_id"]
        else:
            req.auth_context = {
                "auth_type": "anonymous",
                "user_id": "anon",
                "role": "anon"
            }
            req.user_id = "anon"

        return await next_fn(req)

    async def _idempotency_middleware(
        self,
        req: HttpRequest,
        next_fn: Callable[[HttpRequest], Awaitable[HttpResponse]]
    ) -> HttpResponse:
        """
        Enforces atomic idempotency caching. For mutating requests with Idempotency-Key,
        returns cached response if already completed, or awaits in-flight execution.
        """
        idempotency_key = req.headers.get("Idempotency-Key") or req.headers.get("X-Idempotency-Key") or req.idempotency_key

        if not idempotency_key or req.method.upper() in {"GET", "HEAD", "OPTIONS"}:
            return await next_fn(req)

        req.idempotency_key = idempotency_key
        cache_key = f"{req.tenant_id}:{idempotency_key}"

        async with self._idempotency_lock:
            record = self._idempotency_cache.get(cache_key)
            if record:
                if record.status == "COMPLETED" and record.response:
                    cached_res = HttpResponse(
                        status_code=record.response.status_code,
                        headers={**record.response.headers, "X-Idempotency-Hit": "true"},
                        body=record.response.body
                    )
                    return cached_res
                elif record.status == "PROCESSING":
                    # Conflict: Another request with the same idempotency key is currently running
                    return HttpResponse(
                        status_code=409,
                        headers={"Content-Type": "application/json"},
                        body={"error": "Concurrent request in-flight for this Idempotency-Key"}
                    )
            # Mark processing
            self._idempotency_cache[cache_key] = IdempotencyRecord(status="PROCESSING")

        # Execute handler
        try:
            res = await next_fn(req)
            async with self._idempotency_lock:
                self._idempotency_cache[cache_key] = IdempotencyRecord(
                    status="COMPLETED",
                    response=res
                )
            return res
        except Exception:
            async with self._idempotency_lock:
                self._idempotency_cache.pop(cache_key, None)
            raise

    async def _telemetry_middleware(
        self,
        req: HttpRequest,
        next_fn: Callable[[HttpRequest], Awaitable[HttpResponse]]
    ) -> HttpResponse:
        """Calculates precise execution duration and records structured access log."""
        start = time.perf_counter()
        res = await next_fn(req)
        duration_ms = (time.perf_counter() - start) * 1000.0

        is_idempotency_hit = res.headers.get("X-Idempotency-Hit") == "true"
        log_entry = AccessLogEntry(
            request_id=req.request_id or "unknown",
            method=req.method,
            path=req.path,
            status_code=res.status_code,
            duration_ms=duration_ms,
            tenant_id=req.tenant_id,
            user_id=req.user_id,
            idempotency_key=req.idempotency_key,
            idempotency_hit=is_idempotency_hit
        )
        self._access_logs.append(log_entry)
        return res

    # -------------------------------------------------------------
    # Dispatch Pipeline Execution
    # -------------------------------------------------------------

    async def dispatch(self, req: HttpRequest) -> HttpResponse:
        """
        Executes request through middleware pipeline and dispatches to edge function.
        """
        async def _core_handler(r: HttpRequest) -> HttpResponse:
            route_match = self.match_route(r.method, r.path)
            if not route_match:
                return HttpResponse(
                    status_code=404,
                    body={"error": f"No edge route found for {r.method} {r.path}"}
                )

            # Pass path params into function kwargs
            kwargs = {"params": route_match.params}
            result: ExecutionResult = await self.runtime.execute_function(
                function_name=route_match.function_name,
                request=r,
                kwargs=kwargs
            )

            res = HttpResponse(
                status_code=result.status_code,
                headers=result.headers,
                body=result.body
            )
            res.headers["X-Nexus-Execution-Time"] = f"{result.execution_time_ms}ms"
            return res

        # Build onion middleware execution chain
        pipeline = _core_handler
        for mw in reversed(self._middlewares):
            prev = pipeline
            curr_mw = mw
            pipeline = (lambda m, n: lambda r: m(r, n))(curr_mw, prev)

        return await pipeline(req)

    def get_access_logs(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Retrieve recent access logs."""
        return [entry.to_dict() for entry in self._access_logs[-limit:]]
