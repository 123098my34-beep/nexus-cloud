"""
Nexus Edge Compute & Micro-Isolate Engine - Function Sandbox
Provides isolated execution environments, AST security checks, tenant context injection,
and direct co-located database connection wrappers.
"""

from __future__ import annotations
import ast
import asyncio
import inspect
import time
import tracemalloc
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Union
import json


class SecurityViolationError(Exception):
    """Raised when user code attempts forbidden AST operations or module imports."""
    pass


class MemoryLimitExceededError(Exception):
    """Raised when user code exceeds the configured memory limit."""
    pass


@dataclass
class HttpRequest:
    method: str = "GET"
    path: str = "/"
    headers: Dict[str, str] = field(default_factory=dict)
    query_params: Dict[str, str] = field(default_factory=dict)
    body: Optional[Any] = None
    tenant_id: Optional[str] = None
    user_id: Optional[str] = None
    auth_context: Dict[str, Any] = field(default_factory=dict)
    idempotency_key: Optional[str] = None
    request_id: Optional[str] = None


@dataclass
class HttpResponse:
    status_code: int = 200
    headers: Dict[str, str] = field(default_factory=lambda: {"Content-Type": "application/json"})
    body: Any = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status_code": self.status_code,
            "headers": self.headers,
            "body": self.body
        }


@dataclass
class TenantDatabaseConnection:
    """Co-located direct tenant database connection abstraction."""
    tenant_id: str
    _records: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)
    _tx_active: bool = False

    def query(self, collection: str, filter_fn: Optional[Callable[[Dict[str, Any]], bool]] = None) -> List[Dict[str, Any]]:
        """Simulate fast in-memory co-located tenant-scoped data query."""
        items = self._records.get(collection, [])
        if filter_fn:
            return [item.copy() for item in items if filter_fn(item)]
        return [item.copy() for item in items]

    def insert(self, collection: str, record: Dict[str, Any]) -> Dict[str, Any]:
        """Insert a record scoped to tenant."""
        if collection not in self._records:
            self._records[collection] = []
        item = record.copy()
        item["tenant_id"] = self.tenant_id
        if "id" not in item:
            item["id"] = f"{collection}_{len(self._records[collection]) + 1}"
        self._records[collection].append(item)
        return item.copy()

    def update(self, collection: str, item_id: str, updates: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Update a tenant record."""
        items = self._records.get(collection, [])
        for item in items:
            if item.get("id") == item_id and item.get("tenant_id") == self.tenant_id:
                item.update(updates)
                return item.copy()
        return None

    def delete(self, collection: str, item_id: str) -> bool:
        """Delete a tenant record."""
        items = self._records.get(collection, [])
        initial_len = len(items)
        self._records[collection] = [item for item in items if not (item.get("id") == item_id and item.get("tenant_id") == self.tenant_id)]
        return len(self._records[collection]) < initial_len


@dataclass
class ExecutionContext:
    tenant_id: str
    request: HttpRequest
    db: TenantDatabaseConnection
    path_params: Dict[str, str] = field(default_factory=dict)
    secrets: Dict[str, str] = field(default_factory=dict)
    env: Dict[str, str] = field(default_factory=dict)
    logs: List[str] = field(default_factory=list)

    def log(self, message: str) -> None:
        self.logs.append(f"[{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}] {message}")


@dataclass
class ExecutionResult:
    success: bool
    status_code: int
    headers: Dict[str, str]
    body: Any
    execution_time_ms: float
    memory_used_bytes: int
    logs: List[str]
    error: Optional[str] = None


class FunctionSandbox:
    """
    Isolated execution container for edge functions.
    Supports dynamic registration of native functions and AST-validated scripts.
    """

    BLOCKED_MODULES = {"os", "sys", "subprocess", "shutil", "socket", "ctypes", "multiprocessing"}
    DEFAULT_MEMORY_LIMIT_BYTES = 64 * 1024 * 1024  # 64 MB

    def __init__(self, memory_limit_bytes: int = DEFAULT_MEMORY_LIMIT_BYTES):
        self.memory_limit_bytes = memory_limit_bytes
        self._handlers: Dict[str, Callable[..., Any]] = {}
        self._compiled_code_cache: Dict[str, Any] = {}

    def register_handler(self, name: str, handler: Callable[..., Any]) -> None:
        """Register a native Python callable as an edge function handler."""
        self._handlers[name] = handler

    def register_script(self, name: str, code_str: str) -> None:
        """
        Validate via AST and register Python code as an edge function.
        Rejects forbidden AST nodes and dangerous imports.
        """
        self._validate_ast(code_str)
        compiled = compile(code_str, f"<edge_fn_{name}>", "exec")
        self._compiled_code_cache[name] = compiled

    def _validate_ast(self, code_str: str) -> None:
        """Perform AST security validation."""
        tree = ast.parse(code_str)
        for node in ast.walk(tree):
            # Check import statements
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root_pkg = alias.name.split(".")[0]
                    if root_pkg in self.BLOCKED_MODULES:
                        raise SecurityViolationError(f"Forbidden import: {alias.name}")
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    root_pkg = node.module.split(".")[0]
                    if root_pkg in self.BLOCKED_MODULES:
                        raise SecurityViolationError(f"Forbidden from-import: {node.module}")
            # Check forbidden built-in calls like eval/exec/__import__
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec", "__import__", "compile"}:
                    raise SecurityViolationError(f"Forbidden built-in call: {node.func.id}")

    def _invoke_callable(self, fn: Callable[..., Any], context: ExecutionContext, kwargs: Dict[str, Any]) -> Any:
        """Helper to invoke a sync or async callable with signature inspection."""
        sig = inspect.signature(fn)
        params = sig.parameters
        
        # Check if function accepts **kwargs
        has_var_keyword = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        
        call_kwargs = {}
        if has_var_keyword:
            call_kwargs = kwargs
        else:
            for k, v in kwargs.items():
                if k in params:
                    call_kwargs[k] = v

        if inspect.iscoroutinefunction(fn):
            return fn(context, **call_kwargs)
        else:
            return fn(context, **call_kwargs)

    async def execute(
        self,
        function_name: str,
        context: ExecutionContext,
        kwargs: Optional[Dict[str, Any]] = None
    ) -> ExecutionResult:
        """
        Executes a registered handler or compiled script in the sandbox.
        Measures execution time and peak memory allocation.
        """
        start_time = time.perf_counter()
        kwargs = kwargs or {}
        if "params" in kwargs:
            context.path_params = kwargs["params"]

        # Memory tracking
        tracemalloc.start()
        peak_memory = 0

        try:
            handler = self._handlers.get(function_name)

            if handler is not None:
                # Handle native callable
                call_res = self._invoke_callable(handler, context, kwargs)
                if inspect.iscoroutine(call_res):
                    raw_res = await call_res
                else:
                    raw_res = call_res
            elif function_name in self._compiled_code_cache:
                # Handle dynamic compiled script
                compiled = self._compiled_code_cache[function_name]
                script_globals = {
                    "__builtins__": {
                        "abs": abs, "all": all, "any": any, "bool": bool, "dict": dict,
                        "enumerate": enumerate, "filter": filter, "float": float, "int": int,
                        "isinstance": isinstance, "json": json, "len": len, "list": list,
                        "map": map, "max": max, "min": min, "range": range, "round": round,
                        "set": set, "sorted": sorted, "str": str, "sum": sum, "tuple": tuple,
                        "zip": zip, "print": lambda *args: context.log(" ".join(str(a) for a in args))
                    },
                    "context": context,
                    "request": context.request,
                    "db": context.db,
                    "secrets": context.secrets,
                    "env": context.env,
                }
                local_scope: Dict[str, Any] = {}
                exec(compiled, script_globals, local_scope)

                # Expect either a handler function or a default 'main' in local scope
                script_fn = local_scope.get("handler") or local_scope.get("main")
                if callable(script_fn):
                    call_res = self._invoke_callable(script_fn, context, kwargs)
                    if inspect.iscoroutine(call_res):
                        raw_res = await call_res
                    else:
                        raw_res = call_res
                else:
                    # Return local_scope output if defined
                    raw_res = local_scope.get("result", {"status": "ok"})
            else:
                raise KeyError(f"Function '{function_name}' not registered in sandbox.")

            _, peak_memory = tracemalloc.get_traced_memory()
            if peak_memory > self.memory_limit_bytes:
                raise MemoryLimitExceededError(
                    f"Memory limit exceeded: {peak_memory} bytes > {self.memory_limit_bytes} bytes"
                )

            # Normalize response
            if isinstance(raw_res, HttpResponse):
                status_code = raw_res.status_code
                headers = raw_res.headers
                body = raw_res.body
            elif isinstance(raw_res, tuple) and len(raw_res) == 2:
                status_code, body = raw_res
                headers = {"Content-Type": "application/json"}
            else:
                status_code = 200
                headers = {"Content-Type": "application/json"}
                body = raw_res

            duration_ms = (time.perf_counter() - start_time) * 1000.0

            return ExecutionResult(
                success=True,
                status_code=status_code,
                headers=headers,
                body=body,
                execution_time_ms=round(duration_ms, 3),
                memory_used_bytes=peak_memory,
                logs=context.logs,
                error=None
            )

        except Exception as e:
            _, peak_memory = tracemalloc.get_traced_memory()
            duration_ms = (time.perf_counter() - start_time) * 1000.0
            error_type = type(e).__name__
            error_msg = f"{error_type}: {str(e)}"
            context.log(f"Execution Error: {error_msg}")

            status_code = 500
            if isinstance(e, SecurityViolationError):
                status_code = 403
            elif isinstance(e, MemoryLimitExceededError):
                status_code = 413
            elif isinstance(e, KeyError):
                status_code = 404

            return ExecutionResult(
                success=False,
                status_code=status_code,
                headers={"Content-Type": "application/json"},
                body={"error": error_msg, "type": error_type},
                execution_time_ms=round(duration_ms, 3),
                memory_used_bytes=peak_memory,
                logs=context.logs,
                error=error_msg
            )
        finally:
            tracemalloc.stop()
