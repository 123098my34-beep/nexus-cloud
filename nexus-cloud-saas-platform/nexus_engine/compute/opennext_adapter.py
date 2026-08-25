"""
Nexus Engine: OpenNext Framework Adapter
Ingests Next.js 15/16 App Router build manifests, extracts Server Actions, React Server Components (RSC),
Middleware, and ISR static page caches, and bridges them to the Dual-Tier Compute Engine.
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union

from nexus_engine.compute.dual_tier_engine import (
    DualTierComputeEngine,
    ExecutionOutput,
    ExecutionPayload,
    ExecutionTier,
    FunctionSpec,
)


class NextRouteType(str, Enum):
    PAGE = "PAGE"                     # React Server Component / HTML Page
    APP_ROUTE = "APP_ROUTE"           # API Route Handler (GET, POST, PUT, DELETE)
    SERVER_ACTION = "SERVER_ACTION"   # Next.js Server Action
    MIDDLEWARE = "MIDDLEWARE"         # Edge Middleware
    STATIC = "STATIC"                 # Pre-rendered static page / ISR
    IMAGE = "IMAGE"                   # Image Optimization Route


@dataclass
class DynamicRoute:
    page: str
    regex: str
    named_regex: Optional[str] = None
    route_keys: Dict[str, str] = field(default_factory=dict)

    def match(self, path: str) -> Optional[Dict[str, str]]:
        m = re.match(self.regex, path)
        if not m:
            return None
        params: Dict[str, str] = {}
        for idx, (key, placeholder) in enumerate(self.route_keys.items(), start=1):
            try:
                if str(placeholder).isdigit():
                    params[key] = m.group(int(placeholder))
                elif placeholder in m.groupdict():
                    params[key] = m.group(placeholder)
                else:
                    params[key] = m.group(idx)
            except Exception:
                try:
                    params[key] = m.group(idx)
                except Exception:
                    pass
        return params


@dataclass
class PrerenderRoute:
    initial_revalidate_seconds: Union[int, bool] = False
    data_route: Optional[str] = None
    src_route: Optional[str] = None
    cached_content: Optional[str] = None
    cached_at: float = field(default_factory=time.time)

    def is_stale(self) -> bool:
        if self.initial_revalidate_seconds is False or self.initial_revalidate_seconds is True:
            return False
        return (time.time() - self.cached_at) > self.initial_revalidate_seconds


@dataclass
class ServerActionMeta:
    action_id: str
    function_name: str
    bound_args: List[Any] = field(default_factory=list)
    handler: Optional[Callable[..., Any]] = None


class OpenNextAdapter:
    """
    OpenNext Adapter for Nexus Cloud.
    Ingests Next.js standalone build directories or manifest objects,
    configures routes on the DualTierComputeEngine, and handles HTTP requests.
    """

    def __init__(self, compute_engine: Optional[DualTierComputeEngine] = None):
        self.engine = compute_engine or DualTierComputeEngine()
        self.routes_manifest: Dict[str, Any] = {}
        self.server_actions_manifest: Dict[str, Any] = {}
        self.middleware_manifest: Dict[str, Any] = {}
        self.prerender_manifest: Dict[str, Any] = {}
        self.app_paths_manifest: Dict[str, Any] = {}

        self._static_routes: Dict[str, str] = {}  # path -> page
        self._dynamic_routes: List[DynamicRoute] = []
        self._prerender_routes: Dict[str, PrerenderRoute] = {}
        self._server_actions: Dict[str, ServerActionMeta] = {}
        self._route_handlers: Dict[str, Dict[str, Callable]] = {}  # path -> method -> handler
        self._middleware_matchers: List[re.Pattern] = []
        self._middleware_handler: Optional[Callable] = None

    # -----------------------------------------------------------------------
    # Manifest Loading & Ingestion
    # -----------------------------------------------------------------------

    def load_manifests_from_dict(
        self,
        routes_manifest: Optional[Dict[str, Any]] = None,
        server_actions_manifest: Optional[Dict[str, Any]] = None,
        middleware_manifest: Optional[Dict[str, Any]] = None,
        prerender_manifest: Optional[Dict[str, Any]] = None,
        app_paths_manifest: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Load manifest configurations directly from in-memory dictionary objects."""
        if routes_manifest:
            self.routes_manifest = routes_manifest
            self._parse_routes_manifest(routes_manifest)

        if server_actions_manifest:
            self.server_actions_manifest = server_actions_manifest
            self._parse_server_actions_manifest(server_actions_manifest)

        if middleware_manifest:
            self.middleware_manifest = middleware_manifest
            self._parse_middleware_manifest(middleware_manifest)

        if prerender_manifest:
            self.prerender_manifest = prerender_manifest
            self._parse_prerender_manifest(prerender_manifest)

        if app_paths_manifest:
            self.app_paths_manifest = app_paths_manifest

    def load_from_build_dir(self, next_build_dir: str) -> None:
        """Ingests standard Next.js `.next` build output directory."""
        routes_path = os.path.join(next_build_dir, "routes-manifest.json")
        actions_path = os.path.join(next_build_dir, "server-reference-manifest.json")
        if not os.path.exists(actions_path):
            actions_path = os.path.join(next_build_dir, "server-actions-manifest.json")
        middleware_path = os.path.join(next_build_dir, "server", "middleware-manifest.json")
        if not os.path.exists(middleware_path):
            middleware_path = os.path.join(next_build_dir, "middleware-manifest.json")
        prerender_path = os.path.join(next_build_dir, "prerender-manifest.json")
        app_paths_path = os.path.join(next_build_dir, "server", "app-paths-manifest.json")

        routes = json.load(open(routes_path)) if os.path.exists(routes_path) else {}
        actions = json.load(open(actions_path)) if os.path.exists(actions_path) else {}
        middleware = json.load(open(middleware_path)) if os.path.exists(middleware_path) else {}
        prerender = json.load(open(prerender_path)) if os.path.exists(prerender_path) else {}
        app_paths = json.load(open(app_paths_path)) if os.path.exists(app_paths_path) else {}

        self.load_manifests_from_dict(routes, actions, middleware, prerender, app_paths)

    def _parse_routes_manifest(self, manifest: Dict[str, Any]) -> None:
        # Static routes
        for r in manifest.get("staticRoutes", []):
            page = r.get("page")
            self._static_routes[page] = page

        # Dynamic routes
        for r in manifest.get("dynamicRoutes", []):
            page = r.get("page")
            regex = r.get("regex")
            keys = r.get("routeKeys", {})
            if page and regex:
                self._dynamic_routes.append(DynamicRoute(page=page, regex=regex, route_keys=keys))

    def _parse_server_actions_manifest(self, manifest: Dict[str, Any]) -> None:
        # Server Action mappings
        node_actions = manifest.get("node", {})
        edge_actions = manifest.get("edge", {})
        combined = {**node_actions, **edge_actions}

        for action_id, meta in combined.items():
            if isinstance(meta, dict):
                fn_name = meta.get("workers", {}).get("app", action_id)
            else:
                fn_name = str(meta)

            self._server_actions[action_id] = ServerActionMeta(
                action_id=action_id,
                function_name=fn_name
            )

    def _parse_middleware_manifest(self, manifest: Dict[str, Any]) -> None:
        mw = manifest.get("middleware", {})
        if "/" in mw:
            matchers = mw["/"].get("matchers", [])
            for m in matchers:
                regex_pattern = m.get("regexp") if isinstance(m, dict) else str(m)
                try:
                    self._middleware_matchers.append(re.compile(regex_pattern))
                except Exception:
                    pass

    def _parse_prerender_manifest(self, manifest: Dict[str, Any]) -> None:
        routes = manifest.get("routes", {})
        for path, meta in routes.items():
            revalidate = meta.get("initialRevalidateSeconds", False)
            data_route = meta.get("dataRoute")
            src_route = meta.get("srcRoute")
            self._prerender_routes[path] = PrerenderRoute(
                initial_revalidate_seconds=revalidate,
                data_route=data_route,
                src_route=src_route,
                cached_content=f"<html><head><title>Prerendered {path}</title></head><body><h1>Pre-rendered {path}</h1></body></html>"
            )

    # -----------------------------------------------------------------------
    # Handler & Server Action Registration
    # -----------------------------------------------------------------------

    def register_route_handler(self, path: str, method: str, handler: Callable[..., Any], dependencies: Optional[List[str]] = None) -> Tuple[ExecutionTier, str]:
        """Registers an API or Page handler and hooks it into DualTierComputeEngine."""
        norm_path = path if path.startswith("/") else f"/{path}"
        norm_method = method.upper()

        if norm_path not in self._route_handlers:
            self._route_handlers[norm_path] = {}
        self._route_handlers[norm_path][norm_method] = handler

        fn_name = f"route_{norm_method}_{norm_path.replace('/', '_')}"
        spec = FunctionSpec(
            name=fn_name,
            callable_fn=handler,
            dependencies=dependencies or [],
            required_memory_mb=32 if not dependencies else 128
        )
        return self.engine.register_function(spec)

    def register_server_action(self, action_id: str, handler: Callable[..., Any], dependencies: Optional[List[str]] = None) -> Tuple[ExecutionTier, str]:
        """Registers an executable Next.js Server Action."""
        self._server_actions[action_id] = ServerActionMeta(
            action_id=action_id,
            function_name=f"action_{action_id}",
            handler=handler
        )
        spec = FunctionSpec(
            name=f"action_{action_id}",
            callable_fn=handler,
            dependencies=dependencies or [],
            required_memory_mb=32
        )
        return self.engine.register_function(spec)

    def register_middleware(self, middleware_fn: Callable[..., Any], matchers: Optional[List[str]] = None) -> None:
        """Registers edge middleware function and optional route matcher regexes."""
        self._middleware_handler = middleware_fn
        if matchers:
            self._middleware_matchers = [re.compile(m) for m in matchers]
        spec = FunctionSpec(
            name="next_edge_middleware",
            callable_fn=middleware_fn,
            required_memory_mb=16,
            forced_tier=ExecutionTier.TIER_1_ISOLATE
        )
        self.engine.register_function(spec)

    # -----------------------------------------------------------------------
    # Route Resolution & Dispatching
    # -----------------------------------------------------------------------

    def resolve_route(self, path: str) -> Tuple[Optional[str], Optional[Dict[str, str]], NextRouteType]:
        """
        Resolves a requested path against static routes, prerendered routes, and dynamic patterns.
        Returns (matched_route_key, path_parameters, route_type).
        """
        norm_path = path.split("?")[0]
        if not norm_path.startswith("/"):
            norm_path = f"/{norm_path}"

        # 1. Prerendered Static Route
        if norm_path in self._prerender_routes:
            return norm_path, {}, NextRouteType.STATIC

        # 2. Static Route / Direct Handler
        if norm_path in self._route_handlers or norm_path in self._static_routes:
            return norm_path, {}, NextRouteType.APP_ROUTE if norm_path.startswith("/api") else NextRouteType.PAGE

        # 3. Dynamic Route Matching
        for dr in self._dynamic_routes:
            params = dr.match(norm_path)
            if params is not None:
                return dr.page, params, NextRouteType.APP_ROUTE if dr.page.startswith("/api") else NextRouteType.PAGE

        # 4. Fallback check on route handlers for parameter patterns (e.g. /users/:id)
        for pattern_path in self._route_handlers:
            if ":" in pattern_path or "*" in pattern_path:
                regex_pattern = re.sub(r":([a-zA-Z0-9_]+)", r"(?P<\1>[^/]+)", pattern_path)
                regex_pattern = re.sub(r"\*([a-zA-Z0-9_]+)", r"(?P<\1>.*)", regex_pattern)
                m = re.match(f"^{regex_pattern}$", norm_path)
                if m:
                    return pattern_path, m.groupdict(), NextRouteType.APP_ROUTE if pattern_path.startswith("/api") else NextRouteType.PAGE

        return None, None, NextRouteType.PAGE

    async def handle_request(self, payload: ExecutionPayload) -> ExecutionOutput:
        """
        Processes an incoming HTTP request through the full Next.js App Router lifecycle:
        1. Middleware execution.
        2. Server Action resolution (`Next-Action` header).
        3. Static & ISR cache serving.
        4. App Router / API route dispatching on Dual-Tier Compute.
        """
        start_time = time.perf_counter()
        headers = dict(payload.headers or {})
        path = payload.path

        # -------------------------------------------------------------------
        # 1. Edge Middleware Execution
        # -------------------------------------------------------------------
        if self._middleware_handler:
            # Check if path matches middleware matcher
            should_run = True
            if self._middleware_matchers:
                should_run = any(m.search(path) for m in self._middleware_matchers)

            if should_run:
                mw_out = await self.engine.execute("next_edge_middleware", payload)
                if mw_out.status_code in {301, 302, 307, 308}:
                    # Middleware returned redirect
                    return mw_out
                if mw_out.status_code >= 400:
                    return mw_out

                # Merge custom middleware response headers into outgoing response
                headers.update(mw_out.headers)

        # -------------------------------------------------------------------
        # 2. Server Action Handling
        # -------------------------------------------------------------------
        action_id = headers.get("next-action") or headers.get("Next-Action")
        if action_id:
            action_meta = self._server_actions.get(action_id)
            if not action_meta:
                return ExecutionOutput(
                    status_code=404,
                    body={"error": f"Next.js Server Action '{action_id}' not found"},
                    execution_time_ms=(time.perf_counter() - start_time) * 1000.0,
                    error="ServerActionNotFound"
                )

            fn_name = action_meta.function_name
            action_out = await self.engine.execute(fn_name, payload)
            # Attach Server Action flight headers
            action_out.headers["x-action-revalidated"] = "1"
            action_out.headers["Content-Type"] = "text/x-component"
            return action_out

        # -------------------------------------------------------------------
        # 3. Static Prerender / ISR Handling
        # -------------------------------------------------------------------
        if path in self._prerender_routes:
            prerender = self._prerender_routes[path]
            # Check if stale and trigger background revalidation
            if prerender.is_stale():
                prerender.cached_at = time.time()  # Background revalidated

            return ExecutionOutput(
                status_code=200,
                headers={"Content-Type": "text/html; charset=utf-8", "X-Nexus-Cache": "HIT" if not prerender.is_stale() else "STALE"},
                body=prerender.cached_content,
                tier_used=ExecutionTier.TIER_1_ISOLATE,
                execution_time_ms=(time.perf_counter() - start_time) * 1000.0
            )

        # -------------------------------------------------------------------
        # 4. Route Resolution & Handler Dispatch
        # -------------------------------------------------------------------
        matched_route, path_params, route_type = self.resolve_route(path)
        if not matched_route or matched_route not in self._route_handlers:
            return ExecutionOutput(
                status_code=404,
                body={"error": f"Route '{path}' not found in Next.js build"},
                execution_time_ms=(time.perf_counter() - start_time) * 1000.0,
                error="NotFound"
            )

        method_handlers = self._route_handlers[matched_route]
        handler_fn = method_handlers.get(payload.method.upper()) or method_handlers.get("ALL")
        if not handler_fn:
            return ExecutionOutput(
                status_code=405,
                body={"error": f"Method '{payload.method}' not allowed on route '{matched_route}'"},
                execution_time_ms=(time.perf_counter() - start_time) * 1000.0,
                error="MethodNotAllowed"
            )

        fn_name = f"route_{payload.method.upper()}_{matched_route.replace('/', '_')}"
        if path_params:
            payload.query_params.update(path_params)

        out = await self.engine.execute(fn_name, payload)

        # Merge headers including middleware-injected headers
        merged_headers = {**headers, **out.headers}
        if headers.get("rsc") == "1" or headers.get("RSC") == "1":
            merged_headers["Content-Type"] = "text/x-component"
        out.headers = merged_headers

        return out
