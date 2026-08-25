#!/usr/bin/env python3
"""
Comprehensive Test Suite for Dual-Tier Compute Engine & OpenNext Adapter
Verifies Tier 1 vs Tier 2 classification, sub-3ms isolate execution, MicroVM sandboxing,
and Next.js App Router manifest ingestion, Server Actions, Middleware, and ISR caching.
"""

import unittest
import asyncio
import time
import json

from nexus_engine.compute.dual_tier_engine import (
    DualTierComputeEngine,
    ExecutionTier,
    FunctionSpec,
    ExecutionPayload,
    WorkloadClassifier,
)
from nexus_engine.compute.opennext_adapter import (
    OpenNextAdapter,
    NextRouteType,
    PrerenderRoute,
)


class TestDualTierComputeEngine(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.engine = DualTierComputeEngine()

    def test_workload_classification_rules(self):
        """Verifies automatic classification into Tier 1 (Isolates) vs Tier 2 (MicroVMs)."""
        classifier = WorkloadClassifier()

        # 1. Pure lightweight API route -> Tier 1
        spec_pure = FunctionSpec(
            name="get_users",
            dependencies=["zod", "date-fns"],
            required_memory_mb=16
        )
        tier, reason = classifier.classify(spec_pure)
        self.assertEqual(tier, ExecutionTier.TIER_1_ISOLATE)
        self.assertIn("Tier 1", reason)

        # 2. Native image processing package (sharp) -> Tier 2
        spec_sharp = FunctionSpec(
            name="resize_avatar",
            dependencies=["sharp@0.32.0"],
            required_memory_mb=64
        )
        tier, reason = classifier.classify(spec_sharp)
        self.assertEqual(tier, ExecutionTier.TIER_2_MICROVM)
        self.assertIn("sharp", reason)

        # 3. Headless browser package (puppeteer) -> Tier 2
        spec_browser = FunctionSpec(
            name="generate_pdf",
            dependencies=["puppeteer"],
            required_memory_mb=128
        )
        tier, reason = classifier.classify(spec_browser)
        self.assertEqual(tier, ExecutionTier.TIER_2_MICROVM)
        self.assertIn("puppeteer", reason)

        # 4. Heavy memory allocation (>64MB) -> Tier 2
        spec_heavy_mem = FunctionSpec(
            name="ml_inference",
            dependencies=[],
            required_memory_mb=256
        )
        tier, reason = classifier.classify(spec_heavy_mem)
        self.assertEqual(tier, ExecutionTier.TIER_2_MICROVM)
        self.assertIn("Memory requirement", reason)

        # 5. OS-level filesystem flag -> Tier 2
        spec_fs = FunctionSpec(
            name="write_temp_file",
            requires_filesystem=True
        )
        tier, reason = classifier.classify(spec_fs)
        self.assertEqual(tier, ExecutionTier.TIER_2_MICROVM)

        # 6. Manual forced override -> Respected
        spec_forced = FunctionSpec(
            name="forced_isolate",
            dependencies=["sharp"],
            forced_tier=ExecutionTier.TIER_1_ISOLATE
        )
        tier, _ = classifier.classify(spec_forced)
        self.assertEqual(tier, ExecutionTier.TIER_1_ISOLATE)

    async def test_tier_1_isolate_sub_3ms_execution(self):
        """Verifies that Tier 1 Isolates execute pure functions in <3ms warm latency."""
        def auth_middleware_fn(ctx):
            token = ctx["headers"].get("authorization", "")
            is_valid = token.startswith("Bearer valid_token")
            return {
                "authenticated": is_valid,
                "tenant_id": ctx["tenant_id"],
                "status": "authorized" if is_valid else "forbidden"
            }

        spec = FunctionSpec(name="auth_check", callable_fn=auth_middleware_fn, required_memory_mb=16)
        tier, _ = self.engine.register_function(spec)
        self.assertEqual(tier, ExecutionTier.TIER_1_ISOLATE)

        payload = ExecutionPayload(
            tenant_id="tenant_alpha",
            headers={"authorization": "Bearer valid_token_123"}
        )

        # Warm-up call
        await self.engine.execute("auth_check", payload)

        # Benchmark 50 warm executions
        latencies = []
        for _ in range(50):
            t0 = time.perf_counter()
            out = await self.engine.execute("auth_check", payload)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            latencies.append(elapsed_ms)

            self.assertEqual(out.status_code, 200)
            self.assertEqual(out.body["authenticated"], True)
            self.assertEqual(out.tier_used, ExecutionTier.TIER_1_ISOLATE)

        avg_latency = sum(latencies) / len(latencies)
        print(f"\n[Benchmark] Tier 1 Isolate Avg Latency: {avg_latency:.3f}ms (Target: <3.0ms)")
        self.assertLess(avg_latency, 3.0, "Tier 1 warm execution must average <3ms")

    async def test_tier_2_microvm_execution(self):
        """Verifies that Tier 2 executes heavy native binary workloads in sandboxed MicroVMs."""
        def heavy_image_transform(ctx):
            # Simulated native C++ image convolution (e.g. sharp/libvips)
            raw_data = ctx["body"].get("image_bytes_kb", 500)
            transformed_size = int(raw_data * 0.4)
            return {
                "status": "resized",
                "original_kb": raw_data,
                "compressed_kb": transformed_size,
                "filter_applied": "bicubic_sharpen",
                "native_modules": ctx["native_modules_loaded"]
            }

        spec = FunctionSpec(
            name="sharp_resize",
            callable_fn=heavy_image_transform,
            dependencies=["sharp@0.32.0"],
            required_memory_mb=128
        )
        tier, _ = self.engine.register_function(spec)
        self.assertEqual(tier, ExecutionTier.TIER_2_MICROVM)

        payload = ExecutionPayload(
            tenant_id="tenant_beta",
            body={"image_bytes_kb": 1024}
        )

        out = await self.engine.execute("sharp_resize", payload)
        self.assertEqual(out.status_code, 200)
        self.assertEqual(out.tier_used, ExecutionTier.TIER_2_MICROVM)
        self.assertEqual(out.body["compressed_kb"], 409)
        self.assertIn("sharp@0.32.0", out.body["native_modules"])
        self.assertGreater(out.memory_bytes, 100 * 1024 * 1024)  # Allocated >100MB in MicroVM


class TestOpenNextFrameworkAdapter(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.compute = DualTierComputeEngine()
        self.adapter = OpenNextAdapter(compute_engine=self.compute)

        # Mock Next.js 15/16 Manifests
        self.routes_manifest = {
            "version": 3,
            "staticRoutes": [
                {"page": "/", "regex": "^/(?:/)?$"},
                {"page": "/dashboard", "regex": "^/dashboard(?:/)?$"}
            ],
            "dynamicRoutes": [
                {
                    "page": "/api/users/[id]",
                    "regex": "^/api/users/([^/]+?)(?:/)?$",
                    "routeKeys": {"id": "1"}
                },
                {
                    "page": "/posts/[slug]",
                    "regex": "^/posts/([^/]+?)(?:/)?$",
                    "routeKeys": {"slug": "1"}
                }
            ]
        }

        self.server_actions_manifest = {
            "node": {
                "act_update_profile_987": {
                    "workers": {"app": "action_update_profile"},
                    "layer": "action"
                }
            },
            "edge": {
                "act_checkout_123": {
                    "workers": {"app": "action_checkout"},
                    "layer": "action"
                }
            }
        }

        self.prerender_manifest = {
            "version": 4,
            "routes": {
                "/docs/architecture": {
                    "initialRevalidateSeconds": 60,
                    "srcRoute": "/docs/[...slug]",
                    "dataRoute": "/_next/data/build/docs/architecture.json"
                }
            }
        }

        self.adapter.load_manifests_from_dict(
            routes_manifest=self.routes_manifest,
            server_actions_manifest=self.server_actions_manifest,
            prerender_manifest=self.prerender_manifest
        )

    async def test_route_resolution_and_parameter_extraction(self):
        """Verifies static, dynamic, and prerendered route resolution."""
        # 1. Static page route
        route, params, rtype = self.adapter.resolve_route("/dashboard")
        self.assertEqual(route, "/dashboard")
        self.assertEqual(rtype, NextRouteType.PAGE)

        # 2. Dynamic API route
        route, params, rtype = self.adapter.resolve_route("/api/users/usr_999")
        self.assertEqual(route, "/api/users/[id]")
        self.assertEqual(params.get("id"), "usr_999")
        self.assertEqual(rtype, NextRouteType.APP_ROUTE)

        # 3. Prerendered ISR Route
        route, params, rtype = self.adapter.resolve_route("/docs/architecture")
        self.assertEqual(route, "/docs/architecture")
        self.assertEqual(rtype, NextRouteType.STATIC)

    async def test_server_action_dispatching(self):
        """Verifies that requests with 'Next-Action' headers execute the matching Server Action."""
        def handle_checkout_action(ctx):
            items = ctx["body"].get("items", [])
            total = sum(i["price"] for i in items)
            return {
                "action": "checkout",
                "order_id": "ord_555",
                "total_usd": total,
                "status": "processed"
            }

        self.adapter.register_server_action("act_checkout_123", handle_checkout_action)

        req = ExecutionPayload(
            tenant_id="tenant_gamma",
            path="/checkout",
            method="POST",
            headers={"Next-Action": "act_checkout_123"},
            body={"items": [{"price": 25}, {"price": 75}]}
        )

        out = await self.adapter.handle_request(req)
        self.assertEqual(out.status_code, 200)
        self.assertEqual(out.headers.get("x-action-revalidated"), "1")
        self.assertEqual(out.headers.get("Content-Type"), "text/x-component")
        self.assertEqual(out.body["total_usd"], 100)
        self.assertEqual(out.body["order_id"], "ord_555")

    async def test_edge_middleware_interception_and_redirects(self):
        """Verifies edge middleware execution, header mutations, and redirects."""
        def auth_middleware(ctx):
            path = ctx["path"]
            if path.startswith("/admin") and not ctx["headers"].get("x-admin-key"):
                return {
                    "status_code": 307,
                    "headers": {"Location": "/login?error=unauthorized"},
                    "body": "Redirecting..."
                }
            return {
                "status_code": 200,
                "headers": {"x-middleware-tenant": ctx["tenant_id"]},
                "body": {}
            }

        self.adapter.register_middleware(auth_middleware, matchers=[r"^/admin.*"])

        # 1. Unauthenticated request to /admin -> Redirected 307
        unauth_req = ExecutionPayload(
            tenant_id="tenant_delta",
            path="/admin/settings",
            method="GET"
        )
        redirect_out = await self.adapter.handle_request(unauth_req)
        self.assertEqual(redirect_out.status_code, 307)
        self.assertEqual(redirect_out.headers.get("Location"), "/login?error=unauthorized")

        # 2. Authenticated request to /admin -> Middleware passes and injects headers
        def admin_settings_handler(ctx):
            return {"page": "admin_settings", "success": True}

        self.adapter.register_route_handler("/admin/settings", "GET", admin_settings_handler)

        auth_req = ExecutionPayload(
            tenant_id="tenant_delta",
            path="/admin/settings",
            method="GET",
            headers={"x-admin-key": "secret_key_123"}
        )
        ok_out = await self.adapter.handle_request(auth_req)
        self.assertEqual(ok_out.status_code, 200)
        self.assertEqual(ok_out.headers.get("x-middleware-tenant"), "tenant_delta")
        self.assertEqual(ok_out.body["page"], "admin_settings")

    async def test_isr_static_page_caching(self):
        """Verifies serving prerendered static pages with cache headers."""
        req = ExecutionPayload(
            tenant_id="tenant_epsilon",
            path="/docs/architecture",
            method="GET"
        )

        out = await self.adapter.handle_request(req)
        self.assertEqual(out.status_code, 200)
        self.assertEqual(out.headers.get("X-Nexus-Cache"), "HIT")
        self.assertIn("Pre-rendered /docs/architecture", out.body)


if __name__ == "__main__":
    unittest.main()
