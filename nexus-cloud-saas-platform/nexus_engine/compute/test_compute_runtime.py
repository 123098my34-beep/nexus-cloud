"""
Comprehensive Unit & Stress Test Suite for Nexus Edge Compute & Micro-Isolate Engine.
Verifies:
1. Sub-5ms function invocation & warm-start performance.
2. Timeout cancellation for hanging/slow edge handlers.
3. Idempotency middleware preventing duplicate state mutations.
4. Concurrent high-throughput request dispatching under load.
5. Co-located multi-tenant database isolation.
6. AST security boundary enforcement.
7. Background worker lifecycle.
8. CORS preflight & parameterized path routing.
9. Memory limit enforcement.
10. Concurrency quota 429 rejection.
"""

import asyncio
import time
import unittest
from typing import Dict, Any

from nexus_engine.compute.function_sandbox import (
    FunctionSandbox,
    ExecutionContext,
    HttpRequest,
    HttpResponse,
    TenantDatabaseConnection,
    SecurityViolationError,
    MemoryLimitExceededError,
)
from nexus_engine.compute.runtime_manager import (
    MicroRuntimeManager,
    RuntimeMetrics,
)
from nexus_engine.compute.route_dispatcher import (
    RouteDispatcher,
)


class TestNexusComputeRuntime(unittest.IsolatedAsyncioTestCase):

    async def asyncSetUp(self):
        self.runtime = MicroRuntimeManager(
            default_timeout_ms=1000,
            default_concurrency_per_tenant=50,
            prewarm_pool_size=4
        )
        self.dispatcher = RouteDispatcher(self.runtime)

    # -------------------------------------------------------------
    # 1. Zero-Cold-Start & Sub-5ms Latency Benchmarks
    # -------------------------------------------------------------
    async def test_sub_5ms_warm_invocation(self):
        """Verify warm serverless function invocations achieve sub-5ms execution latency."""
        def fast_ping(ctx: ExecutionContext):
            return {"status": "ok", "tenant": ctx.tenant_id, "timestamp": time.time()}

        self.runtime.register_function("fast_ping", fast_ping)
        self.dispatcher.add_route("GET", "/api/v1/ping", "fast_ping")

        req = HttpRequest(method="GET", path="/api/v1/ping", tenant_id="tenant_alpha")

        # Warm-up call
        res_warm = await self.dispatcher.dispatch(req)
        self.assertEqual(res_warm.status_code, 200)

        # Benchmark 100 consecutive invocations
        latencies = []
        for _ in range(100):
            t0 = time.perf_counter()
            res = await self.dispatcher.dispatch(req)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            latencies.append(elapsed_ms)
            self.assertEqual(res.status_code, 200)

        p50 = sorted(latencies)[len(latencies) // 2]
        avg_lat = sum(latencies) / len(latencies)

        print(f"\n[Benchmark] Invocations: 100 | Avg: {avg_lat:.3f}ms | P50: {p50:.3f}ms | Min: {min(latencies):.3f}ms")
        self.assertLess(avg_lat, 5.0, f"Average latency {avg_lat:.3f}ms exceeded 5.0ms threshold")
        self.assertLess(p50, 5.0, f"P50 latency {p50:.3f}ms exceeded 5.0ms threshold")

    # -------------------------------------------------------------
    # 2. Timeout Cancellation for Hanging / Slow Handlers
    # -------------------------------------------------------------
    async def test_timeout_cancellation(self):
        """Verify functions running beyond configured timeout are cancelled and return 504 Gateway Timeout."""
        async def slow_hanging_handler(ctx: ExecutionContext):
            await asyncio.sleep(2.0)  # Exceeds 200ms timeout
            return {"status": "should_not_reach"}

        self.runtime.register_function("slow_handler", slow_hanging_handler)

        req = HttpRequest(method="POST", path="/api/v1/slow", tenant_id="tenant_alpha")
        t0 = time.perf_counter()
        res = await self.runtime.execute_function(
            function_name="slow_handler",
            request=req,
            timeout_ms=200  # Strict 200ms timeout
        )
        duration_ms = (time.perf_counter() - t0) * 1000.0

        self.assertEqual(res.status_code, 504)
        self.assertEqual(res.error, "FunctionTimeoutError")
        self.assertLess(duration_ms, 400.0, f"Timeout took too long: {duration_ms}ms")
        self.assertIn("timed out after 200ms", res.body["error"])

    # -------------------------------------------------------------
    # 3. Idempotency Middleware Deduplication & Side-Effect Prevention
    # -------------------------------------------------------------
    async def test_idempotency_middleware_deduplication(self):
        """Verify idempotency key prevents duplicate database inserts and side-effects."""
        call_count = {"value": 0}

        def order_creation_handler(ctx: ExecutionContext):
            call_count["value"] += 1
            # Insert into co-located database
            record = ctx.db.insert("orders", {
                "amount": ctx.request.body.get("amount"),
                "order_ref": ctx.request.body.get("order_ref")
            })
            return {"order_id": record["id"], "amount": record["amount"], "execution_count": call_count["value"]}

        self.runtime.register_function("create_order", order_creation_handler)
        self.dispatcher.add_route("POST", "/api/v1/orders", "create_order")

        idempotency_key = "idem_tx_998877"
        req1 = HttpRequest(
            method="POST",
            path="/api/v1/orders",
            headers={"Idempotency-Key": idempotency_key},
            body={"amount": 4900, "order_ref": "REF-001"},
            tenant_id="tenant_beta"
        )

        # First Call -> Executes side-effect
        res1 = await self.dispatcher.dispatch(req1)
        self.assertEqual(res1.status_code, 200)
        self.assertEqual(call_count["value"], 1)
        first_order_id = res1.body["order_id"]

        # Second Call with identical Idempotency-Key -> Returns cached response, NO re-execution
        req2 = HttpRequest(
            method="POST",
            path="/api/v1/orders",
            headers={"Idempotency-Key": idempotency_key},
            body={"amount": 4900, "order_ref": "REF-001"},
            tenant_id="tenant_beta"
        )
        res2 = await self.dispatcher.dispatch(req2)
        self.assertEqual(res2.status_code, 200)
        self.assertEqual(res2.headers.get("X-Idempotency-Hit"), "true")
        self.assertEqual(res2.body["order_id"], first_order_id)
        self.assertEqual(call_count["value"], 1, "Side effect re-executed despite Idempotency-Key!")

        # Verify DB only contains 1 record
        db = self.runtime.get_or_create_db("tenant_beta")
        orders = db.query("orders")
        self.assertEqual(len(orders), 1)

    async def test_concurrent_idempotency_conflict_detection(self):
        """Verify concurrent in-flight requests with same idempotency key return 409 Conflict."""
        async def slow_create_handler(ctx: ExecutionContext):
            await asyncio.sleep(0.05)
            return {"status": "created"}

        self.runtime.register_function("slow_create", slow_create_handler)
        self.dispatcher.add_route("POST", "/api/v1/slow_create", "slow_create")

        idempotency_key = "idem_concurrent_123"
        req1 = HttpRequest(
            method="POST",
            path="/api/v1/slow_create",
            headers={"Idempotency-Key": idempotency_key},
            tenant_id="tenant_gamma"
        )
        req2 = HttpRequest(
            method="POST",
            path="/api/v1/slow_create",
            headers={"Idempotency-Key": idempotency_key},
            tenant_id="tenant_gamma"
        )

        # Launch two requests concurrently
        res1, res2 = await asyncio.gather(
            self.dispatcher.dispatch(req1),
            self.dispatcher.dispatch(req2)
        )

        status_codes = {res1.status_code, res2.status_code}
        self.assertIn(200, status_codes)
        self.assertIn(409, status_codes)

    # -------------------------------------------------------------
    # 4. High-Concurrency Stress Test
    # -------------------------------------------------------------
    async def test_high_concurrency_stress_load(self):
        """Verify the runtime handles 100 concurrent asynchronous requests without loss or crash."""
        async def compute_handler(ctx: ExecutionContext):
            item_id = ctx.request.body.get("item_id")
            # Fast in-memory state accumulation
            ctx.db.insert("events", {"item_id": item_id, "time": time.time()})
            return {"item_id": item_id, "processed": True}

        self.runtime.register_function("stress_compute", compute_handler)
        self.dispatcher.add_route("POST", "/api/v1/events", "stress_compute")

        concurrency_count = 100
        requests = [
            HttpRequest(
                method="POST",
                path="/api/v1/events",
                body={"item_id": i},
                tenant_id=f"tenant_{i % 10}"  # 10 distinct tenants
            )
            for i in range(concurrency_count)
        ]

        t0 = time.perf_counter()
        results = await asyncio.gather(*(self.dispatcher.dispatch(r) for r in requests))
        total_time_ms = (time.perf_counter() - t0) * 1000.0

        success_count = sum(1 for r in results if r.status_code == 200)
        self.assertEqual(success_count, concurrency_count)

        summary = self.runtime.metrics.get_summary()
        print(f"\n[Stress Test] 100 Concurrent Requests Total Time: {total_time_ms:.2f}ms | Avg per req: {summary['avg_latency_ms']}ms")
        self.assertEqual(summary["total"], concurrency_count)

    # -------------------------------------------------------------
    # 5. Co-Located Multi-Tenant Isolation & Security Boundaries
    # -------------------------------------------------------------
    async def test_multi_tenant_database_isolation(self):
        """Verify strict row isolation between tenant database connections."""
        def tenant_writer(ctx: ExecutionContext):
            doc = ctx.request.body
            ctx.db.insert("secrets_store", doc)
            return {"inserted": True}

        def tenant_reader(ctx: ExecutionContext):
            items = ctx.db.query("secrets_store")
            return {"items": items}

        self.runtime.register_function("write_doc", tenant_writer)
        self.runtime.register_function("read_doc", tenant_reader)
        self.dispatcher.add_route("POST", "/api/v1/docs", "write_doc")
        self.dispatcher.add_route("GET", "/api/v1/docs", "read_doc")

        # Tenant 1 writes doc
        await self.dispatcher.dispatch(HttpRequest(
            method="POST",
            path="/api/v1/docs",
            body={"data": "tenant_1_classified"},
            tenant_id="tenant_1"
        ))

        # Tenant 2 writes doc
        await self.dispatcher.dispatch(HttpRequest(
            method="POST",
            path="/api/v1/docs",
            body={"data": "tenant_2_classified"},
            tenant_id="tenant_2"
        ))

        # Tenant 1 reads -> Must ONLY see Tenant 1 data
        res1 = await self.dispatcher.dispatch(HttpRequest(
            method="GET",
            path="/api/v1/docs",
            tenant_id="tenant_1"
        ))
        self.assertEqual(res1.status_code, 200)
        t1_items = res1.body["items"]
        self.assertEqual(len(t1_items), 1)
        self.assertEqual(t1_items[0]["data"], "tenant_1_classified")
        self.assertEqual(t1_items[0]["tenant_id"], "tenant_1")

        # Tenant 2 reads -> Must ONLY see Tenant 2 data
        res2 = await self.dispatcher.dispatch(HttpRequest(
            method="GET",
            path="/api/v1/docs",
            tenant_id="tenant_2"
        ))
        self.assertEqual(res2.status_code, 200)
        t2_items = res2.body["items"]
        self.assertEqual(len(t2_items), 1)
        self.assertEqual(t2_items[0]["data"], "tenant_2_classified")
        self.assertEqual(t2_items[0]["tenant_id"], "tenant_2")

    # -------------------------------------------------------------
    # 6. AST Security Violation Checks
    # -------------------------------------------------------------
    async def test_ast_security_violations(self):
        """Verify dynamic scripts attempting dangerous imports or calls are rejected at registration time."""
        sandbox = FunctionSandbox()

        # Reject import os
        malicious_script_1 = "import os\ndef handler(ctx): return os.getcwd()"
        with self.assertRaises(SecurityViolationError):
            sandbox.register_script("bad_script_1", malicious_script_1)

        # Reject subprocess
        malicious_script_2 = "from subprocess import Popen\ndef handler(ctx): return 'ok'"
        with self.assertRaises(SecurityViolationError):
            sandbox.register_script("bad_script_2", malicious_script_2)

        # Reject eval
        malicious_script_3 = "def handler(ctx): return eval('1+1')"
        with self.assertRaises(SecurityViolationError):
            sandbox.register_script("bad_script_3", malicious_script_3)

        # Safe script registration and execution
        safe_script = """
def handler(ctx):
    val = sum([1, 2, 3, 4, 5])
    return {"calculated_sum": val, "tenant": ctx.tenant_id}
"""
        sandbox.register_script("safe_calc", safe_script)
        db = TenantDatabaseConnection(tenant_id="tenant_safe")
        ctx = ExecutionContext(
            tenant_id="tenant_safe",
            request=HttpRequest(),
            db=db
        )
        res = await sandbox.execute("safe_calc", ctx)
        self.assertTrue(res.success)
        self.assertEqual(res.body["calculated_sum"], 15)

    # -------------------------------------------------------------
    # 7. Background Worker Execution Lifecycle
    # -------------------------------------------------------------
    async def test_background_worker_dispatch(self):
        """Verify asynchronous background tasks transition through PENDING -> RUNNING -> COMPLETED."""
        async def async_worker(ctx: ExecutionContext):
            await asyncio.sleep(0.05)
            ctx.db.insert("worker_audit", {"job": "completed_successfully"})
            return {"job_status": "done"}

        self.runtime.register_function("async_worker", async_worker)

        req = HttpRequest(tenant_id="tenant_worker")
        task = self.runtime.dispatch_background_task("async_worker", req)

        self.assertIn(task.status, {"PENDING", "RUNNING"})

        # Wait for completion
        await asyncio.sleep(0.1)

        task_after = self.runtime.get_background_task(task.task_id)
        self.assertIsNotNone(task_after)
        self.assertEqual(task_after.status, "COMPLETED")
        self.assertTrue(task_after.result.success)
        self.assertEqual(task_after.result.body["job_status"], "done")

        # Verify DB entry
        db = self.runtime.get_or_create_db("tenant_worker")
        self.assertEqual(len(db.query("worker_audit")), 1)

    # -------------------------------------------------------------
    # 8. CORS Preflight & Parameterized Path Routing
    # -------------------------------------------------------------
    async def test_cors_and_parameterized_routing(self):
        """Verify OPTIONS preflight returns 204 and parameterized routes extract path variables."""
        def user_lookup(ctx: ExecutionContext, params: Dict[str, str]):
            return {
                "organization_id": params.get("org_id"),
                "member_id": params.get("member_id"),
                "caller_role": ctx.request.auth_context.get("role")
            }

        self.runtime.register_function("get_member", user_lookup)
        self.dispatcher.add_route("GET", "/api/v1/orgs/:org_id/members/:member_id", "get_member")

        # Test CORS preflight OPTIONS
        options_req = HttpRequest(
            method="OPTIONS",
            path="/api/v1/orgs/org_99/members/usr_42"
        )
        options_res = await self.dispatcher.dispatch(options_req)
        self.assertEqual(options_res.status_code, 204)
        self.assertEqual(options_res.headers.get("Access-Control-Allow-Origin"), "*")

        # Test Parameterized GET with Bearer Auth
        get_req = HttpRequest(
            method="GET",
            path="/api/v1/orgs/org_99/members/usr_42",
            headers={"Authorization": "Bearer secret_jwt_token_123"},
            tenant_id="org_99"
        )
        get_res = await self.dispatcher.dispatch(get_req)
        self.assertEqual(get_res.status_code, 200)
        self.assertEqual(get_res.body["organization_id"], "org_99")
        self.assertEqual(get_res.body["member_id"], "usr_42")
        self.assertEqual(get_res.body["caller_role"], "authenticated")

    # -------------------------------------------------------------
    # 9. Memory Limit Exceeded & Concurrency Quota Rejection
    # -------------------------------------------------------------
    async def test_memory_limit_exceeded(self):
        """Verify functions allocating beyond configured memory limits are terminated with 413 Payload Too Large."""
        # Restrict sandbox to 2MB limit
        strict_sandbox = FunctionSandbox(memory_limit_bytes=2 * 1024 * 1024)

        def oom_handler(ctx: ExecutionContext):
            # Allocate 10MB byte array
            ctx.log("Allocating large buffer...")
            large_buffer = bytearray(10 * 1024 * 1024)
            return {"len": len(large_buffer)}

        strict_sandbox.register_handler("oom_fn", oom_handler)
        ctx = ExecutionContext(
            tenant_id="tenant_mem",
            request=HttpRequest(),
            db=TenantDatabaseConnection(tenant_id="tenant_mem")
        )

        res = await strict_sandbox.execute("oom_fn", ctx)
        self.assertFalse(res.success)
        self.assertEqual(res.status_code, 413)
        self.assertIn("MemoryLimitExceededError", res.error)

    async def test_tenant_concurrency_quota_rejection(self):
        """Verify requests exceeding tenant concurrent execution quota are rejected with 429 Too Many Requests."""
        # Create runtime with concurrency limit of 2 for testing
        limited_runtime = MicroRuntimeManager(
            default_timeout_ms=1000,
            default_concurrency_per_tenant=2
        )

        async def blocking_task(ctx: ExecutionContext):
            await asyncio.sleep(0.05)
            return {"status": "ok"}

        limited_runtime.register_function("blocking", blocking_task)

        req1 = HttpRequest(tenant_id="tenant_limited")
        req2 = HttpRequest(tenant_id="tenant_limited")
        req3 = HttpRequest(tenant_id="tenant_limited")
        req4 = HttpRequest(tenant_id="tenant_limited")

        # Launch 4 requests where concurrency quota is 2
        results = await asyncio.gather(
            limited_runtime.execute_function("blocking", req1),
            limited_runtime.execute_function("blocking", req2),
            limited_runtime.execute_function("blocking", req3),
            limited_runtime.execute_function("blocking", req4)
        )

        statuses = [r.status_code for r in results]
        self.assertIn(429, statuses, "Expected at least one request to receive 429 Concurrency Quota Exceeded")


if __name__ == "__main__":
    unittest.main()
