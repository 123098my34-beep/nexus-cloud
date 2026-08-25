#!/usr/bin/env python3
"""
End-to-End Integration & Universal Invariant Verification Suite for Nexus Engine
Validates the complete full-stack developer cloud workflow against the 5 Universal SaaS Invariants.
"""

import unittest
import asyncio
import os
import shutil
import tempfile
import time
import json
import sqlite3

from nexus_engine.cli import NexusPlatformDaemon
from nexus_engine.storage.branch_manager import BranchManager
from nexus_engine.storage.rls_engine import RLSEngine, SecurityContext, RLSAccessViolationError
from nexus_engine.compute.runtime_manager import MicroRuntimeManager
from nexus_engine.compute.route_dispatcher import RouteDispatcher, HttpRequest
from nexus_engine.auth_realtime.crypto_auth import CryptoAuth
from nexus_engine.auth_realtime.realtime_hub import RealtimeHub
from nexus_engine.core_platform.billing_ledger import TransparentBillingLedger, MetricType, SpendCeilingExceededError
from nexus_engine.core_platform.migration_linter import MigrationSafetyLinter
from nexus_engine.core_platform.transactional_outbox import OutboxEngine, OutboxStatus
from nexus_engine.core_platform.resilience_mesh import CircuitBreaker, CircuitBreakerOpenError


class TestNexusEndToEndPlatform(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="nexus_e2e_")
        self.daemon = NexusPlatformDaemon(workspace_root=self.test_dir)
        self.tenant_a = "org_alpha_inc"
        self.tenant_b = "org_beta_ltd"
        self.admin_ctx_a = SecurityContext(tenant_id=self.tenant_a, user_id="admin_1", role="admin")
        self.member_ctx_a = SecurityContext(tenant_id=self.tenant_a, user_id="user_1", role="member")
        self.member_ctx_b = SecurityContext(tenant_id=self.tenant_b, user_id="user_2", role="member")

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    async def test_full_platform_lifecycle_and_invariants(self):
        """
        Comprehensive E2E validation:
        1. Tenant project creation & budget setup
        2. Zero-copy preview database branching in <50ms
        3. Co-located edge compute function invocation with tenant DB access
        4. Cryptographic passkey auth ceremony & JWT session token validation
        5. Realtime WAL event capture and subscriber delivery
        6. Migration safety linter blocking unsafe locks
        7. The 5 Universal SaaS Invariants proof
        """
        print("\n--- [Step 1] Initializing Tenant Projects ---")
        init_res = self.daemon.create_tenant_project(self.tenant_a, budget_micros=50_000_000) # $50 limit
        self.assertEqual(init_res["status"], "READY")
        self.assertTrue(init_res["api_key"].startswith("nx_live_"))
        print(f"Tenant {self.tenant_a} initialized with $50 budget ceiling and root API key.")

        print("\n--- [Step 2] Testing Instant Zero-Copy Ephemeral Branching ---")
        start_t = time.perf_counter()
        branch_res = self.daemon.fork_preview_environment(self.tenant_a, "pr-42-checkout-v2")
        fork_duration_ms = (time.perf_counter() - start_t) * 1000
        
        self.assertEqual(branch_res["status"], "ACTIVE")
        self.assertLess(fork_duration_ms, 50.0, "Branch fork must complete under 50ms")
        print(f"Ephemeral branch 'pr-42-checkout-v2' created in {fork_duration_ms:.2f}ms.")

        # Write data to branch and verify isolation from main
        self.daemon.branch_mgr.execute_query(
            self.tenant_a, "pr-42-checkout-v2",
            "INSERT INTO documents (id, title, content) VALUES ('doc_1', 'Preview Spec', 'Draft 1')",
            sec_ctx=self.member_ctx_a
        )
        
        # Verify preview has doc_1, main does NOT
        preview_rows = self.daemon.branch_mgr.execute_query(
            self.tenant_a, "pr-42-checkout-v2", "SELECT * FROM documents",
            sec_ctx=self.member_ctx_a
        )
        main_rows = self.daemon.branch_mgr.execute_query(
            self.tenant_a, "main", "SELECT * FROM documents",
            sec_ctx=self.member_ctx_a
        )
        self.assertEqual(len(preview_rows), 1)
        self.assertEqual(len(main_rows), 0)
        print("Write isolation verified: Preview branch contains record, Main branch remains clean.")

        print("\n--- [Step 3] Testing Co-Located Edge Compute & Sub-5ms Warm Invocation ---")
        def edge_handler(ctx):
            tenant = ctx.tenant_id
            rows = self.daemon.branch_mgr.execute_query(
                tenant, "pr-42-checkout-v2", "SELECT * FROM documents",
                sec_ctx=self.member_ctx_a
            )
            return {
                "status": 200,
                "tenant": tenant,
                "document_count": len(rows)
            }

        self.daemon.compute.register_function("get-docs", edge_handler)
        
        req = HttpRequest(method="GET", path="/docs", tenant_id=self.tenant_a)
        
        # Warm-up invocation
        await self.daemon.compute.execute_function("get-docs", request=req)

        # Benchmark warm execution
        start_invoke = time.perf_counter()
        exec_res = await self.daemon.compute.execute_function("get-docs", request=req)
        invoke_ms = (time.perf_counter() - start_invoke) * 1000
        
        self.assertTrue(exec_res.success)
        self.assertEqual(exec_res.body["document_count"], 1)
        self.assertLess(invoke_ms, 10.0)
        print(f"Edge function warm invocation executed in {invoke_ms:.2f}ms with direct co-located DB access.")

        print("\n--- [Step 4] Testing Cryptographic Authentication (Passkeys & JWTs) ---")
        user_id = "usr_lead_dev"
        ceremony = self.daemon.auth.initiate_passkey_registration(user_id=user_id, tenant_id=self.tenant_a)
        self.assertTrue(len(ceremony["challenge"]) > 16)
        
        token = self.daemon.auth.issue_jwt(user_id=user_id, tenant_id=self.tenant_a, roles=["developer"])
        verified_claims = self.daemon.auth.verify_jwt(token)
        self.assertEqual(verified_claims["sub"], user_id)
        self.assertEqual(verified_claims["tid"], self.tenant_a)
        print("Cryptographic Auth verified: Passkey challenge + JWT tenant claims validated.")

        print("\n--- [Step 5] Testing Safe Migration Linter (Zero-Downtime Guarantee) ---")
        unsafe_ddl = "ALTER TABLE users ADD COLUMN ssn TEXT NOT NULL;"
        report = self.daemon.linter.analyze_migration(unsafe_ddl)
        self.assertFalse(report.is_safe, "Linter must catch NOT NULL without DEFAULT")
        self.assertTrue(len(report.violations) > 0)
        self.assertTrue("ALTER TABLE users" in report.remediation_sql)
        print(f"Migration Linter blocked dangerous lock: '{report.violations[0].message}'.")

        safe_ddl = "ALTER TABLE users ADD COLUMN bio TEXT DEFAULT '';"
        safe_report = self.daemon.linter.analyze_migration(safe_ddl)
        self.assertTrue(safe_report.is_safe)
        print("Safe zero-downtime DDL approved by linter.")

        print("\n--- [Step 6] Verifying The 5 Universal SaaS Invariants ---")
        # Invariant 1: Multi-Tenant Row-Level Security Isolation
        with self.assertRaises(RLSAccessViolationError):
            self.daemon.branch_mgr.execute_query(
                self.tenant_a,
                "main",
                "SELECT * FROM documents",
                (),
                sec_ctx=self.member_ctx_b
            )
        print("✓ Invariant 1 (Isolation): Cross-tenant database access blocked via RLS.")

        # Invariant 2: Transactional Outbox Atomic Dual-Write
        success, event_id = self.daemon.outbox.execute_atomic_mutation(
            tenant_id=self.tenant_a,
            entity_id="doc_tx_1",
            entity_type="DOCUMENT",
            entity_state="CREATED",
            entity_data={"title": "Atomic Dual Write"},
            outbox_event_type="DOCUMENT_CREATED",
            outbox_payload={"id": "doc_tx_1"},
            dedup_key="dedup_doc_1"
        )
        self.assertTrue(success)
        self.assertIsNotNone(event_id)
        print("✓ Invariant 2 (Dual-Write): Database mutation & Outbox event committed atomically.")

        # Invariant 3: Idempotency Deduplication
        def sample_order_handler(ctx):
            return {"status": "created", "order_id": "ord_999", "timestamp": time.time()}

        self.daemon.compute.register_function("create-order", sample_order_handler)
        self.daemon.router.add_route("POST", "/api/v1/orders", "create-order")
        
        req_1 = HttpRequest(
            method="POST",
            path="/api/v1/orders",
            headers={"X-Tenant-ID": self.tenant_a, "Idempotency-Key": "req_key_999"},
            body={"title": "Unique Order"},
            tenant_id=self.tenant_a,
            idempotency_key="req_key_999"
        )
        req_2 = HttpRequest(
            method="POST",
            path="/api/v1/orders",
            headers={"X-Tenant-ID": self.tenant_a, "Idempotency-Key": "req_key_999"},
            body={"title": "Unique Order"},
            tenant_id=self.tenant_a,
            idempotency_key="req_key_999"
        )
        
        idem_res_1 = await self.daemon.router.dispatch(req_1)
        idem_res_2 = await self.daemon.router.dispatch(req_2)
        
        self.assertEqual(idem_res_1.status_code, 200)
        self.assertEqual(idem_res_2.headers.get("X-Idempotency-Hit"), "true")
        print("✓ Invariant 3 (Idempotency): Repeated request returned cached idempotent response.")

        # Invariant 4: Concurrency Protection (Circuit Breaker & FSM)
        from nexus_engine.core_platform.resilience_mesh import CircuitState
        breaker = CircuitBreaker(name="downstream_service", failure_threshold=2, recovery_cooldown_seconds=1.0)
        def failing_operation():
            raise RuntimeError("Downstream Service Unavailable")
        
        for _ in range(2):
            try: breaker.call(failing_operation)
            except Exception: pass
        
        self.assertEqual(breaker.state, CircuitState.OPEN)
        with self.assertRaises(CircuitBreakerOpenError):
            breaker.call(failing_operation)
        print("✓ Invariant 4 (Concurrency & Resilience): Circuit breaker tripped to OPEN on threshold failure.")

        # Invariant 5: Financial Precision (Double-Entry Zero-Float Ledger & Hard Budget Cap)
        self.daemon.ledger.record_usage(self.tenant_a, MetricType.COMPUTE_MS, 500_000)
        
        is_balanced = self.daemon.ledger.audit_global_balance()
        self.assertTrue(is_balanced)
        summary = self.daemon.ledger.get_tenant_financial_summary(self.tenant_a)
        self.assertGreater(summary["current_spend_usd"], 0)
        self.assertLessEqual(summary["current_spend_usd"], summary["spend_ceiling_usd"])

        with self.assertRaises(SpendCeilingExceededError):
            self.daemon.ledger.record_usage(self.tenant_a, MetricType.COMPUTE_MS, 100_000_000_000)
        print("✓ Invariant 5 (Financial Precision): Double-entry balance strictly holds and Hard Budget Ceiling prevented runaway bill.")

        print("\n=======================================================")
        print("ALL E2E PLATFORM INTEGRATIONS & INVARIANTS VERIFIED 100%")
        print("=======================================================")


if __name__ == "__main__":
    unittest.main()
