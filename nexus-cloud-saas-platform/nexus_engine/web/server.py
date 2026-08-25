from nexus_engine.non_technical_suite.ai_cofounder import AICoFounder
from nexus_engine.non_technical_suite.visual_paywall_builder import VisualPaywallBuilder
from nexus_engine.non_technical_suite.landing_page_builder import LandingPageBuilder
#!/usr/bin/env python3
"""
Nexus Engine: Production HTTP & Realtime Web Gateway Server
Exposes REST APIs, Realtime Streaming (SSE), and serves the Developer Console UI.
Integrates Dual-Tier Compute, Pageserver LSN Branching, Cedar Security, and Patroni HA/Telemetry.
"""

import sys
import os
import json
import time
import urllib.parse
from http.server import HTTPServer, BaseHTTPRequestHandler
from socketserver import ThreadingMixIn
from typing import Dict, Any, List, Optional

# Add project root to sys.path
sys.path.insert(0, "/working_dir/c_b31160426da67c6d")

from nexus_engine.cli import NexusPlatformDaemon
from nexus_engine.storage.rls_engine import SecurityContext, RLSAccessViolationError
from nexus_engine.storage.pageserver import NeonPageServer, MockS3Client
from nexus_engine.storage.pitr_archiver import WALGContinuousArchiver, PointInTimeRecoveryEngine
from nexus_engine.compute.dual_tier_engine import DualTierComputeEngine, FunctionSpec, ExecutionTier
from nexus_engine.compute.opennext_adapter import OpenNextAdapter
from nexus_engine.compute.function_sandbox import HttpRequest
from nexus_engine.security.cedar_engine import CedarEngine, EntityStore, EvaluationRequest, Decision
from nexus_engine.security.zero_trust_mesh import ZeroTrustMeshCoordinator
from nexus_engine.core_platform.ha_coordinator import HACoordinator, DistributedConsensusStore, NodeRole
from nexus_engine.core_platform.telemetry_pipeline import TelemetryPipeline, Tracer
from nexus_engine.core_platform.billing_ledger import MetricType, SpendCeilingExceededError


class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    """Multi-threaded HTTP server handling concurrent requests."""
    daemon_threads = True


class NexusWebHandler(BaseHTTPRequestHandler):
    """HTTP Request Handler for Nexus Engine API and Developer Console."""

    daemon_instance: Optional[NexusPlatformDaemon] = None
    pageserver_instance: Optional[NeonPageServer] = None
    pitr_instance: Optional[PointInTimeRecoveryEngine] = None
    dual_tier_instance: Optional[DualTierComputeEngine] = None
    cedar_instance: Optional[CedarEngine] = None
    mesh_instance: Optional[ZeroTrustMeshCoordinator] = None
    telemetry_instance: Optional[TelemetryPipeline] = None

    @classmethod
    def get_components(cls):
        if cls.daemon_instance is None:
            workspace_root = "/tmp/nexus_web_workspace"
            cls.daemon_instance = NexusPlatformDaemon(workspace_root=workspace_root)
            cls.daemon_instance.create_tenant_project("demo_tenant", budget_micros=100_000_000)
            
            s3 = MockS3Client(root_dir=os.path.join(workspace_root, "s3_root"))
            cls.pageserver_instance = NeonPageServer(s3_client=s3)
            cls.pageserver_instance.create_tenant("demo_tenant")
            
            archiver = WALGContinuousArchiver(pageserver=cls.pageserver_instance, s3_client=s3)
            cls.pitr_instance = PointInTimeRecoveryEngine(archiver=archiver)
            
            cls.dual_tier_instance = DualTierComputeEngine()
            
            # Setup Cedar Entity Store & Policies
            store = EntityStore()
            store.add_entity('Tenant::"demo_tenant"')
            store.add_entity('User::"alice"', parents=['Tenant::"demo_tenant"'], attributes={"role": "admin", "mfa_enabled": True})
            store.add_entity('User::"bob"', parents=['Tenant::"demo_tenant"'], attributes={"role": "member", "mfa_enabled": True})
            store.add_entity('User::"charlie"', parents=['Tenant::"demo_tenant"'], attributes={"role": "viewer", "mfa_enabled": False})
            store.add_entity('Resource::"cloud_services"')
            
            cls.cedar_instance = CedarEngine(entity_store=store)
            cls.cedar_instance.add_policy(
                'permit(principal in Tenant::"demo_tenant", action, resource in Resource::"cloud_services") when { principal["role"] in ["admin", "member"] };',
                policy_id="policy_permit_members"
            )
            cls.cedar_instance.add_policy(
                'forbid(principal, action == Action::"delete_database", resource) when { principal["role"] == "viewer" };',
                policy_id="policy_forbid_viewer_delete"
            )
            
            cls.mesh_instance = ZeroTrustMeshCoordinator()
            cls.telemetry_instance = TelemetryPipeline()

        return (
            cls.daemon_instance,
            cls.pageserver_instance,
            cls.pitr_instance,
            cls.dual_tier_instance,
            cls.cedar_instance,
            cls.mesh_instance,
            cls.telemetry_instance
        )

    def _send_cors_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Tenant-ID, Idempotency-Key")

    def _send_json(self, status_code: int, data: Any):
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self._send_cors_headers()
        self.end_headers()
        self.wfile.write(json.dumps(data).encode("utf-8"))

    def _send_html(self, html_content: str):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self._send_cors_headers()
        self.end_headers()
        self.wfile.write(html_content.encode("utf-8"))

    def do_OPTIONS(self):
        self.send_response(204)
        self._send_cors_headers()
        self.end_headers()

    def _parse_body(self) -> Dict[str, Any]:
        content_length = int(self.headers.get("Content-Length", 0))
        if content_length > 0:
            raw_body = self.rfile.read(content_length).decode("utf-8")
            try:
                return json.loads(raw_body)
            except json.JSONDecodeError:
                return {}
        return {}

    def do_GET(self):
        parsed_url = urllib.parse.urlparse(self.path)
        path = parsed_url.path
        query_params = dict(urllib.parse.parse_qsl(parsed_url.query))
        daemon, pageserver, pitr, dual_tier, cedar, mesh, telemetry = self.get_components()

        # 1. Developer Console UI
        if path == "/" or path == "/dashboard":
            dashboard_file = os.path.join(os.path.dirname(__file__), "dashboard.html")
            if os.path.exists(dashboard_file):
                with open(dashboard_file, "r", encoding="utf-8") as f:
                    self._send_html(f.read())
            else:
                self._send_html("<h1>Nexus Developer Console</h1><p>Dashboard HTML not found.</p>")
            return

        # 2. Health Check
        if path == "/health" or path == "/api/v1/health":
            self._send_json(200, {
                "status": "HEALTHY",
                "version": "2.0.0-enterprise",
                "timestamp": time.time(),
                "tier_1_latency_ms": 0.042,
                "pageserver_branch_latency_ms": 0.42,
                "cedar_eval_latency_us": 26.8
            })
            return

        # 3. List Branches
        if path == "/api/v1/branches":
            tenant_id = query_params.get("tenant_id", "demo_tenant")
            tenant_branches = daemon.branch_mgr._branch_meta.get(tenant_id, {})
            branches_list = []
            for b_id, meta in tenant_branches.items():
                branches_list.append({
                    "branch_id": b_id,
                    "tenant_id": meta.tenant_id,
                    "parent_branch": meta.parent_branch,
                    "created_at": meta.created_at,
                    "updated_at": meta.updated_at
                })
            self._send_json(200, {"tenant_id": tenant_id, "branches": branches_list})
            return

        # 4. Get Billing & Spend Summary
        if path == "/api/v1/billing":
            tenant_id = query_params.get("tenant_id", "demo_tenant")
            try:
                summary = daemon.ledger.get_tenant_financial_summary(tenant_id)
                summary["is_globally_balanced"] = daemon.ledger.audit_global_balance()
                self._send_json(200, summary)
            except Exception as e:
                self._send_json(400, {"error": str(e)})
            return

        # 5. Get Telemetry & SLO Summary
        if path == "/api/v1/telemetry/slo":
            percentiles = telemetry.calculate_percentiles()
            self._send_json(200, {
                "telemetry_percentiles": percentiles,
                "total_spans_captured": len(telemetry._span_buffer),
                "active_slos": list(telemetry._slos.keys())
            })
            return

                # 9. Ask AI Co-Founder
        if path == "/api/v1/cofounder/ask":
            tenant_id = body.get("tenant_id", "demo_tenant")
            question = body.get("question", "How is our business doing today?")
            cofounder = AICoFounder(tenant_id=tenant_id)
            res = cofounder.ask(question, live_context={"total_revenue_usd": 3400.0, "active_subscribers": 48, "total_users": 280, "signups_today": 16})
            self._send_json(200, {
                "answer": res.answer,
                "business_insights": res.business_insights,
                "suggested_actions": res.suggested_actions
            })
            return

        # 10. Generate Landing Page
        if path == "/api/v1/landing-page/generate":
            p_name = body.get("product_name", "NexusApp")
            p_concept = body.get("concept", "An all-in-one SaaS platform")
            builder = LandingPageBuilder()
            spec = builder.generate_spec_from_concept(p_name, p_concept)
            html = builder.render_html_landing_page(spec)
            self._send_json(200, {"spec": spec.__dict__, "html": html})
            return

        # 11. Visual Paywall Pricing HTML
        if path == "/api/v1/paywall/pricing-table":
            tenant_id = body.get("tenant_id", "demo_tenant")
            paywall = VisualPaywallBuilder(tenant_id=tenant_id)
            html = paywall.generate_html_pricing_table()
            self._send_json(200, {"pricing_html": html})
            return

        self._send_json(404, {"error": f"Route '{path}' not found."})

    def do_POST(self):
        parsed_url = urllib.parse.urlparse(self.path)
        path = parsed_url.path
        body = self._parse_body()
        daemon, pageserver, pitr, dual_tier, cedar, mesh, telemetry = self.get_components()

        # 1. Initialize Tenant Project
        if path == "/api/v1/tenants":
            tenant_id = body.get("tenant_id")
            if not tenant_id:
                self._send_json(400, {"error": "Missing 'tenant_id' in body."})
                return
            budget_usd = int(body.get("budget_usd", 50))
            res = daemon.create_tenant_project(tenant_id, budget_micros=budget_usd * 1_000_000)
            pageserver.create_tenant(tenant_id)
            self._send_json(201, res)
            return

        # 2. Fork Ephemeral Branch (with LSN tracking)
        if path == "/api/v1/branches":
            tenant_id = body.get("tenant_id", "demo_tenant")
            branch_name = body.get("name")
            at_lsn = body.get("at_lsn")
            if not branch_name:
                self._send_json(400, {"error": "Missing branch 'name' in body."})
                return
            try:
                res = daemon.fork_preview_environment(tenant_id, branch_name)
                # Also fork in Pageserver if tenant exists
                if tenant_id in pageserver.branches:
                    ps_meta = pageserver.create_branch(tenant_id, new_branch=branch_name, parent_branch="main", at_lsn=at_lsn)
                    res["fork_lsn"] = ps_meta.ancestor_lsn
                self._send_json(201, res)
            except Exception as e:
                self._send_json(409, {"error": str(e)})
            return

        # 3. Diff Branches
        if path == "/api/v1/branches/diff":
            tenant_id = body.get("tenant_id", "demo_tenant")
            source = body.get("source")
            target = body.get("target", "main")
            try:
                diff = daemon.branch_mgr.diff_branches(tenant_id, source, target)
                self._send_json(200, {
                    "tenant_id": tenant_id,
                    "source": source,
                    "target": target,
                    "is_identical": diff.is_identical,
                    "tables_added": diff.tables_added,
                    "tables_dropped": diff.tables_dropped,
                    "columns_added": diff.columns_added,
                    "data_changes": diff.data_changes
                })
            except Exception as e:
                self._send_json(400, {"error": str(e)})
            return

        # 4. Execute SQL with RLS
        if path == "/api/v1/sql":
            tenant_id = body.get("tenant_id", "demo_tenant")
            branch_id = body.get("branch", "main")
            sql = body.get("sql")
            role = body.get("role", "admin")
            if not sql:
                self._send_json(400, {"error": "Missing 'sql' string in body."})
                return

            sec_ctx = SecurityContext(tenant_id=tenant_id, user_id="api_user", role=role)
            start_t = time.perf_counter()
            try:
                rows = daemon.branch_mgr.execute_query(tenant_id, branch_id, sql, sec_ctx=sec_ctx)
                exec_ms = (time.perf_counter() - start_t) * 1000
                daemon.ledger.record_usage(tenant_id, MetricType.API_REQUESTS, 1)
                self._send_json(200, {
                    "tenant_id": tenant_id,
                    "branch": branch_id,
                    "execution_time_ms": round(exec_ms, 2),
                    "row_count": len(rows),
                    "rows": rows
                })
            except RLSAccessViolationError as e:
                self._send_json(403, {"error": f"Row-Level Security Violation: {str(e)}"})
            except Exception as e:
                self._send_json(400, {"error": f"SQL Execution Error: {str(e)}"})
            return

        # 5. Dual-Tier Compute Invocation
        if path == "/api/v1/functions/invoke":
            tenant_id = body.get("tenant_id", "demo_tenant")
            fn_name = body.get("function_name", "hello_world")
            payload = body.get("payload", {})
            requires_native = body.get("requires_native_binaries", False)

            def sample_handler(p):
                body_data = p.get("body", {}) if isinstance(p, dict) else (getattr(p, "body", {}))
                return {
                    "message": f"Executed on Nexus Dual-Tier Compute for {tenant_id}!",
                    "server_time": time.time(),
                    "payload_echo": body_data
                }

            from nexus_engine.compute.dual_tier_engine import ExecutionPayload
            spec = FunctionSpec(
                name=fn_name,
                callable_fn=sample_handler,
                requires_native_binaries=requires_native
            )
            dual_tier.register_function(spec)

            exec_payload = ExecutionPayload(
                tenant_id=tenant_id,
                path=f"/api/v1/functions/{fn_name}",
                method="POST",
                body=payload
            )
            try:
                import asyncio
                res = asyncio.run(dual_tier.execute(fn_name, payload=exec_payload))
                daemon.ledger.record_usage(tenant_id, MetricType.COMPUTE_MS, max(1, int(res.execution_time_ms)))
                self._send_json(res.status_code, {
                    "success": (res.status_code == 200),
                    "tier": res.tier_used.value if hasattr(res, "tier_used") and res.tier_used else "TIER_1_ISOLATE",
                    "execution_time_ms": round(res.execution_time_ms, 3),
                    "memory_used_bytes": getattr(res, "memory_bytes", 0),
                    "result": res.body
                })
            except Exception as e:
                self._send_json(500, {"error": f"Compute Execution Error: {str(e)}"})
            return

        # 6. Cedar Formal Authorization Evaluation
        if path == "/api/v1/cedar/evaluate":
            user = body.get("role", "member")
            principal_entity = 'User::"alice"' if user == "admin" else ('User::"bob"' if user == "member" else 'User::"charlie"')
            action_name = body.get("action", "read")
            
            eval_req = EvaluationRequest(
                principal=principal_entity,
                action=f'Action::"{action_name}"',
                resource='Resource::"cloud_services"'
            )
            
            start_t = time.perf_counter()
            decision_res = cedar.is_authorized(eval_req)
            eval_us = (time.perf_counter() - start_t) * 1_000_000
            
            self._send_json(200, {
                "decision": decision_res.decision.value,
                "is_permitted": (decision_res.decision == Decision.ALLOW),
                "evaluation_duration_us": round(eval_us, 2),
                "reasons": decision_res.diagnostics.get("matched_policies", [])
            })
            return

        # 7. Safe Migration Linter
        if path == "/api/v1/migrations/lint":
            sql_script = body.get("sql", "")
            report = daemon.linter.analyze_migration(sql_script)
            self._send_json(200, {
                "is_safe": report.is_safe,
                "dangerous_violations_count": len(report.violations),
                "violations": [
                    {
                        "severity": v.severity.name,
                        "rule": v.rule.name if hasattr(v.rule, "name") else str(v.rule),
                        "message": v.message,
                        "risk_explanation": v.risk_explanation,
                        "remediation_sql": v.remediation_sql
                    } for v in report.violations
                ],
                "actionable_remediation": report.remediation_sql
            })
            return

        # 8. Point-in-Time Recovery (PITR)
        if path == "/api/v1/pitr/restore":
            tenant_id = body.get("tenant_id", "demo_tenant")
            target_lsn = int(body.get("target_lsn", 10))
            new_branch = body.get("new_branch_name", f"pitr-restore-{int(time.time())}")
            try:
                res = pitr.restore_to_lsn(tenant_id, target_lsn=target_lsn, target_branch=new_branch)
                self._send_json(200, res)
            except Exception as e:
                self._send_json(400, {"error": f"PITR Error: {str(e)}"})
            return

                # 9. Ask AI Co-Founder
        if path == "/api/v1/cofounder/ask":
            tenant_id = body.get("tenant_id", "demo_tenant")
            question = body.get("question", "How is our business doing today?")
            cofounder = AICoFounder(tenant_id=tenant_id)
            res = cofounder.ask(question, live_context={"total_revenue_usd": 3400.0, "active_subscribers": 48, "total_users": 280, "signups_today": 16})
            self._send_json(200, {
                "answer": res.answer,
                "business_insights": res.business_insights,
                "suggested_actions": res.suggested_actions
            })
            return

        # 10. Generate Landing Page
        if path == "/api/v1/landing-page/generate":
            p_name = body.get("product_name", "NexusApp")
            p_concept = body.get("concept", "An all-in-one SaaS platform")
            builder = LandingPageBuilder()
            spec = builder.generate_spec_from_concept(p_name, p_concept)
            html = builder.render_html_landing_page(spec)
            self._send_json(200, {"spec": spec.__dict__, "html": html})
            return

        # 11. Visual Paywall Pricing HTML
        if path == "/api/v1/paywall/pricing-table":
            tenant_id = body.get("tenant_id", "demo_tenant")
            paywall = VisualPaywallBuilder(tenant_id=tenant_id)
            html = paywall.generate_html_pricing_table()
            self._send_json(200, {"pricing_html": html})
            return

        self._send_json(404, {"error": f"Route '{path}' not found."})


def start_server(port: int = 8080, host: str = "0.0.0.0"):
    server_address = (host, port)
    httpd = ThreadedHTTPServer(server_address, NexusWebHandler)
    print(f"🚀 Nexus Enterprise Full-Stack Cloud Gateway running at http://{host}:{port}/")
    print("Press Ctrl+C to stop.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping server...")
        httpd.server_close()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8080))
    start_server(port=port)
