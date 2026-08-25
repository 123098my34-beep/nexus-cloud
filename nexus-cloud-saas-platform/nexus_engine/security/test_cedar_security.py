#!/usr/bin/env python3
"""
Comprehensive Test Suite for Cedar Formal Policy Engine and Zero-Trust VPC Mesh
"""

import time
import unittest
from typing import Dict, Any

from nexus_engine.security.cedar_engine import (
    CedarEngine,
    CedarPolicyParser,
    Decision,
    Effect,
    Entity,
    EntityStore,
    EvaluationRequest,
)
from nexus_engine.security.zero_trust_mesh import (
    ZeroTrustMeshCoordinator,
    NodeRole,
    WireGuardKeyPair,
)


class TestCedarSecurityEngine(unittest.TestCase):

    def setUp(self):
        self.store = EntityStore()
        
        # Seed Tenants, Users, Resources
        self.store.add_entity("Tenant::\"org_alpha\"")
        self.store.add_entity("Tenant::\"org_beta\"")

        self.store.add_entity(
            "User::\"alice\"",
            parents=["Tenant::\"org_alpha\""],
            attributes={"role": "admin", "department": "engineering", "mfa_enabled": True}
        )
        self.store.add_entity(
            "User::\"bob\"",
            parents=["Tenant::\"org_alpha\""],
            attributes={"role": "member", "department": "engineering", "mfa_enabled": True}
        )
        self.store.add_entity(
            "User::\"charlie\"",
            parents=["Tenant::\"org_alpha\""],
            attributes={"role": "viewer", "department": "sales", "mfa_enabled": False}
        )
        self.store.add_entity(
            "User::\"mallory\"",
            parents=["Tenant::\"org_beta\""],
            attributes={"role": "admin", "department": "external", "mfa_enabled": True}
        )

        self.store.add_entity("Resource::\"database\"")
        self.store.add_entity("Resource::\"documents\"", parents=["Resource::\"database\""])
        self.store.add_entity("Resource::\"doc_confidential\"", parents=["Resource::\"documents\""], attributes={"classification": "secret"})

        self.engine = CedarEngine(entity_store=self.store)

    def test_cedar_permit_and_forbid_evaluation(self):
        """Permit admin/member to read documents; forbid viewers from write/delete."""
        self.engine.add_policy(
            """permit(principal in Tenant::"org_alpha", action == Action::"read", resource in Resource::"documents")
               when { principal["role"] in ["admin", "member", "viewer"] };""",
            policy_id="policy_read_docs"
        )
        self.engine.add_policy(
            """permit(principal in Tenant::"org_alpha", action == Action::"delete", resource in Resource::"documents")
               when { principal["role"] == "admin" };""",
            policy_id="policy_admin_delete"
        )
        self.engine.add_policy(
            """forbid(principal, action == Action::"delete", resource)
               when { principal["role"] == "viewer" };""",
            policy_id="policy_viewer_no_delete"
        )

        # 1. Alice (Admin) can read and delete
        res_alice_read = self.engine.is_authorized(EvaluationRequest(
            principal="User::\"alice\"", action="Action::\"read\"", resource="Resource::\"doc_confidential\""
        ))
        self.assertEqual(res_alice_read.decision, Decision.ALLOW)

        res_alice_delete = self.engine.is_authorized(EvaluationRequest(
            principal="User::\"alice\"", action="Action::\"delete\"", resource="Resource::\"doc_confidential\""
        ))
        self.assertEqual(res_alice_delete.decision, Decision.ALLOW)

        # 2. Bob (Member) can read but cannot delete (no permit)
        res_bob_delete = self.engine.is_authorized(EvaluationRequest(
            principal="User::\"bob\"", action="Action::\"delete\"", resource="Resource::\"doc_confidential\""
        ))
        self.assertEqual(res_bob_delete.decision, Decision.DENY)

        # 3. Charlie (Viewer) can read, but explicit forbid on delete
        res_charlie_delete = self.engine.is_authorized(EvaluationRequest(
            principal="User::\"charlie\"", action="Action::\"delete\"", resource="Resource::\"doc_confidential\""
        ))
        self.assertEqual(res_charlie_delete.decision, Decision.DENY)
        self.assertIn("policy_viewer_no_delete", res_charlie_delete.diagnostics["forbid_policies"])

    def test_forbid_overrides_permit_invariant(self):
        """Forbid-overrides-permit: Even if a permit matches, a matching forbid always yields DENY."""
        # Broad permit for all org_alpha
        self.engine.add_policy(
            """permit(principal in Tenant::"org_alpha", action, resource);""",
            policy_id="permit_all_alpha"
        )
        # Targeted forbid for non-MFA users
        self.engine.add_policy(
            """forbid(principal, action, resource) when { principal["mfa_enabled"] == False };""",
            policy_id="forbid_no_mfa"
        )

        # Alice has MFA -> ALLOW
        res_alice = self.engine.is_authorized(EvaluationRequest(
            principal="User::\"alice\"", action="Action::\"update\"", resource="Resource::\"documents\""
        ))
        self.assertEqual(res_alice.decision, Decision.ALLOW)

        # Charlie lacks MFA -> DENY (Forbid overrides permit_all_alpha)
        res_charlie = self.engine.is_authorized(EvaluationRequest(
            principal="User::\"charlie\"", action="Action::\"update\"", resource="Resource::\"documents\""
        ))
        self.assertEqual(res_charlie.decision, Decision.DENY)
        self.assertIn("forbid_no_mfa", res_charlie.diagnostics["forbid_policies"])

    def test_fail_closed_default_deny(self):
        """Unmatched requests fail closed by default with zero determining policies."""
        # Empty policy set
        res = self.engine.is_authorized(EvaluationRequest(
            principal="User::\"alice\"", action="Action::\"read\"", resource="Resource::\"documents\""
        ))
        self.assertEqual(res.decision, Decision.DENY)
        self.assertEqual(len(res.diagnostics["determining_policies"]), 0)

    def test_cross_tenant_isolation(self):
        """Tenants cannot access resources outside their tenant scope."""
        self.engine.add_policy(
            """permit(principal in Tenant::"org_alpha", action, resource in Resource::"documents");""",
            policy_id="permit_alpha_docs"
        )

        # Mallory is from org_beta
        res_mallory = self.engine.is_authorized(EvaluationRequest(
            principal="User::\"mallory\"", action="Action::\"read\"", resource="Resource::\"documents\""
        ))
        self.assertEqual(res_mallory.decision, Decision.DENY)

    def test_sub_millisecond_evaluation_benchmark(self):
        """Benchmark: 1000 evaluations must average under 500μs (0.5ms)."""
        self.engine.add_policy(
            """permit(principal in Tenant::"org_alpha", action == Action::"read", resource in Resource::"documents")
               when { principal["role"] in ["admin", "member"] and context["ip"] == "10.100.1.5" };""",
            policy_id="perf_policy_1"
        )
        self.engine.add_policy(
            """forbid(principal, action == Action::"delete", resource) when { principal["role"] == "viewer" };""",
            policy_id="perf_policy_2"
        )

        req = EvaluationRequest(
            principal="User::\"alice\"",
            action="Action::\"read\"",
            resource="Resource::\"doc_confidential\"",
            context={"ip": "10.100.1.5"}
        )

        # Warmup
        for _ in range(50):
            self.engine.is_authorized(req)

        # Timed benchmark
        iterations = 1000
        t0 = time.perf_counter()
        for _ in range(iterations):
            self.engine.is_authorized(req)
        total_time_s = time.perf_counter() - t0

        avg_us = (total_time_s / iterations) * 1_000_000
        print(f"\n[Cedar Benchmark] 1000 Evaluations | Avg Latency: {avg_us:.2f} µs ({avg_us / 1000:.3f} ms)")
        self.assertLess(avg_us, 500.0, "Average evaluation latency must be <500μs (sub-millisecond)")


class TestZeroTrustMeshCoordinator(unittest.TestCase):

    def setUp(self):
        self.mesh = ZeroTrustMeshCoordinator()
        self.tenant_1 = "tenant_finance"
        self.tenant_2 = "tenant_analytics"

    def test_tenant_subnet_allocation_and_isolation(self):
        """Each tenant receives an isolated /24 subnet with unique IP allocations."""
        vpc_1 = self.mesh.provision_tenant_vpc(self.tenant_1)
        vpc_2 = self.mesh.provision_tenant_vpc(self.tenant_2)

        self.assertNotEqual(vpc_1.subnet_cidr, vpc_2.subnet_cidr)
        self.assertTrue(vpc_1.subnet_cidr.startswith("10.100."))
        self.assertTrue(vpc_2.subnet_cidr.startswith("10.100."))

    def test_node_registration_and_curve25519_keys(self):
        """Registers compute and database nodes with cryptographic WireGuard keys."""
        node_db, keys_db = self.mesh.register_node(self.tenant_1, "primary-db", role=NodeRole.DATABASE_NODE)
        node_worker, keys_worker = self.mesh.register_node(self.tenant_1, "compute-worker-1", role=NodeRole.COMPUTE_WORKER)

        self.assertEqual(node_db.virtual_ip, "10.100.1.2")
        self.assertEqual(node_worker.virtual_ip, "10.100.1.3")
        self.assertTrue(len(keys_db.public_key) > 30)
        self.assertTrue(len(keys_db.private_key) > 30)

        # Verify intra-tenant routing
        can_route, msg = self.mesh.can_route(node_worker.node_id, node_db.virtual_ip)
        self.assertTrue(can_route)
        self.assertIn("authorized", msg)

    def test_cross_tenant_network_isolation(self):
        """Cross-tenant packet routing is blocked by default and permitted only when peered."""
        node_t1, _ = self.mesh.register_node(self.tenant_1, "t1-app", role=NodeRole.COMPUTE_WORKER)
        node_t2, _ = self.mesh.register_node(self.tenant_2, "t2-db", role=NodeRole.DATABASE_NODE)

        # 1. Unpeered: Blocked
        can_route, msg = self.mesh.can_route(node_t1.node_id, node_t2.virtual_ip)
        self.assertFalse(can_route)
        self.assertIn("Cross-tenant isolation block", msg)

        # 2. Establish VPC Peering
        self.mesh.enable_vpc_peering(self.tenant_1, self.tenant_2)
        can_route_peered, msg_peered = self.mesh.can_route(node_t1.node_id, node_t2.virtual_ip)
        self.assertTrue(can_route_peered)
        self.assertIn("Peering route authorized", msg_peered)

    def test_wireguard_config_generation(self):
        """Generates valid wg0.conf containing peer public keys and virtual IPs."""
        node_db, _ = self.mesh.register_node(self.tenant_1, "db-server", role=NodeRole.DATABASE_NODE)
        node_api, _ = self.mesh.register_node(self.tenant_1, "api-gateway", role=NodeRole.GATEWAY)

        wg_config = self.mesh.generate_wireguard_config(node_api.node_id)
        self.assertIn("[Interface]", wg_config)
        self.assertIn(f"Address = {node_api.virtual_ip}/24", wg_config)
        self.assertIn("[Peer]", wg_config)
        self.assertIn(f"PublicKey = {node_db.public_key}", wg_config)


if __name__ == "__main__":
    unittest.main()
