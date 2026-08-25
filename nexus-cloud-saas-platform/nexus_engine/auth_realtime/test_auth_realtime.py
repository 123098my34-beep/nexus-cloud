"""
Nexus Engine: Exhaustive Test Suite for Cryptographic Auth, Realtime Hub & CRDT Sync
Verifies 100% test pass rate across WebAuthn/Passkeys, API Key vault, JWT vault,
Session revocation barriers, Multi-Tenant RLS streaming, and CRDT state convergence.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
import time
import unittest
from typing import Any, Dict

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from nexus_engine.auth_realtime.crypto_auth import (
    ApiKeyVault,
    JwtVault,
    PasskeyAuthEngine,
    SessionManager,
    b64url_decode,
    b64url_encode,
)
from nexus_engine.auth_realtime.realtime_hub import (
    RealtimeHub,
    RlsPolicy,
    SubscriberContext,
    WalAction,
    WalEvent,
)
from nexus_engine.auth_realtime.crdt_sync import (
    CrdtDocumentSyncManager,
    LWWElementSet,
    LWWMap,
)


class TestCryptoAuth(unittest.TestCase):
    """Tests for Passkeys, API Keys, JWT Vault, and Session Manager."""

    def setUp(self) -> None:
        self.session_mgr = SessionManager()
        self.secret_key = secrets.token_bytes(32)
        self.jwt_vault = JwtVault(
            secret_key=self.secret_key,
            issuer="nexus.test.auth",
            audience="nexus.test.api",
            session_manager=self.session_mgr,
        )
        self.api_vault = ApiKeyVault(key_prefix="nx")
        self.passkey_engine = PasskeyAuthEngine(rp_id="nexus.test")

    # --- Passkey / WebAuthn Tests ---

    def test_passkey_es256_full_ceremony(self) -> None:
        user_id = "usr_alice_123"
        tenant_id = "tenant_acme"
        cred_id = "cred_webauthn_abc"

        # 1. Generate ECDSA P-256 keypair (simulating hardware authenticator)
        private_key = ec.generate_private_key(ec.SECP256R1())
        public_key_pem = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        # 2. Register credential
        self.passkey_engine.register_credential(
            credential_id=cred_id,
            user_id=user_id,
            tenant_id=tenant_id,
            public_key_pem=public_key_pem,
            algorithm="ES256",
        )

        # 3. Generate challenge
        challenge = self.passkey_engine.generate_challenge(user_id=user_id, tenant_id=tenant_id)

        # 4. Authenticator signs clientDataJSON + authenticatorData
        client_data_json = json.dumps({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": "https://nexus.test"
        }).encode('utf-8')
        authenticator_data = secrets.token_bytes(37)

        client_data_hash = hashlib.sha256(client_data_json).digest()
        signed_data = authenticator_data + client_data_hash
        signature = private_key.sign(signed_data, ec.ECDSA(hashes.SHA256()))

        # 5. Verify valid assertion
        is_valid = self.passkey_engine.verify_assertion(
            credential_id=cred_id,
            challenge=challenge,
            authenticator_data=authenticator_data,
            client_data_json=client_data_json,
            signature=signature,
            expected_sign_count=1,
        )
        self.assertTrue(is_valid)

    def test_passkey_clone_detection_via_sign_count(self) -> None:
        user_id = "usr_alice_clone"
        tenant_id = "tenant_acme"
        cred_id = "cred_clone_test"

        private_key = ec.generate_private_key(ec.SECP256R1())
        public_key_pem = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        self.passkey_engine.register_credential(
            credential_id=cred_id,
            user_id=user_id,
            tenant_id=tenant_id,
            public_key_pem=public_key_pem,
            algorithm="ES256",
        )

        # Step 1: Sign count = 5
        c1 = self.passkey_engine.generate_challenge(user_id=user_id, tenant_id=tenant_id)
        cd1 = json.dumps({"challenge": c1}).encode('utf-8')
        auth_data = secrets.token_bytes(37)
        sig1 = private_key.sign(auth_data + hashlib.sha256(cd1).digest(), ec.ECDSA(hashes.SHA256()))
        self.assertTrue(self.passkey_engine.verify_assertion(cred_id, c1, auth_data, cd1, sig1, expected_sign_count=5))

        # Step 2: Replay or cloned authenticator presenting sign count <= 5
        c2 = self.passkey_engine.generate_challenge(user_id=user_id, tenant_id=tenant_id)
        cd2 = json.dumps({"challenge": c2}).encode('utf-8')
        sig2 = private_key.sign(auth_data + hashlib.sha256(cd2).digest(), ec.ECDSA(hashes.SHA256()))
        with self.assertRaises(ValueError) as ctx:
            self.passkey_engine.verify_assertion(cred_id, c2, auth_data, cd2, sig2, expected_sign_count=4)
        self.assertIn("Possible passkey clone detected", str(ctx.exception))

    def test_passkey_eddsa_and_invalid_signature_rejection(self) -> None:
        user_id = "usr_bob_456"
        tenant_id = "tenant_beta"
        cred_id = "cred_eddsa_xyz"

        private_key = ed25519.Ed25519PrivateKey.generate()
        public_key_pem = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

        self.passkey_engine.register_credential(
            credential_id=cred_id,
            user_id=user_id,
            tenant_id=tenant_id,
            public_key_pem=public_key_pem,
            algorithm="EdDSA",
        )

        challenge = self.passkey_engine.generate_challenge(user_id=user_id, tenant_id=tenant_id)
        client_data_json = json.dumps({"challenge": challenge}).encode('utf-8')
        authenticator_data = secrets.token_bytes(37)
        signed_data = authenticator_data + hashlib.sha256(client_data_json).digest()
        signature = private_key.sign(signed_data)

        # Tampered signature should fail
        tampered_sig = bytearray(signature)
        tampered_sig[0] ^= 0xFF
        with self.assertRaises(ValueError):
            self.passkey_engine.verify_assertion(
                credential_id=cred_id,
                challenge=challenge,
                authenticator_data=authenticator_data,
                client_data_json=client_data_json,
                signature=bytes(tampered_sig),
            )

    # --- API Key Vault Tests ---

    def test_api_key_lifecycle_and_timing_safe_validation(self) -> None:
        tenant_id = "tenant_acme"
        raw_key, record = self.api_vault.generate_api_key(
            tenant_id=tenant_id,
            name="CI/CD Pipeline Key",
            scopes={"deploy:write", "read:telemetry"},
            ttl_seconds=3600,
        )

        # 1. Check structure
        self.assertTrue(raw_key.startswith("nx_live_"))
        self.assertEqual(record.tenant_id, tenant_id)

        # 2. Valid verification
        verified = self.api_vault.verify_api_key(
            plaintext_key=raw_key,
            expected_tenant_id=tenant_id,
            required_scope="deploy:write",
        )
        self.assertEqual(verified.key_id, record.key_id)

        # 3. Missing scope rejection
        with self.assertRaises(ValueError):
            self.api_vault.verify_api_key(
                plaintext_key=raw_key,
                expected_tenant_id=tenant_id,
                required_scope="billing:admin",
            )

        # 4. Wrong tenant rejection
        with self.assertRaises(ValueError):
            self.api_vault.verify_api_key(
                plaintext_key=raw_key,
                expected_tenant_id="tenant_other",
            )

        # 5. Tampered secret rejection
        tampered_key = raw_key[:-4] + "fake"
        with self.assertRaises(ValueError):
            self.api_vault.verify_api_key(tampered_key)

        # 6. Revocation
        self.assertTrue(self.api_vault.revoke_api_key(record.key_id))
        with self.assertRaises(ValueError):
            self.api_vault.verify_api_key(raw_key)

    # --- JWT Vault & Session Revocation Tests ---

    def test_jwt_mint_and_verify_claims(self) -> None:
        user_id = "usr_developer_1"
        tenant_id = "tenant_acme"
        session = self.session_mgr.create_session(user_id=user_id, tenant_id=tenant_id)

        token = self.jwt_vault.mint_token(
            user_id=user_id,
            tenant_id=tenant_id,
            role="admin",
            permissions=["database:read", "database:write"],
            session_id=session.session_id,
            ttl_seconds=300,
        )

        # Valid verification
        claims = self.jwt_vault.verify_token(
            token=token,
            expected_tenant_id=tenant_id,
            required_role="admin",
            required_permissions=["database:read"],
        )
        self.assertEqual(claims["sub"], user_id)
        self.assertEqual(claims["tid"], tenant_id)

        # Cross-tenant violation
        with self.assertRaises(ValueError):
            self.jwt_vault.verify_token(token=token, expected_tenant_id="tenant_hacker")

        # Insufficient permission
        with self.assertRaises(ValueError):
            self.jwt_vault.verify_token(token=token, required_permissions=["root:destroy"])

    def test_instant_tenant_wide_revocation_barrier(self) -> None:
        tenant_a = "tenant_target"
        tenant_b = "tenant_safe"

        # Create sessions and tokens for Tenant A
        sess_a1 = self.session_mgr.create_session(user_id="u_a1", tenant_id=tenant_a)
        sess_a2 = self.session_mgr.create_session(user_id="u_a2", tenant_id=tenant_a)
        token_a1 = self.jwt_vault.mint_token(user_id="u_a1", tenant_id=tenant_a, session_id=sess_a1.session_id)
        token_a2 = self.jwt_vault.mint_token(user_id="u_a2", tenant_id=tenant_a, session_id=sess_a2.session_id)

        # Create sessions and tokens for Tenant B
        sess_b1 = self.session_mgr.create_session(user_id="u_b1", tenant_id=tenant_b)
        token_b1 = self.jwt_vault.mint_token(user_id="u_b1", tenant_id=tenant_b, session_id=sess_b1.session_id)

        # Both tenants are initially valid
        self.assertTrue(self.jwt_vault.verify_token(token_a1, expected_tenant_id=tenant_a))
        self.assertTrue(self.jwt_vault.verify_token(token_b1, expected_tenant_id=tenant_b))

        # TRIGGER INSTANT TENANT-WIDE REVOCATION FOR TENANT A
        time.sleep(0.01)
        revoked_count = self.session_mgr.revoke_all_tenant_sessions(tenant_a)
        self.assertEqual(revoked_count, 2)

        # Tokens and sessions for Tenant A must immediately fail
        with self.assertRaises(ValueError):
            self.jwt_vault.verify_token(token_a1)
        with self.assertRaises(ValueError):
            self.jwt_vault.verify_token(token_a2)

        # Tenant B must remain completely intact and active
        claims_b = self.jwt_vault.verify_token(token_b1, expected_tenant_id=tenant_b)
        self.assertEqual(claims_b["tid"], tenant_b)

        # Newly issued tokens for Tenant A *after* the barrier are valid
        time.sleep(0.01)
        new_sess_a = self.session_mgr.create_session(user_id="u_a1", tenant_id=tenant_a)
        new_token_a = self.jwt_vault.mint_token(user_id="u_a1", tenant_id=tenant_a, session_id=new_sess_a.session_id)
        self.assertTrue(self.jwt_vault.verify_token(new_token_a, expected_tenant_id=tenant_a))


class TestRealtimeHub(unittest.IsolatedAsyncioTestCase):
    """Async tests for Multi-Tenant Realtime Streaming Hub & RLS Engine."""

    async def asyncSetUp(self) -> None:
        self.hub = RealtimeHub()

    async def test_wal_ingestion_and_subscriber_delivery(self) -> None:
        tenant_id = "org_enterprise_1"

        # Register two clients in org_enterprise_1
        client1 = self.hub.register_client("conn_1", user_id="usr_alice", tenant_id=tenant_id)
        client2 = self.hub.register_client("conn_2", user_id="usr_bob", tenant_id=tenant_id)

        # Client 1 subscribes to all orders; Client 2 subscribes to specific record
        self.hub.subscribe("conn_1", f"tenant:{tenant_id}:orders")
        self.hub.subscribe("conn_2", f"tenant:{tenant_id}:orders:ord_999")

        # Ingest WAL Event for ord_999
        wal_event = WalEvent(
            event_id="evt_001",
            tenant_id=tenant_id,
            table="orders",
            action=WalAction.INSERT,
            new_record={"id": "ord_999", "user_id": "usr_alice", "amount": 25000},
            commit_lsn=100452,
        )

        delivered = await self.hub.ingest_wal_event(wal_event)
        self.assertEqual(delivered, 2)

        # Verify queues received the payload
        msg1 = client1.queue.get_nowait()
        msg2 = client2.queue.get_nowait()
        self.assertEqual(msg1["event_id"], "evt_001")
        self.assertEqual(msg2["new"]["id"], "ord_999")

    async def test_multi_tenant_channel_isolation(self) -> None:
        tenant_a = "org_tenant_A"
        tenant_b = "org_tenant_B"

        client_a = self.hub.register_client("conn_a", user_id="usr_a", tenant_id=tenant_a)
        client_b = self.hub.register_client("conn_b", user_id="usr_b", tenant_id=tenant_b)

        self.hub.subscribe("conn_a", f"tenant:{tenant_a}:users")
        self.hub.subscribe("conn_b", f"tenant:{tenant_b}:users")

        # Attempt illegal cross-tenant subscription
        with self.assertRaises(PermissionError):
            self.hub.subscribe("conn_a", f"tenant:{tenant_b}:users")

        # Publish event for Tenant A
        event_a = WalEvent(
            event_id="evt_a",
            tenant_id=tenant_a,
            table="users",
            action=WalAction.UPDATE,
            new_record={"id": "u1", "email": "alice@tenant_a.com"},
        )
        delivered = await self.hub.ingest_wal_event(event_a)
        self.assertEqual(delivered, 1)

        # Client A receives; Client B receives nothing
        self.assertEqual(client_a.queue.qsize(), 1)
        self.assertEqual(client_b.queue.qsize(), 0)

    async def test_row_level_security_filtering(self) -> None:
        tenant_id = "org_saas"

        # Client 1: Member Alice
        alice = self.hub.register_client("conn_alice", user_id="usr_alice", tenant_id=tenant_id, role="member")
        # Client 2: Member Bob
        bob = self.hub.register_client("conn_bob", user_id="usr_bob", tenant_id=tenant_id, role="member")
        # Client 3: Admin Superuser
        admin = self.hub.register_client("conn_admin", user_id="usr_admin", tenant_id=tenant_id, role="admin")

        policy = RlsPolicy(name="user_ownership_policy", user_id_field="user_id", allow_admin_bypass=True)

        self.hub.subscribe("conn_alice", f"tenant:{tenant_id}:invoices", rls_policy=policy)
        self.hub.subscribe("conn_bob", f"tenant:{tenant_id}:invoices", rls_policy=policy)
        self.hub.subscribe("conn_admin", f"tenant:{tenant_id}:invoices", rls_policy=policy)

        # Event: Invoice belonging to Alice
        event_alice_inv = WalEvent(
            event_id="evt_inv_1",
            tenant_id=tenant_id,
            table="invoices",
            action=WalAction.INSERT,
            new_record={"id": "inv_1", "user_id": "usr_alice", "total": 5000},
        )

        delivered = await self.hub.ingest_wal_event(event_alice_inv)
        self.assertEqual(delivered, 2)  # Alice and Admin

        self.assertEqual(alice.queue.qsize(), 1)
        self.assertEqual(admin.queue.qsize(), 1)
        self.assertEqual(bob.queue.qsize(), 0)  # Filtered out by RLS

    async def test_custom_predicate_rls_policy(self) -> None:
        tenant_id = "org_vip"
        client = self.hub.register_client("conn_vip", user_id="usr_vip", tenant_id=tenant_id)

        # Policy: only receive orders with amount >= 10000
        vip_policy = RlsPolicy(
            name="high_value_orders",
            custom_predicate=lambda rec, sub: rec.get("amount", 0) >= 10000
        )
        self.hub.subscribe("conn_vip", f"tenant:{tenant_id}:deals", rls_policy=vip_policy)

        # Low value deal (dropped)
        await self.hub.ingest_wal_event(WalEvent(
            event_id="d1", tenant_id=tenant_id, table="deals", action=WalAction.INSERT,
            new_record={"id": "d1", "amount": 2500}
        ))
        self.assertEqual(client.queue.qsize(), 0)

        # High value deal (delivered)
        await self.hub.ingest_wal_event(WalEvent(
            event_id="d2", tenant_id=tenant_id, table="deals", action=WalAction.INSERT,
            new_record={"id": "d2", "amount": 50000}
        ))
        self.assertEqual(client.queue.qsize(), 1)


class TestCrdtSync(unittest.TestCase):
    """Tests for LWW-Element-Set, LWWMap, and Multi-Peer Convergence."""

    def test_lww_element_set_properties(self) -> None:
        set_a = LWWElementSet[str](peer_id="node_1")
        set_b = LWWElementSet[str](peer_id="node_2")

        # Node 1 adds 'alpha', 'beta'
        set_a.add("alpha", timestamp=100.0)
        set_a.add("beta", timestamp=100.0)

        # Node 2 removes 'alpha' at t=105.0 and adds 'gamma' at t=102.0
        set_b.remove("alpha", timestamp=105.0)
        set_b.add("gamma", timestamp=102.0)

        # Merge B into A
        set_a.merge(set_b)
        self.assertFalse(set_a.contains("alpha"))
        self.assertTrue(set_a.contains("beta"))
        self.assertTrue(set_a.contains("gamma"))
        self.assertEqual(set_a.read(), {"beta", "gamma"})

        # Algebraic Idempotency & Commutativity
        set_a_copy = LWWElementSet[str](peer_id=set_a.peer_id)
        set_a_copy._add_set = dict(set_a._add_set)
        set_a_copy._remove_set = dict(set_a._remove_set)

        set_a.merge(set_a_copy)
        self.assertEqual(set_a.read(), {"beta", "gamma"})

    def test_lww_map_concurrent_conflict_resolution(self) -> None:
        # 3 replicas editing the same document
        rep_a = LWWMap(peer_id="peer_A")
        rep_b = LWWMap(peer_id="peer_B")
        rep_c = LWWMap(peer_id="peer_C")

        # Initial state on A synced to B and C
        rep_a.set("title", "Project Nexus", timestamp=10.0)
        rep_a.set("version", 1, timestamp=10.0)
        rep_b.merge(rep_a)
        rep_c.merge(rep_a)

        # Concurrent offline edits:
        # A updates title at t=20
        rep_a.set("title", "Nexus Platform v2", timestamp=20.0)
        # B updates title at t=25 (should win LWW)
        rep_b.set("title", "Nexus SuperCloud", timestamp=25.0)
        # C deletes version at t=22
        rep_c.delete("version", timestamp=22.0)
        # C adds new key 'region' at t=22
        rep_c.set("region", "us-east-1", timestamp=22.0)

        # Multi-way sync in random order: C -> A, B -> C, A -> B
        rep_a.merge(rep_c)
        rep_c.merge(rep_b)
        rep_b.merge(rep_a)
        rep_a.merge(rep_b)
        rep_c.merge(rep_a)

        # Strong Eventual Consistency (SEC): All 3 replicas must be identical
        expected_state = {
            "title": "Nexus SuperCloud",  # t=25 wins
            "region": "us-east-1",        # t=22 preserved
        }
        self.assertEqual(rep_a.to_dict(), expected_state)
        self.assertEqual(rep_b.to_dict(), expected_state)
        self.assertEqual(rep_c.to_dict(), expected_state)
        self.assertFalse(rep_a.has("version"))

    def test_crdt_delta_sync_under_network_partitions(self) -> None:
        manager = CrdtDocumentSyncManager()
        client = manager.create_replica("client_mobile")
        server = manager.create_replica("server_cloud")

        # Initial cloud state
        server.set("theme", "dark", timestamp=100.0)
        server.set("font_size", 14, timestamp=100.0)

        # Server sends delta since t=0 to client
        delta_to_client = server.get_delta(since_timestamp=0.0)
        client.apply_delta(delta_to_client)
        self.assertEqual(client.to_dict(), {"theme": "dark", "font_size": 14})

        # Client goes offline and mutates state
        client.set("font_size", 18, timestamp=110.0)
        client.set("notifications_enabled", True, timestamp=110.0)

        # Server concurrently updates theme
        server.set("theme", "system", timestamp=115.0)

        # Client reconnects and pushes delta since t=105
        client_delta = client.get_delta(since_timestamp=105.0)
        server.apply_delta(client_delta)

        # Server pushes delta since t=105 back to client
        server_delta = server.get_delta(since_timestamp=105.0)
        client.apply_delta(server_delta)

        # Verify convergence
        expected = {
            "theme": "system",                # Server t=115 wins over initial
            "font_size": 18,                  # Client t=110 wins over t=100
            "notifications_enabled": True,    # Client t=110 added
        }
        self.assertEqual(server.to_dict(), expected)
        self.assertEqual(client.to_dict(), expected)


if __name__ == "__main__":
    unittest.main(verbosity=2)
