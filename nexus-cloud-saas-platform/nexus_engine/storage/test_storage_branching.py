"""
Comprehensive Unit & Invariant Test Suite for Nexus Storage & Branching Engine
"""

import os
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path

# Add project root to sys.path for direct execution
project_root = Path(__file__).resolve().parents[2]
if str(project_root) not in sys.path:
    sys.path.insert(0, str(project_root))

from nexus_engine.storage.branch_manager import (
    BranchConflictError,
    BranchManager,
    BranchNotFoundError,
)
from nexus_engine.storage.rls_engine import (
    RLSAccessViolationError,
    RLSEngine,
    RLSPolicy,
    SecurityContext,
)
from nexus_engine.storage.wal_streamer import WALOperation, WALStreamer


class TestNexusStorageBranching(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="nexus_storage_test_")
        self.wal_streamer = WALStreamer()
        self.rls_engine = RLSEngine()
        self.mgr = BranchManager(
            base_dir=self.test_dir,
            wal_streamer=self.wal_streamer,
            rls_engine=self.rls_engine,
        )

        self.initial_schema = """
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT UNIQUE,
                tenant_id TEXT NOT NULL
            );
            CREATE TABLE projects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                status TEXT DEFAULT 'draft',
                tenant_id TEXT NOT NULL
            );
        """

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    # -------------------------------------------------------------
    # 1. Ephemeral Branching & Write Isolation Tests
    # -------------------------------------------------------------
    def test_instant_branch_fork_and_isolation(self):
        tenant_id = "tenant_alpha"
        admin_ctx = SecurityContext(tenant_id=tenant_id, user_id="user_admin_1", role="admin")

        # 1. Create main database
        t0 = time.perf_counter()
        meta_main = self.mgr.create_tenant_database(tenant_id, self.initial_schema, admin_ctx)
        init_time = (time.perf_counter() - t0) * 1000
        self.assertLess(init_time, 100.0, "Main database initialization should take <100ms")
        self.assertEqual(meta_main.branch_id, "main")

        # 2. Seed data into main
        self.mgr.execute_query(
            tenant_id,
            "main",
            "INSERT INTO users (name, email) VALUES (?, ?)",
            ("Alice Founder", "alice@alpha.io"),
            admin_ctx,
        )
        self.mgr.execute_query(
            tenant_id,
            "main",
            "INSERT INTO projects (title, status) VALUES (?, ?)",
            ("Main Production App", "active"),
            admin_ctx,
        )

        # 3. Fork preview branch 'pr-142-preview'
        t0 = time.perf_counter()
        meta_pr = self.mgr.fork_branch(tenant_id, "pr-142-preview", base_branch="main", sec_ctx=admin_ctx)
        fork_time = (time.perf_counter() - t0) * 1000
        self.assertLess(fork_time, 100.0, "Branch forking should take <100ms SLA")
        self.assertEqual(meta_pr.branch_id, "pr-142-preview")
        self.assertEqual(meta_pr.parent_branch, "main")

        # 4. Verify preview branch has copied initial data
        pr_users = self.mgr.execute_query(tenant_id, "pr-142-preview", "SELECT * FROM users", (), admin_ctx)
        self.assertEqual(len(pr_users), 1)
        self.assertEqual(pr_users[0]["name"], "Alice Founder")

        # 5. Mutate preview branch (Write Overlay)
        self.mgr.execute_query(
            tenant_id,
            "pr-142-preview",
            "INSERT INTO users (name, email) VALUES (?, ?)",
            ("Bob Previewer", "bob@preview.io"),
            admin_ctx,
        )
        self.mgr.execute_query(
            tenant_id,
            "pr-142-preview",
            "UPDATE projects SET status = ? WHERE title = ?",
            ("v2-beta", "Main Production App"),
            admin_ctx,
        )

        # 6. Verify WRITE ISOLATION: Main branch must NOT be modified
        main_users = self.mgr.execute_query(tenant_id, "main", "SELECT * FROM users", (), admin_ctx)
        main_projects = self.mgr.execute_query(tenant_id, "main", "SELECT * FROM projects", (), admin_ctx)
        self.assertEqual(len(main_users), 1, "Main branch must retain exactly 1 user (write isolation violated!)")
        self.assertEqual(main_users[0]["name"], "Alice Founder")
        self.assertEqual(main_projects[0]["status"], "active", "Main project status must remain 'active'")

        # Verify preview branch has 2 users and updated status
        pr_users_after = self.mgr.execute_query(tenant_id, "pr-142-preview", "SELECT * FROM users", (), admin_ctx)
        pr_projects_after = self.mgr.execute_query(tenant_id, "pr-142-preview", "SELECT * FROM projects", (), admin_ctx)
        self.assertEqual(len(pr_users_after), 2)
        self.assertEqual(pr_projects_after[0]["status"], "v2-beta")

    def test_schema_diff_and_merging(self):
        tenant_id = "tenant_beta"
        admin_ctx = SecurityContext(tenant_id=tenant_id, user_id="user_admin_2", role="admin")

        self.mgr.create_tenant_database(tenant_id, self.initial_schema, admin_ctx)
        self.mgr.fork_branch(tenant_id, "feature-analytics", "main", admin_ctx)

        # Apply schema modification on feature branch: Add new table and new column
        conn_feat = self.mgr.get_connection(tenant_id, "feature-analytics")
        conn_feat.execute("CREATE TABLE analytics_events (id INTEGER PRIMARY KEY, event_name TEXT, tenant_id TEXT);")
        conn_feat.execute("ALTER TABLE projects ADD COLUMN priority INTEGER DEFAULT 1;")
        conn_feat.commit()
        conn_feat.close()

        # Insert new data on feature branch
        self.mgr.execute_query(
            tenant_id,
            "feature-analytics",
            "INSERT INTO analytics_events (event_name) VALUES (?)",
            ("user_signup",),
            admin_ctx,
        )

        # Compute Diff
        t0 = time.perf_counter()
        diff = self.mgr.diff_branches(tenant_id, "feature-analytics", "main")
        diff_time = (time.perf_counter() - t0) * 1000
        self.assertLess(diff_time, 100.0, "Diff computation should take <100ms")
        self.assertTrue(diff.has_changes)
        self.assertIn("analytics_events", diff.tables_added)
        self.assertIn("projects", diff.columns_added)

        # Merge branch into main
        t0 = time.perf_counter()
        merge_res = self.mgr.merge_branch(tenant_id, "feature-analytics", "main")
        merge_time = (time.perf_counter() - t0) * 1000
        self.assertLess(merge_time, 100.0, "Branch merging should take <100ms")
        self.assertTrue(merge_res["success"])

        # Verify main branch now has merged table and column
        main_events = self.mgr.execute_query(tenant_id, "main", "SELECT * FROM analytics_events", (), admin_ctx)
        self.assertEqual(len(main_events), 1)
        self.assertEqual(main_events[0]["event_name"], "user_signup")

        # Teardown preview branch
        t0 = time.perf_counter()
        del_res = self.mgr.delete_branch(tenant_id, "feature-analytics")
        del_time = (time.perf_counter() - t0) * 1000
        self.assertLess(del_time, 100.0, "Branch teardown should take <100ms")
        self.assertTrue(del_res["success"])

        # Attempting to delete main must fail
        with self.assertRaises(BranchConflictError):
            self.mgr.delete_branch(tenant_id, "main")

    # -------------------------------------------------------------
    # 2. Multi-Tenant Row-Level Security (RLS) Invariant Tests
    # -------------------------------------------------------------
    def test_rls_tenant_scoping_and_bola_prevention(self):
        tenant_1 = "tenant_acme"
        tenant_2 = "tenant_globex"

        ctx_1 = SecurityContext(tenant_id=tenant_1, user_id="user_acme", role="member")
        ctx_2 = SecurityContext(tenant_id=tenant_2, user_id="user_globex", role="member")

        # Initialize tenant 1
        self.mgr.create_tenant_database(tenant_1, self.initial_schema, ctx_1)

        # Insert under tenant 1
        self.mgr.execute_query(
            tenant_1,
            "main",
            "INSERT INTO projects (title, status) VALUES (?, ?)",
            ("Acme Secret Roadmap", "confidential"),
            ctx_1,
        )

        # Query from tenant 1 context
        acme_res = self.mgr.execute_query(tenant_1, "main", "SELECT * FROM projects", (), ctx_1)
        self.assertEqual(len(acme_res), 1)
        self.assertEqual(acme_res[0]["title"], "Acme Secret Roadmap")
        self.assertEqual(acme_res[0]["tenant_id"], tenant_1)

        # Cross-Tenant Access Attempt: tenant 2 attempting to execute against tenant 1 database
        with self.assertRaises(RLSAccessViolationError):
            self.mgr.execute_query(tenant_1, "main", "SELECT * FROM projects", (), ctx_2)

        # Tenant Spoofing Attempt: tenant 1 attempting to insert a record declaring tenant 2
        with self.assertRaises(RLSAccessViolationError):
            self.mgr.execute_query(
                tenant_1,
                "main",
                "INSERT INTO projects (title, status, tenant_id) VALUES (?, ?, ?)",
                ("Spoofed Project", "active", tenant_2),
                ctx_1,
            )

    def test_rbac_role_permission_enforcement(self):
        tenant_id = "tenant_rbac"
        admin_ctx = SecurityContext(tenant_id=tenant_id, user_id="admin_user", role="admin")
        viewer_ctx = SecurityContext(tenant_id=tenant_id, user_id="viewer_user", role="viewer")

        self.mgr.create_tenant_database(tenant_id, self.initial_schema, admin_ctx)

        self.mgr.execute_query(
            tenant_id,
            "main",
            "INSERT INTO projects (title, status) VALUES (?, ?)",
            ("Public Dashboard", "published"),
            admin_ctx,
        )

        # Viewer CAN read
        view_res = self.mgr.execute_query(tenant_id, "main", "SELECT * FROM projects", (), viewer_ctx)
        self.assertEqual(len(view_res), 1)
        self.assertEqual(view_res[0]["title"], "Public Dashboard")

        # Viewer CANNOT insert
        with self.assertRaises(RLSAccessViolationError):
            self.mgr.execute_query(
                tenant_id,
                "main",
                "INSERT INTO projects (title, status) VALUES (?, ?)",
                ("Unauthorized Project", "draft"),
                viewer_ctx,
            )

        # Viewer CANNOT update
        with self.assertRaises(RLSAccessViolationError):
            self.mgr.execute_query(
                tenant_id,
                "main",
                "UPDATE projects SET status = 'tampered' WHERE title = 'Public Dashboard'",
                (),
                viewer_ctx,
            )

        # Viewer CANNOT delete
        with self.assertRaises(RLSAccessViolationError):
            self.mgr.execute_query(
                tenant_id,
                "main",
                "DELETE FROM projects WHERE title = 'Public Dashboard'",
                (),
                viewer_ctx,
            )

    # -------------------------------------------------------------
    # 3. Write-Ahead Log (WAL) Streaming & Event Capture Tests
    # -------------------------------------------------------------
    def test_wal_mutation_capture_and_subscription(self):
        tenant_id = "tenant_stream"
        admin_ctx = SecurityContext(tenant_id=tenant_id, user_id="stream_admin", role="admin")
        self.mgr.create_tenant_database(tenant_id, self.initial_schema, admin_ctx)

        captured_events = []

        def on_wal_event(evt):
            captured_events.append(evt)

        # Subscribe to realtime WAL stream for this tenant
        sub_id = self.wal_streamer.subscribe(on_wal_event, tenant_id=tenant_id)

        # 1. Execute INSERT
        self.mgr.execute_query(
            tenant_id,
            "main",
            "INSERT INTO users (name, email) VALUES (?, ?)",
            ("Stream User", "stream@stream.io"),
            admin_ctx,
        )

        # 2. Execute UPDATE
        self.mgr.execute_query(
            tenant_id,
            "main",
            "UPDATE users SET name = ? WHERE email = ?",
            ("Stream User Renamed", "stream@stream.io"),
            admin_ctx,
        )

        # 3. Execute DELETE
        self.mgr.execute_query(
            tenant_id,
            "main",
            "DELETE FROM users WHERE email = ?",
            ("stream@stream.io",),
            admin_ctx,
        )

        # Verify WAL Streamer recorded all 3 mutations
        self.assertEqual(len(captured_events), 3)
        self.assertEqual(captured_events[0].operation, WALOperation.INSERT)
        self.assertEqual(captured_events[0].table_name, "users")
        self.assertEqual(captured_events[1].operation, WALOperation.UPDATE)
        self.assertEqual(captured_events[2].operation, WALOperation.DELETE)

        # Unsubscribe
        self.wal_streamer.unsubscribe(sub_id)


if __name__ == "__main__":
    unittest.main(verbosity=2)
