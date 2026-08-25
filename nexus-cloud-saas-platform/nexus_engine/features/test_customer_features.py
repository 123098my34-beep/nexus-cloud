#!/usr/bin/env python3
"""
Comprehensive Test Suite for Customer-Obsession Features:
1. Spend Shield & Panic Button
2. Visual Time-Travel & 1-Click Undo
3. Schema-to-UI Auto-Generator & Type-Safe Builder
"""

import time
import unittest

from nexus_engine.features.spend_shield import (
    SpendShieldManager,
    ShieldMode,
    DatabaseLockedReadOnlyError,
    TrafficAnomalyDetector,
)
from nexus_engine.features.time_travel_undo import (
    TimeTravelUndoEngine,
    CheckpointMetadata,
    SandboxPreviewSession,
)
from nexus_engine.features.schema_ui_generator import (
    SchemaUIGenerator,
    TableDefinition,
    ColumnDef,
)


class TestSpendShield(unittest.TestCase):
    """Verifies Autonomous Anti-DDoS, 5x surge mitigation, and Panic Button lockdown."""

    def setUp(self):
        self.shield = SpendShieldManager(default_surge_threshold=5.0)
        self.tenant_id = "tenant_saas_corp"
        self.shield.set_baseline_rps(self.tenant_id, baseline_rps=10.0)

    def test_normal_traffic_flow(self):
        """Under normal traffic, requests execute on live compute."""
        res = self.shield.record_request(self.tenant_id, path="/api/v1/orders")
        self.assertEqual(res["mode"], ShieldMode.NORMAL)
        self.assertFalse(res["serve_cached_edge"])

    def test_traffic_surge_auto_mitigation(self):
        """5x traffic surge automatically triggers edge caching mitigation."""
        detector = TrafficAnomalyDetector(window_seconds=1.0, min_samples_for_baseline=5)
        detector.update_baseline(10.0)

        # Simulate baseline (10 requests)
        now = time.time()
        for i in range(10):
            detector.record_request(now - (i * 0.05))

        # Check normal
        is_surge, _, _ = detector.detect_surge_or_anomaly(now, surge_threshold=5.0)
        self.assertFalse(is_surge)

        # Simulate sudden 60 requests in 1 second (60 RPS > 5 * 10 RPS baseline)
        for _ in range(60):
            detector.record_request(now)

        is_surge, reason, current_rps = detector.detect_surge_or_anomaly(now, surge_threshold=5.0)
        self.assertTrue(is_surge)
        self.assertGreaterEqual(current_rps, 50.0)
        self.assertIn("surge detected", reason.lower())

    def test_panic_button_read_only_lockdown(self):
        """Panic Button locks DB to READ_ONLY and rejects mutations gracefully."""
        # 1. Activate Panic Button
        res = self.shield.activate_panic_button(self.tenant_id, reason="Unexpected traffic spike from social media")
        self.assertEqual(res["status"], "LOCKED_READ_ONLY")
        self.assertEqual(res["mode"], ShieldMode.PANIC_READ_ONLY.value)

        # 2. Incoming requests are routed to cached edge
        req_res = self.shield.record_request(self.tenant_id, path="/api/v1/products")
        self.assertTrue(req_res["serve_cached_edge"])
        self.assertEqual(req_res["mode"], ShieldMode.PANIC_READ_ONLY)

        # 3. Database write operations raise DatabaseLockedReadOnlyError
        with self.assertRaises(DatabaseLockedReadOnlyError) as ctx:
            self.shield.verify_database_write_permission(self.tenant_id)
        self.assertIn("locked in emergency READ_ONLY mode", str(ctx.exception))

        # 4. Deactivate Panic Button restores normal operation
        deact_res = self.shield.deactivate_panic_button(self.tenant_id)
        self.assertEqual(deact_res["status"], "NORMAL")
        self.assertEqual(deact_res["mode"], ShieldMode.NORMAL.value)

        # Write operations are now permitted
        self.shield.verify_database_write_permission(self.tenant_id)


class TestTimeTravelUndo(unittest.TestCase):
    """Verifies historical checkpointing, ephemeral sandboxing, and 1-click state reversal."""

    def setUp(self):
        self.undo_engine = TimeTravelUndoEngine()
        self.tenant_id = "tenant_ecommerce"
        self.live_db = {
            "customers": [
                {"id": "cust_1", "name": "Alice", "plan": "pro"},
                {"id": "cust_2", "name": "Bob", "plan": "free"},
            ],
            "orders": [
                {"id": "ord_101", "customer_id": "cust_1", "amount": 150},
                {"id": "ord_102", "customer_id": "cust_2", "amount": 40},
            ]
        }

    def test_checkpoint_creation_and_timeline_listing(self):
        """Creates checkpoints and lists them in reverse chronological order."""
        chk1 = self.undo_engine.create_checkpoint(
            tenant_id=self.tenant_id,
            description="Initial production seed",
            current_data=self.live_db
        )
        self.assertTrue(chk1.checkpoint_id.startswith("chk_"))
        self.assertEqual(chk1.row_counts["customers"], 2)
        self.assertEqual(chk1.row_counts["orders"], 2)

        # Modify database and create second checkpoint
        self.live_db["customers"].append({"id": "cust_3", "name": "Charlie", "plan": "enterprise"})
        chk2 = self.undo_engine.create_checkpoint(
            tenant_id=self.tenant_id,
            description="Added enterprise customer Charlie",
            current_data=self.live_db
        )

        timeline = self.undo_engine.list_checkpoints(self.tenant_id)
        self.assertEqual(len(timeline), 2)
        self.assertEqual(timeline[0]["checkpoint_id"], chk2.checkpoint_id)
        self.assertEqual(timeline[1]["checkpoint_id"], chk1.checkpoint_id)

    def test_ephemeral_sandbox_preview(self):
        """Spins up an isolated sandbox preview without altering live database."""
        chk = self.undo_engine.create_checkpoint(
            tenant_id=self.tenant_id,
            description="Pre-accidental-deletion baseline",
            current_data=self.live_db
        )

        sandbox = self.undo_engine.create_sandbox_preview(self.tenant_id, chk.checkpoint_id)
        self.assertTrue(sandbox.session_id.startswith("sandbox_"))
        self.assertEqual(len(sandbox.table_data["customers"]), 2)

        # Query sandbox
        alice = self.undo_engine.execute_sandbox_query(
            sandbox.session_id,
            "customers",
            filter_fn=lambda r: r["name"] == "Alice"
        )
        self.assertEqual(len(alice), 1)
        self.assertEqual(alice[0]["plan"], "pro")

    def test_one_click_undo_reversal(self):
        """Simulates accidental data corruption and tests 1-click state restoration."""
        # 1. Save checkpoint before disaster
        pre_disaster_chk = self.undo_engine.create_checkpoint(
            tenant_id=self.tenant_id,
            description="Healthy checkpoint before bad migration",
            current_data=self.live_db
        )

        # 2. Disaster strikes: Accidental wipe of customers
        self.live_db["customers"] = []
        self.live_db["orders"] = [{"id": "ord_999", "amount": 0}]  # Corrupted state
        self.assertEqual(len(self.live_db["customers"]), 0)

        # 3. 1-Click Undo rollback
        restore_res = self.undo_engine.undo_to_checkpoint(
            tenant_id=self.tenant_id,
            checkpoint_id=pre_disaster_chk.checkpoint_id,
            live_database=self.live_db
        )

        self.assertEqual(restore_res["status"], "RESTORED")
        self.assertEqual(restore_res["restored_records_count"], 4)
        self.assertEqual(len(self.live_db["customers"]), 2)
        self.assertEqual(len(self.live_db["orders"]), 2)
        self.assertEqual(self.live_db["customers"][0]["name"], "Alice")
        print(f"✓ 1-Click Undo Restored {restore_res['restored_records_count']} records with auto-safety snapshot.")


class TestSchemaUIGenerator(unittest.TestCase):
    """Verifies DDL parsing, TypeScript models, Zod validation, and React CRUD components."""

    def setUp(self):
        self.generator = SchemaUIGenerator()
        self.sample_ddl = """
        CREATE TABLE documents (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            title TEXT NOT NULL,
            content TEXT,
            views_count INTEGER DEFAULT 0,
            is_published BOOLEAN DEFAULT false,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """

    def test_ddl_parsing(self):
        """Parses DDL into structured TableDefinition."""
        tables = self.generator.parse_sql_ddl(self.sample_ddl)
        self.assertEqual(len(tables), 1)

        tbl = tables[0]
        self.assertEqual(tbl.table_name, "documents")
        self.assertEqual(tbl.display_name, "Documents")
        self.assertEqual(len(tbl.columns), 7)

        col_map = {c.name: c for c in tbl.columns}
        self.assertEqual(col_map["id"].ts_type, "string")
        self.assertEqual(col_map["views_count"].ts_type, "number")
        self.assertEqual(col_map["is_published"].ts_type, "boolean")

    def test_typescript_interface_generation(self):
        """Generates TypeScript interfaces and mutation types."""
        tables = self.generator.parse_sql_ddl(self.sample_ddl)
        ts_code = self.generator.generate_typescript_interface(tables[0])

        self.assertIn("export interface Documents {", ts_code)
        self.assertIn("title: string;", ts_code)
        self.assertIn("views_count?: number;", ts_code)
        self.assertIn("is_published?: boolean;", ts_code)
        self.assertIn("export type NewDocuments =", ts_code)
        self.assertIn("export type UpdateDocuments =", ts_code)

    def test_zod_schema_generation(self):
        """Generates Zod runtime schemas with proper validation constraints."""
        tables = self.generator.parse_sql_ddl(self.sample_ddl)
        zod_code = self.generator.generate_zod_schema(tables[0])

        self.assertIn("import { z } from 'zod';", zod_code)
        self.assertIn("export const DocumentsSchema = z.object({", zod_code)
        self.assertIn("title: z.string(),", zod_code)
        self.assertIn("views_count: z.number().nullable().optional(),", zod_code)
        self.assertIn("export type DocumentsInput = z.infer<typeof DocumentsSchema>;", zod_code)

    def test_react_crud_component_generation(self):
        """Generates React/Tailwind CRUD Data Table with search, sort, and pagination."""
        tables = self.generator.parse_sql_ddl(self.sample_ddl)
        react_code = self.generator.generate_react_crud_component(tables[0])

        self.assertIn("export const DocumentsDataTable: React.FC<DocumentsTableProps>", react_code)
        self.assertIn("const [searchTerm, setSearchTerm] = useState('');", react_code)
        self.assertIn("const [sortField, setSortField] = useState", react_code)
        self.assertIn("const [currentPage, setCurrentPage] = useState(1);", react_code)
        self.assertIn("handleSort", react_code)
        self.assertIn("paginatedData.map", react_code)
        self.assertIn("onEdit", react_code)
        self.assertIn("onDelete", react_code)


if __name__ == "__main__":
    unittest.main()
