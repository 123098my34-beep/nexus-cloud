#!/usr/bin/env python3
"""
Comprehensive Unit & Invariant Test Suite for Pageserver & Continuous PITR Archiver
Verifies 8KB page versioning, sub-5ms branching, S3 compaction, and Point-in-Time Recovery.
"""

import os
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path

# Add project root to sys.path
project_root = Path(__file__).resolve().parents[2]
if str(project_root) not in sys.path:
    sys.path.insert(0, str(project_root))

from nexus_engine.storage.pageserver import (
    BranchConflictError,
    BranchNotFoundError,
    MockS3Client,
    NeonPageServer,
    PageDelta,
    PageImage,
    PageKey,
    PAGE_SIZE,
)
from nexus_engine.storage.pitr_archiver import (
    PointInTimeRecoveryEngine,
    WALGContinuousArchiver,
    WALRecord,
)


class TestPageserverAndPITR(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="nexus_pageserver_test_")
        self.s3_client = MockS3Client(root_dir=os.path.join(self.test_dir, "s3_root"))
        self.pageserver = NeonPageServer(s3_client=self.s3_client)
        self.archiver = WALGContinuousArchiver(pageserver=self.pageserver, s3_client=self.s3_client)
        self.pitr = PointInTimeRecoveryEngine(archiver=self.archiver)

        self.tenant_id = "tenant_finance_corp"
        self.pageserver.create_tenant(self.tenant_id)

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    # -------------------------------------------------------------
    # 1. 8KB Page Versioning & LSN Delta Reconstruction
    # -------------------------------------------------------------
    def test_8kb_page_versioning_and_lsn_deltas(self):
        """Verifies 8KB page buffer integrity, byte offsets, and delta reconstruction across LSNs."""
        rel_id = "accounts"
        blk_no = 0

        # 1. Initialize Base Page at LSN 100
        initial_data = {"rows": [{"id": 1, "owner": "Alice", "balance": 1000}]}
        img100 = self.pageserver.put_base_page(
            tenant_id=self.tenant_id,
            branch_id="main",
            rel_id=rel_id,
            blk_no=blk_no,
            data=initial_data,
            lsn=100
        )
        self.assertEqual(len(img100.data), PAGE_SIZE)
        self.assertEqual(img100.data[0:4], b"NXPG")

        # 2. Append WAL Delta at LSN 110: Insert Bob
        self.pageserver.append_wal_record(
            tenant_id=self.tenant_id,
            branch_id="main",
            rel_id=rel_id,
            blk_no=blk_no,
            redo_op="INSERT_TUPLE",
            redo_payload={"tuple": {"id": 2, "owner": "Bob", "balance": 500}},
            lsn=110
        )

        # 3. Append WAL Delta at LSN 120: Update Alice balance to 1500
        self.pageserver.append_wal_record(
            tenant_id=self.tenant_id,
            branch_id="main",
            rel_id=rel_id,
            blk_no=blk_no,
            redo_op="UPDATE_TUPLE",
            redo_payload={"id": 1, "updates": {"balance": 1500}},
            lsn=120
        )

        # 4. Append WAL Delta at LSN 130: Direct byte write to page tail
        self.pageserver.append_wal_record(
            tenant_id=self.tenant_id,
            branch_id="main",
            rel_id=rel_id,
            blk_no=blk_no,
            redo_op="WRITE_BYTES",
            redo_payload={"offset": 8000, "data": b"CHECKSUM_OK_130"},
            lsn=130
        )

        # Time-Travel Verification at each historical LSN:
        # At LSN 100: Only Alice (1000)
        p100 = self.pageserver.get_page_at_lsn(self.tenant_id, "main", rel_id, blk_no, lsn=100)
        self.assertEqual(len(p100.metadata["rows"]), 1)
        self.assertEqual(p100.metadata["rows"][0]["balance"], 1000)

        # At LSN 110: Alice (1000) and Bob (500)
        p110 = self.pageserver.get_page_at_lsn(self.tenant_id, "main", rel_id, blk_no, lsn=110)
        self.assertEqual(len(p110.metadata["rows"]), 2)
        self.assertEqual(p110.metadata["rows"][0]["balance"], 1000)
        self.assertEqual(p110.metadata["rows"][1]["owner"], "Bob")

        # At LSN 120: Alice (1500) and Bob (500)
        p120 = self.pageserver.get_page_at_lsn(self.tenant_id, "main", rel_id, blk_no, lsn=120)
        self.assertEqual(p120.metadata["rows"][0]["balance"], 1500)
        self.assertEqual(p120.data[8000:8015], b"\x00" * 15)  # Byte write hasn't happened yet

        # At LSN 130: Latest state with byte write
        p130 = self.pageserver.get_page_at_lsn(self.tenant_id, "main", rel_id, blk_no, lsn=130)
        self.assertEqual(p130.data[8000:8015], b"CHECKSUM_OK_130")

    # -------------------------------------------------------------
    # 2. Sub-5ms Branching & Timeline Isolation Tests
    # -------------------------------------------------------------
    def test_sub_5ms_branching_and_time_travel(self):
        """Verifies instant zero-copy branching (<5ms) at exact historical LSNs."""
        rel_id = "orders"
        blk_no = 0

        # Seed initial page at LSN 10
        self.pageserver.put_base_page(
            self.tenant_id, "main", rel_id, blk_no,
            data={"rows": [{"order_id": 1, "amount": 100}]},
            lsn=10
        )

        # Append 10 sequential mutations on main up to LSN 110
        for i in range(2, 12):
            self.pageserver.append_wal_record(
                self.tenant_id, "main", rel_id, blk_no,
                redo_op="INSERT_TUPLE",
                redo_payload={"tuple": {"order_id": i, "amount": i * 50}},
                lsn=i * 10
            )

        # 1. Benchmark Zero-Copy Fork at LSN 50 (5 orders)
        t0 = time.perf_counter()
        fork_res1 = self.pageserver.create_branch(
            tenant_id=self.tenant_id,
            new_branch_id="pr-50-early",
            parent_branch_id="main",
            at_lsn=50
        )
        duration_ms1 = (time.perf_counter() - t0) * 1000
        self.assertLess(duration_ms1, 5.0, f"Branch fork took {duration_ms1:.2f}ms (must be <5ms)")
        self.assertEqual(fork_res1["fork_lsn"], 50)

        # 2. Benchmark Zero-Copy Fork at LSN 90 (9 orders)
        t0 = time.perf_counter()
        fork_res2 = self.pageserver.create_branch(
            tenant_id=self.tenant_id,
            new_branch_id="pr-90-late",
            parent_branch_id="main",
            at_lsn=90
        )
        duration_ms2 = (time.perf_counter() - t0) * 1000
        self.assertLess(duration_ms2, 5.0, f"Branch fork took {duration_ms2:.2f}ms (must be <5ms)")

        # Verify Time-Travel isolation across branches:
        p_main = self.pageserver.get_page_at_lsn(self.tenant_id, "main", rel_id, blk_no)
        p_pr50 = self.pageserver.get_page_at_lsn(self.tenant_id, "pr-50-early", rel_id, blk_no)
        p_pr90 = self.pageserver.get_page_at_lsn(self.tenant_id, "pr-90-late", rel_id, blk_no)

        self.assertEqual(len(p_main.metadata["rows"]), 11)  # order 1..11
        self.assertEqual(len(p_pr50.metadata["rows"]), 5)   # order 1..5
        self.assertEqual(len(p_pr90.metadata["rows"]), 9)   # order 1..9

        # Write to pr-50-early and verify zero contamination to main or pr-90-late
        self.pageserver.append_wal_record(
            self.tenant_id, "pr-50-early", rel_id, blk_no,
            redo_op="INSERT_TUPLE",
            redo_payload={"tuple": {"order_id": 999, "amount": 9999}},
            lsn=55
        )

        p_pr50_after = self.pageserver.get_page_at_lsn(self.tenant_id, "pr-50-early", rel_id, blk_no)
        p_main_after = self.pageserver.get_page_at_lsn(self.tenant_id, "main", rel_id, blk_no)

        self.assertEqual(len(p_pr50_after.metadata["rows"]), 6)
        self.assertEqual(p_pr50_after.metadata["rows"][-1]["order_id"], 999)
        self.assertEqual(len(p_main_after.metadata["rows"]), 11)  # Unaffected

    # -------------------------------------------------------------
    # 3. Layer Compaction & Tiered S3 Object Offloading
    # -------------------------------------------------------------
    def test_page_compaction_and_s3_tiering(self):
        """Verifies that in-memory deltas compact into S3 Image Layers and prune RAM correctly."""
        rel_id = "users"
        blk_no = 0

        self.pageserver.put_base_page(
            self.tenant_id, "main", rel_id, blk_no,
            data={"rows": [{"user_id": 1, "name": "User 1"}]},
            lsn=10
        )

        # Accumulate 20 deltas
        for i in range(2, 22):
            self.pageserver.append_wal_record(
                self.tenant_id, "main", rel_id, blk_no,
                redo_op="INSERT_TUPLE",
                redo_payload={"tuple": {"user_id": i, "name": f"User {i}"}},
                lsn=i * 10
            )

        branch = self.pageserver.get_branch(self.tenant_id, "main")
        page_key = PageKey(rel_id=rel_id, blk_no=blk_no)
        self.assertEqual(len(branch.deltas[page_key]), 20)

        # Execute Compaction at LSN 210
        layer = self.pageserver.compact_and_flush(self.tenant_id, "main", target_lsn=210)
        self.assertTrue(layer.s3_key.endswith(".json.gz"))
        self.assertGreater(layer.size_bytes, 0)

        # Verify layer file exists on S3
        s3_bytes = self.s3_client.get_object(self.pageserver.s3_bucket, layer.s3_key)
        self.assertGreater(len(s3_bytes), 0)

        # Verify memory deltas older than 210 were pruned
        self.assertEqual(len(branch.deltas.get(page_key, [])), 0)

        # Reconstruct page from S3 Image Layer
        reconstructed = self.pageserver.get_page_at_lsn(self.tenant_id, "main", rel_id, blk_no, lsn=210)
        self.assertEqual(len(reconstructed.metadata["rows"]), 21)
        self.assertEqual(reconstructed.metadata["rows"][-1]["name"], "User 21")

    # -------------------------------------------------------------
    # 4. Continuous WAL-G Archiving & Point-in-Time Recovery (PITR)
    # -------------------------------------------------------------
    def test_continuous_wal_archiving_and_pitr(self):
        """
        Simulates end-to-end continuous WAL archiving and restores a database
        to an exact historical timestamp (RPO = 0).
        """
        rel_id = "ledger"
        blk_no = 0

        # T0: Initial Genesis state (Base Backup)
        t0 = time.time()
        self.pageserver.put_base_page(
            self.tenant_id, "main", rel_id, blk_no,
            data={"rows": [{"acc": "acc_1", "balance": 1000}, {"acc": "acc_2", "balance": 500}]},
            lsn=100
        )
        base_backup = self.archiver.create_base_backup(self.tenant_id, "main")
        self.assertEqual(base_backup.checkpoint_lsn, 100)

        # T1: Deposit $200 to acc_1 (1200)
        time.sleep(0.01)
        t1 = time.time()
        self.archiver.ingest_wal_record(
            tenant_id=self.tenant_id,
            branch_id="main",
            rel_id=rel_id,
            blk_no=blk_no,
            redo_op="UPDATE_TUPLE",
            redo_payload={"id": "acc_1", "updates": {"balance": 1200}},
            timestamp=t1
        )

        # T2: Transfer $400 from acc_1 to acc_2 (acc_1=800, acc_2=900)
        time.sleep(0.01)
        t2 = time.time()
        self.archiver.ingest_wal_record(
            tenant_id=self.tenant_id,
            branch_id="main",
            rel_id=rel_id,
            blk_no=blk_no,
            redo_op="UPDATE_TUPLE",
            redo_payload={"id": "acc_1", "updates": {"balance": 800}},
            timestamp=t2
        )
        self.archiver.ingest_wal_record(
            tenant_id=self.tenant_id,
            branch_id="main",
            rel_id=rel_id,
            blk_no=blk_no,
            redo_op="UPDATE_TUPLE",
            redo_payload={"id": "acc_2", "updates": {"balance": 900}},
            timestamp=t2
        )

        # T3: Corrupt disaster event (accidental delete/zeroing)
        time.sleep(0.01)
        t3 = time.time()
        self.archiver.ingest_wal_record(
            tenant_id=self.tenant_id,
            branch_id="main",
            rel_id=rel_id,
            blk_no=blk_no,
            redo_op="DELETE_TUPLE",
            redo_payload={"id": "acc_1"},
            timestamp=t3
        )
        self.archiver.ingest_wal_record(
            tenant_id=self.tenant_id,
            branch_id="main",
            rel_id=rel_id,
            blk_no=blk_no,
            redo_op="DELETE_TUPLE",
            redo_payload={"id": "acc_2"},
            timestamp=t3
        )

        # Verify main branch is corrupted at T3
        p_corrupted = self.pageserver.get_page_at_lsn(self.tenant_id, "main", rel_id, blk_no)
        self.assertEqual(len(p_corrupted.metadata["rows"]), 0)

        # ---------------------------------------------------------
        # EXECUTE POINT-IN-TIME RECOVERY TO T2 (Before disaster)
        # ---------------------------------------------------------
        t_pitr_start = time.perf_counter()
        pitr_res = self.pitr.restore_to_timestamp(
            tenant_id=self.tenant_id,
            target_timestamp=t2,
            source_branch="main",
            target_branch="pitr_recovery_branch"
        )
        pitr_duration_ms = (time.perf_counter() - t_pitr_start) * 1000

        self.assertEqual(pitr_res["status"], "RESTORED")
        self.assertEqual(pitr_res["restored_branch"], "pitr_recovery_branch")
        self.assertLess(pitr_duration_ms, 50.0, f"PITR took {pitr_duration_ms:.2f}ms (must be <50ms)")

        # Verify Restored Branch has exact state at T2:
        p_restored = self.pageserver.get_page_at_lsn(self.tenant_id, "pitr_recovery_branch", rel_id, blk_no)
        rows_map = {r["acc"]: r["balance"] for r in p_restored.metadata["rows"]}
        self.assertEqual(rows_map["acc_1"], 800)
        self.assertEqual(rows_map["acc_2"], 900)

        # Test LSN-based exact restoration
        pitr_lsn_res = self.pitr.restore_to_lsn(
            tenant_id=self.tenant_id,
            target_lsn=100,
            source_branch="main",
            target_branch="pitr_genesis_branch"
        )
        self.assertEqual(pitr_lsn_res["status"], "RESTORED")
        p_genesis = self.pageserver.get_page_at_lsn(self.tenant_id, "pitr_genesis_branch", rel_id, blk_no)
        self.assertEqual(len(p_genesis.metadata["rows"]), 2)
        self.assertEqual(p_genesis.metadata["rows"][0]["balance"], 1000)

    # -------------------------------------------------------------
    # 5. Multi-Page Relations & Block Numbers
    # -------------------------------------------------------------
    def test_multi_page_blocks(self):
        """Verifies independent block indexing (blk_no=0, 1, 2) within the same relation."""
        rel_id = "products"

        for blk in range(5):
            self.pageserver.put_base_page(
                self.tenant_id, "main", rel_id, blk_no=blk,
                data={"rows": [{"product_id": blk * 100, "name": f"Product Block {blk}"}]},
                lsn=10
            )

        # Mutate block 2 only
        self.pageserver.append_wal_record(
            self.tenant_id, "main", rel_id, blk_no=2,
            redo_op="INSERT_TUPLE",
            redo_payload={"tuple": {"product_id": 201, "name": "Product 201"}},
            lsn=20
        )

        p0 = self.pageserver.get_page_at_lsn(self.tenant_id, "main", rel_id, blk_no=0)
        p2 = self.pageserver.get_page_at_lsn(self.tenant_id, "main", rel_id, blk_no=2)
        p4 = self.pageserver.get_page_at_lsn(self.tenant_id, "main", rel_id, blk_no=4)

        self.assertEqual(len(p0.metadata["rows"]), 1)
        self.assertEqual(len(p2.metadata["rows"]), 2)
        self.assertEqual(len(p4.metadata["rows"]), 1)


if __name__ == "__main__":
    unittest.main()
