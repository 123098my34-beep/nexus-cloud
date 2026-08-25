"""
Nexus Engine: Continuous WAL-G Style Archiving & Point-in-Time Recovery (PITR) Engine
Streams continuous WAL records to S3/GCS, manages delta base backups,
and restores tenant databases to any historical timestamp or LSN with RPO = 0.
"""

from __future__ import annotations

import copy
import datetime
import gzip
import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from nexus_engine.storage.pageserver import (
    LayerFile,
    LayerType,
    MockS3Client,
    NeonPageServer,
    PageDelta,
    PageImage,
    PageKey,
    StorageError,
)


class PITRError(StorageError):
    """Raised when point-in-time recovery cannot be satisfied."""
    pass


@dataclass
class WALRecord:
    """Logical WAL record emitted by transactions."""
    tenant_id: str
    branch_id: str
    lsn: int
    prev_lsn: int
    rel_id: str
    blk_no: int
    redo_op: str
    redo_payload: Dict[str, Any]
    timestamp: float = field(default_factory=time.time)
    tx_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "branch_id": self.branch_id,
            "lsn": self.lsn,
            "prev_lsn": self.prev_lsn,
            "rel_id": self.rel_id,
            "blk_no": self.blk_no,
            "redo_op": self.redo_op,
            "redo_payload": self.redo_payload,
            "timestamp": self.timestamp,
            "tx_id": self.tx_id,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> WALRecord:
        return cls(
            tenant_id=d["tenant_id"],
            branch_id=d["branch_id"],
            lsn=d["lsn"],
            prev_lsn=d["prev_lsn"],
            rel_id=d["rel_id"],
            blk_no=d["blk_no"],
            redo_op=d["redo_op"],
            redo_payload=d["redo_payload"],
            timestamp=d.get("timestamp", time.time()),
            tx_id=d.get("tx_id"),
        )


@dataclass
class WALSegment:
    """Compressed WAL segment file archived to S3 object storage."""
    segment_id: str
    tenant_id: str
    branch_id: str
    start_lsn: int
    end_lsn: int
    start_time: float
    end_time: float
    record_count: int
    s3_key: str
    sha256_checksum: str
    size_bytes: int


@dataclass
class BaseBackupMetadata:
    """Full database snapshot metadata reference for PITR baseline."""
    backup_id: str
    tenant_id: str
    branch_id: str
    checkpoint_lsn: int
    timestamp: float
    layer_s3_keys: List[str]
    s3_manifest_key: str
    total_pages: int
    size_bytes: int


class WALGContinuousArchiver:
    """
    Continuous WAL archiver streaming transaction mutations to S3/GCS.
    Packages WAL records into immutable, compressed segments with cryptographic checksums.
    """

    def __init__(
        self,
        pageserver: NeonPageServer,
        s3_client: Optional[MockS3Client] = None,
        s3_bucket: str = "nexus-storage-bucket",
        segment_record_threshold: int = 50,
    ):
        self._lock = threading.RLock()
        self.pageserver = pageserver
        self.s3_client = s3_client or pageserver.s3_client
        self.s3_bucket = s3_bucket
        self.segment_record_threshold = segment_record_threshold

        # In-memory WAL buffers: (tenant_id, branch_id) -> list of WALRecord
        self._wal_buffers: Dict[Tuple[str, str], List[WALRecord]] = {}
        # Archived segments: (tenant_id, branch_id) -> list of WALSegment
        self._archived_segments: Dict[Tuple[str, str], List[WALSegment]] = {}
        # Base Backups: (tenant_id, branch_id) -> list of BaseBackupMetadata
        self._base_backups: Dict[Tuple[str, str], List[BaseBackupMetadata]] = {}

    def ingest_wal_record(
        self,
        tenant_id: str,
        branch_id: str,
        rel_id: str,
        blk_no: int,
        redo_op: str,
        redo_payload: Dict[str, Any],
        tx_id: Optional[str] = None,
        timestamp: Optional[float] = None,
    ) -> WALRecord:
        """
        Ingests a WAL record into the storage pageserver and the continuous archiver stream.
        """
        record_time = timestamp if timestamp is not None else time.time()

        with self._lock:
            # 1. Append delta to pageserver
            delta = self.pageserver.append_wal_record(
                tenant_id=tenant_id,
                branch_id=branch_id,
                rel_id=rel_id,
                blk_no=blk_no,
                redo_op=redo_op,
                redo_payload=redo_payload
            )

            record = WALRecord(
                tenant_id=tenant_id,
                branch_id=branch_id,
                lsn=delta.lsn,
                prev_lsn=delta.prev_lsn,
                rel_id=rel_id,
                blk_no=blk_no,
                redo_op=redo_op,
                redo_payload=redo_payload,
                timestamp=record_time,
                tx_id=tx_id
            )

            buf_key = (tenant_id, branch_id)
            if buf_key not in self._wal_buffers:
                self._wal_buffers[buf_key] = []
            self._wal_buffers[buf_key].append(record)

            # Auto-flush segment if threshold reached
            if len(self._wal_buffers[buf_key]) >= self.segment_record_threshold:
                self.flush_wal_segment(tenant_id, branch_id)

            return record

    def flush_wal_segment(self, tenant_id: str, branch_id: str) -> Optional[WALSegment]:
        """
        Compresses buffered WAL records into an immutable segment and uploads to S3.
        """
        buf_key = (tenant_id, branch_id)
        with self._lock:
            buffer = self._wal_buffers.get(buf_key, [])
            if not buffer:
                return None

            start_lsn = buffer[0].lsn
            end_lsn = buffer[-1].lsn
            start_time = buffer[0].timestamp
            end_time = buffer[-1].timestamp
            segment_id = f"wal_{start_lsn}_{end_lsn}_{int(time.time()*1000)}"

            payload = {
                "segment_id": segment_id,
                "tenant_id": tenant_id,
                "branch_id": branch_id,
                "start_lsn": start_lsn,
                "end_lsn": end_lsn,
                "start_time": start_time,
                "end_time": end_time,
                "records": [r.to_dict() for r in buffer]
            }

            raw_json = json.dumps(payload).encode("utf-8")
            compressed_data = gzip.compress(raw_json)
            sha256 = hashlib.sha256(compressed_data).hexdigest()

            s3_key = f"tenants/{tenant_id}/branches/{branch_id}/wal/{segment_id}.json.gz"
            self.s3_client.put_object(self.s3_bucket, s3_key, compressed_data)

            segment = WALSegment(
                segment_id=segment_id,
                tenant_id=tenant_id,
                branch_id=branch_id,
                start_lsn=start_lsn,
                end_lsn=end_lsn,
                start_time=start_time,
                end_time=end_time,
                record_count=len(buffer),
                s3_key=s3_key,
                sha256_checksum=sha256,
                size_bytes=len(compressed_data)
            )

            if buf_key not in self._archived_segments:
                self._archived_segments[buf_key] = []
            self._archived_segments[buf_key].append(segment)

            # Clear flushed buffer
            self._wal_buffers[buf_key] = []
            return segment

    def create_base_backup(self, tenant_id: str, branch_id: str) -> BaseBackupMetadata:
        """
        Creates a full checkpoint base backup, compacting all pages into S3 layers
        and recording backup metadata manifest.
        """
        with self._lock:
            # 1. Flush any active WAL segment first
            self.flush_wal_segment(tenant_id, branch_id)

            branch = self.pageserver.get_branch(tenant_id, branch_id)
            checkpoint_lsn = branch.current_lsn

            # 2. Compact memory state to S3 Layer
            layer = self.pageserver.compact_and_flush(tenant_id, branch_id, target_lsn=checkpoint_lsn)

            backup_id = f"base_{checkpoint_lsn}_{int(time.time()*1000)}"
            manifest = {
                "backup_id": backup_id,
                "tenant_id": tenant_id,
                "branch_id": branch_id,
                "checkpoint_lsn": checkpoint_lsn,
                "timestamp": time.time(),
                "layer_s3_keys": [layer.s3_key],
                "total_pages": len(layer.page_keys),
            }

            compressed_manifest = gzip.compress(json.dumps(manifest).encode("utf-8"))
            s3_manifest_key = f"tenants/{tenant_id}/branches/{branch_id}/backups/{backup_id}_manifest.json.gz"
            self.s3_client.put_object(self.s3_bucket, s3_manifest_key, compressed_manifest)

            backup_meta = BaseBackupMetadata(
                backup_id=backup_id,
                tenant_id=tenant_id,
                branch_id=branch_id,
                checkpoint_lsn=checkpoint_lsn,
                timestamp=manifest["timestamp"],
                layer_s3_keys=[layer.s3_key],
                s3_manifest_key=s3_manifest_key,
                total_pages=len(layer.page_keys),
                size_bytes=len(compressed_manifest) + layer.size_bytes
            )

            buf_key = (tenant_id, branch_id)
            if buf_key not in self._base_backups:
                self._base_backups[buf_key] = []
            self._base_backups[buf_key].append(backup_meta)

            return backup_meta


class PointInTimeRecoveryEngine:
    """
    Point-in-Time Recovery (PITR) Engine.
    Restores database state to any arbitrary historical timestamp or LSN with RPO = 0.
    """

    def __init__(self, archiver: WALGContinuousArchiver):
        self.archiver = archiver
        self.pageserver = archiver.pageserver
        self.s3_client = archiver.s3_client
        self.s3_bucket = archiver.s3_bucket

    def _find_candidate_base_backup(
        self,
        tenant_id: str,
        source_branch: str,
        target_timestamp: Optional[float] = None,
        target_lsn: Optional[int] = None,
    ) -> Optional[BaseBackupMetadata]:
        """Finds the most recent base backup created $\\le target$."""
        key = (tenant_id, source_branch)
        backups = self.archiver._base_backups.get(key, [])
        if not backups:
            return None

        candidates = []
        for b in backups:
            if target_lsn is not None and b.checkpoint_lsn <= target_lsn:
                candidates.append(b)
            elif target_timestamp is not None and b.timestamp <= target_timestamp:
                candidates.append(b)

        if not candidates:
            return None
        # Return latest matching backup
        return max(candidates, key=lambda x: x.checkpoint_lsn)

    def _load_wal_records_range(
        self,
        tenant_id: str,
        source_branch: str,
        from_lsn: int,
        target_lsn: Optional[int] = None,
        target_timestamp: Optional[float] = None,
    ) -> List[WALRecord]:
        """Loads and filters all archived and in-memory WAL records up to the target."""
        records: List[WALRecord] = []
        key = (tenant_id, source_branch)

        # 1. Read from archived S3 segments
        segments = self.archiver._archived_segments.get(key, [])
        for seg in segments:
            if seg.end_lsn > from_lsn:
                raw_bytes = self.s3_client.get_object(self.s3_bucket, seg.s3_key)
                decompressed = gzip.decompress(raw_bytes)
                seg_dict = json.loads(decompressed.decode("utf-8"))
                for r_dict in seg_dict.get("records", []):
                    rec = WALRecord.from_dict(r_dict)
                    if rec.lsn > from_lsn:
                        records.append(rec)

        # 2. Read from in-memory unflushed buffer
        unflushed = self.archiver._wal_buffers.get(key, [])
        for rec in unflushed:
            if rec.lsn > from_lsn:
                records.append(rec)

        # 3. Sort and filter strictly up to target
        filtered: List[WALRecord] = []
        for r in sorted(records, key=lambda x: x.lsn):
            if target_lsn is not None and r.lsn > target_lsn:
                break
            if target_timestamp is not None and r.timestamp > target_timestamp:
                break
            filtered.append(r)

        return filtered

    def restore_to_timestamp(
        self,
        tenant_id: str,
        target_timestamp: float | str,
        source_branch: str = "main",
        target_branch: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Executes Point-in-Time Recovery to an exact historical timestamp.
        Guarantees RPO = 0 consistency.
        """
        t0 = time.perf_counter()

        if isinstance(target_timestamp, str):
            # Parse ISO8601 string
            target_ts = datetime.datetime.fromisoformat(target_timestamp.replace("Z", "+00:00")).timestamp()
        else:
            target_ts = float(target_timestamp)

        # Ensure active WAL is flushed
        self.archiver.flush_wal_segment(tenant_id, source_branch)

        # 1. Locate baseline backup
        base_backup = self._find_candidate_base_backup(
            tenant_id=tenant_id,
            source_branch=source_branch,
            target_timestamp=target_ts
        )
        base_lsn = base_backup.checkpoint_lsn if base_backup else 0

        # 2. Retrieve continuous WAL records from base_lsn up to target_ts
        wal_records = self._load_wal_records_range(
            tenant_id=tenant_id,
            source_branch=source_branch,
            from_lsn=base_lsn,
            target_timestamp=target_ts
        )

        effective_lsn = wal_records[-1].lsn if wal_records else base_lsn

        # 3. Instantiate restored branch in Pageserver
        restored_branch_id = target_branch or f"pitr_{int(target_ts)}_{int(time.time()*1000)}"
        self.pageserver.create_branch(
            tenant_id=tenant_id,
            new_branch_id=restored_branch_id,
            parent_branch_id=source_branch,
            at_lsn=effective_lsn
        )

        # 4. If base backup existed, attach its layer file to new branch
        if base_backup:
            new_branch = self.pageserver.get_branch(tenant_id, restored_branch_id)
            for s3_key in base_backup.layer_s3_keys:
                layer_file = LayerFile(
                    layer_id=f"pitr_base_{base_backup.backup_id}",
                    tenant_id=tenant_id,
                    branch_id=restored_branch_id,
                    layer_type=LayerType.IMAGE_LAYER,
                    start_lsn=0,
                    end_lsn=base_backup.checkpoint_lsn,
                    page_keys=[],
                    s3_key=s3_key
                )
                new_branch.layers.append(layer_file)

        # 5. Replay WAL delta records into new branch
        for rec in wal_records:
            self.pageserver.append_wal_record(
                tenant_id=tenant_id,
                branch_id=restored_branch_id,
                rel_id=rec.rel_id,
                blk_no=rec.blk_no,
                redo_op=rec.redo_op,
                redo_payload=rec.redo_payload,
                lsn=rec.lsn
            )

        duration_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "status": "RESTORED",
            "tenant_id": tenant_id,
            "source_branch": source_branch,
            "restored_branch": restored_branch_id,
            "target_timestamp": target_ts,
            "restored_lsn": effective_lsn,
            "base_backup_used": base_backup.backup_id if base_backup else "GENESIS",
            "wal_records_replayed": len(wal_records),
            "recovery_duration_ms": round(duration_ms, 3)
        }

    def restore_to_lsn(
        self,
        tenant_id: str,
        target_lsn: int,
        source_branch: str = "main",
        target_branch: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Executes Point-in-Time Recovery to an exact historical LSN.
        """
        t0 = time.perf_counter()

        self.archiver.flush_wal_segment(tenant_id, source_branch)

        base_backup = self._find_candidate_base_backup(
            tenant_id=tenant_id,
            source_branch=source_branch,
            target_lsn=target_lsn
        )
        base_lsn = base_backup.checkpoint_lsn if base_backup else 0

        wal_records = self._load_wal_records_range(
            tenant_id=tenant_id,
            source_branch=source_branch,
            from_lsn=base_lsn,
            target_lsn=target_lsn
        )

        restored_branch_id = target_branch or f"pitr_lsn_{target_lsn}_{int(time.time()*1000)}"
        self.pageserver.create_branch(
            tenant_id=tenant_id,
            new_branch_id=restored_branch_id,
            parent_branch_id=source_branch,
            at_lsn=target_lsn
        )

        for rec in wal_records:
            self.pageserver.append_wal_record(
                tenant_id=tenant_id,
                branch_id=restored_branch_id,
                rel_id=rec.rel_id,
                blk_no=rec.blk_no,
                redo_op=rec.redo_op,
                redo_payload=rec.redo_payload,
                lsn=rec.lsn
            )

        duration_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "status": "RESTORED",
            "tenant_id": tenant_id,
            "source_branch": source_branch,
            "restored_branch": restored_branch_id,
            "target_lsn": target_lsn,
            "base_backup_used": base_backup.backup_id if base_backup else "GENESIS",
            "wal_records_replayed": len(wal_records),
            "recovery_duration_ms": round(duration_ms, 3)
        }
