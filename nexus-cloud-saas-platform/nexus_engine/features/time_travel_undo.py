"""
Nexus Engine: Visual Time-Travel & 1-Click "Undo Mistake" Engine
Enables developers to inspect historical database checkpoints, preview past state in
ephemeral sandboxes, and revert accidental drops/corruptions with zero data loss (RPO=0).
"""

from __future__ import annotations

import copy
import datetime
import json
import sqlite3
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple


@dataclass
class CheckpointMetadata:
    checkpoint_id: str
    tenant_id: str
    timestamp: float
    iso_timestamp: str
    description: str
    table_names: List[str]
    row_counts: Dict[str, int]
    lsn: int
    tags: List[str] = field(default_factory=list)
    state_snapshot: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)


@dataclass
class SandboxPreviewSession:
    session_id: str
    tenant_id: str
    checkpoint_id: str
    created_at: float
    table_data: Dict[str, List[Dict[str, Any]]]
    schema_sql: str
    is_active: bool = True


class TimeTravelUndoEngine:
    """
    Manages continuous checkpointing, ephemeral sandboxed time-travel previews,
    and 1-click state reversal.
    """

    def __init__(self):
        self._checkpoints: Dict[str, List[CheckpointMetadata]] = {}  # tenant_id -> list of checkpoints
        self._active_sandboxes: Dict[str, SandboxPreviewSession] = {}
        self._current_lsn: Dict[str, int] = {}

    def _get_tenant_checkpoints(self, tenant_id: str) -> List[CheckpointMetadata]:
        if tenant_id not in self._checkpoints:
            self._checkpoints[tenant_id] = []
            self._current_lsn[tenant_id] = 100
        return self._checkpoints[tenant_id]

    def create_checkpoint(
        self,
        tenant_id: str,
        description: str,
        current_data: Dict[str, List[Dict[str, Any]]],
        schema_sql: Optional[str] = None,
        tags: Optional[List[str]] = None,
        timestamp: Optional[float] = None
    ) -> CheckpointMetadata:
        """Records an immutable historical checkpoint with deep state snapshots."""
        checkpoints = self._get_tenant_checkpoints(tenant_id)
        now = timestamp or time.time()
        iso_str = datetime.datetime.fromtimestamp(now, datetime.timezone.utc).isoformat()
        
        self._current_lsn[tenant_id] += 1
        lsn = self._current_lsn[tenant_id]

        checkpoint_id = f"chk_{int(now*1000)}_{len(checkpoints)+1}"
        
        # Calculate row counts
        row_counts = {tbl: len(rows) for tbl, rows in current_data.items()}

        checkpoint = CheckpointMetadata(
            checkpoint_id=checkpoint_id,
            tenant_id=tenant_id,
            timestamp=now,
            iso_timestamp=iso_str,
            description=description,
            table_names=list(current_data.keys()),
            row_counts=row_counts,
            lsn=lsn,
            tags=tags or ["manual_snapshot"],
            state_snapshot=copy.deepcopy(current_data)
        )

        checkpoints.append(checkpoint)
        return checkpoint

    def list_checkpoints(self, tenant_id: str) -> List[Dict[str, Any]]:
        """Returns visual chronological timeline of all available rollback points."""
        checkpoints = self._get_tenant_checkpoints(tenant_id)
        return [
            {
                "checkpoint_id": c.checkpoint_id,
                "timestamp": c.timestamp,
                "iso_timestamp": c.iso_timestamp,
                "description": c.description,
                "tables": c.table_names,
                "row_counts": c.row_counts,
                "lsn": c.lsn,
                "tags": c.tags
            }
            for c in reversed(checkpoints)
        ]

    def get_checkpoint(self, tenant_id: str, checkpoint_id: str) -> Optional[CheckpointMetadata]:
        checkpoints = self._get_tenant_checkpoints(tenant_id)
        for c in checkpoints:
            if c.checkpoint_id == checkpoint_id:
                return c
        return None

    def create_sandbox_preview(
        self,
        tenant_id: str,
        checkpoint_id: str
    ) -> SandboxPreviewSession:
        """
        Spins up an ephemeral, isolated preview sandbox representing the historical state
        at the specified checkpoint without altering live production data.
        """
        checkpoint = self.get_checkpoint(tenant_id, checkpoint_id)
        if not checkpoint:
            raise KeyError(f"Checkpoint '{checkpoint_id}' not found for tenant '{tenant_id}'.")

        session_id = f"sandbox_{checkpoint_id}_{int(time.time()*1000)}"
        
        # Build synthetic schema definition
        schema_lines = []
        for tbl, rows in checkpoint.state_snapshot.items():
            if rows:
                cols = ", ".join(f"{k} TEXT" for k in rows[0].keys())
            else:
                cols = "id TEXT PRIMARY KEY, tenant_id TEXT"
            schema_lines.append(f"CREATE TABLE {tbl} ({cols});")

        preview_session = SandboxPreviewSession(
            session_id=session_id,
            tenant_id=tenant_id,
            checkpoint_id=checkpoint_id,
            created_at=time.time(),
            table_data=copy.deepcopy(checkpoint.state_snapshot),
            schema_sql="\n".join(schema_lines)
        )

        self._active_sandboxes[session_id] = preview_session
        return preview_session

    def execute_sandbox_query(
        self,
        session_id: str,
        table_name: str,
        filter_fn: Optional[Callable[[Dict[str, Any]], bool]] = None
    ) -> List[Dict[str, Any]]:
        """Queries the ephemeral sandbox to verify data before confirming an undo operation."""
        session = self._active_sandboxes.get(session_id)
        if not session or not session.is_active:
            raise KeyError(f"Sandbox preview session '{session_id}' is invalid or expired.")

        rows = session.table_data.get(table_name, [])
        if filter_fn:
            return [r for r in rows if filter_fn(r)]
        return rows

    def undo_to_checkpoint(
        self,
        tenant_id: str,
        checkpoint_id: str,
        live_database: Dict[str, List[Dict[str, Any]]]
    ) -> Dict[str, Any]:
        """
        Reverts live database state to the exact checkpoint state with zero data loss.
        Creates an automatic pre-rollback safety snapshot so the undo action itself can be undone.
        """
        checkpoint = self.get_checkpoint(tenant_id, checkpoint_id)
        if not checkpoint:
            raise KeyError(f"Checkpoint '{checkpoint_id}' not found for tenant '{tenant_id}'.")

        # 1. Create automatic pre-rollback safety snapshot
        safety_chk = self.create_checkpoint(
            tenant_id=tenant_id,
            description=f"Auto-Safety Snapshot before rolling back to {checkpoint_id}",
            current_data=live_database,
            tags=["pre_undo_safety"]
        )

        # 2. Compute restore diff metrics
        restored_records_count = sum(len(rows) for rows in checkpoint.state_snapshot.values())
        previous_records_count = sum(len(rows) for rows in live_database.values())

        # 3. Apply state restoration
        live_database.clear()
        for tbl, rows in checkpoint.state_snapshot.items():
            live_database[tbl] = copy.deepcopy(rows)

        return {
            "status": "RESTORED",
            "tenant_id": tenant_id,
            "target_checkpoint_id": checkpoint_id,
            "target_timestamp": checkpoint.iso_timestamp,
            "target_description": checkpoint.description,
            "safety_checkpoint_id": safety_chk.checkpoint_id,
            "restored_tables": list(checkpoint.state_snapshot.keys()),
            "restored_records_count": restored_records_count,
            "previous_records_count": previous_records_count,
            "lsn": checkpoint.lsn
        }
