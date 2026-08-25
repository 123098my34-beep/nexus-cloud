"""
Write-Ahead Log (WAL) Event Capture & Streaming Engine
Nexus Engine Storage Layer
"""

import json
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Dict, List, Optional


class WALOperation(str, Enum):
    INSERT = "INSERT"
    UPDATE = "UPDATE"
    DELETE = "DELETE"
    SCHEMA_CHANGE = "SCHEMA_CHANGE"


@dataclass(frozen=True)
class WALEvent:
    event_id: str
    tx_id: str
    tenant_id: str
    branch_id: str
    table_name: str
    operation: WALOperation
    timestamp: str
    old_record: Optional[Dict[str, Any]] = None
    new_record: Optional[Dict[str, Any]] = None
    metadata: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["operation"] = self.operation.value
        return d


class WALStreamer:
    """
    Immutable, thread-safe Write-Ahead Log event capture and streaming engine.
    Supports pub/sub subscriptions for real-time replication and CDC (Change Data Capture).
    """

    def __init__(self):
        self._lock = threading.RLock()
        self._events: List[WALEvent] = []
        self._subscribers: Dict[str, Dict[str, Any]] = {}
        self._seq = 0

    def record_event(self, event: WALEvent) -> WALEvent:
        with self._lock:
            self._events.append(event)
            self._notify_subscribers(event)
            return event

    def record_mutation(
        self,
        tenant_id: str,
        branch_id: str,
        table_name: str,
        operation: WALOperation | str,
        old_record: Optional[Dict[str, Any]] = None,
        new_record: Optional[Dict[str, Any]] = None,
        tx_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> WALEvent:
        if isinstance(operation, str):
            operation = WALOperation(operation.upper())

        with self._lock:
            self._seq += 1
            event_id = f"wal_{self._seq:08d}_{uuid.uuid4().hex[:8]}"
            tx = tx_id or f"tx_{uuid.uuid4().hex[:12]}"
            ts = datetime.now(timezone.utc).isoformat()

            event = WALEvent(
                event_id=event_id,
                tx_id=tx,
                tenant_id=tenant_id,
                branch_id=branch_id,
                table_name=table_name,
                operation=operation,
                timestamp=ts,
                old_record=dict(old_record) if old_record else None,
                new_record=dict(new_record) if new_record else None,
                metadata=dict(metadata) if metadata else None,
            )
            return self.record_event(event)

    def get_events(
        self,
        tenant_id: Optional[str] = None,
        branch_id: Optional[str] = None,
        table_name: Optional[str] = None,
        since_event_id: Optional[str] = None,
        limit: int = 100,
    ) -> List[WALEvent]:
        with self._lock:
            results = []
            found_since = since_event_id is None

            for evt in self._events:
                if not found_since:
                    if evt.event_id == since_event_id:
                        found_since = True
                    continue

                if tenant_id is not None and evt.tenant_id != tenant_id:
                    continue
                if branch_id is not None and evt.branch_id != branch_id:
                    continue
                if table_name is not None and evt.table_name != table_name:
                    continue

                results.append(evt)
                if len(results) >= limit:
                    break

            return results

    def subscribe(
        self,
        callback: Callable[[WALEvent], None],
        tenant_id: Optional[str] = None,
        branch_id: Optional[str] = None,
    ) -> str:
        with self._lock:
            sub_id = f"sub_{uuid.uuid4().hex[:12]}"
            self._subscribers[sub_id] = {
                "callback": callback,
                "tenant_id": tenant_id,
                "branch_id": branch_id,
            }
            return sub_id

    def unsubscribe(self, sub_id: str) -> bool:
        with self._lock:
            return self._subscribers.pop(sub_id, None) is not None

    def _notify_subscribers(self, event: WALEvent) -> None:
        for sub_id, sub in list(self._subscribers.items()):
            if sub["tenant_id"] is not None and sub["tenant_id"] != event.tenant_id:
                continue
            if sub["branch_id"] is not None and sub["branch_id"] != event.branch_id:
                continue
            try:
                sub["callback"](event)
            except Exception as e:
                # Log or handle subscriber error safely without interrupting WAL
                pass

    def clear(self) -> None:
        with self._lock:
            self._events.clear()
            self._subscribers.clear()
            self._seq = 0
