"""
Nexus Engine: Realtime Streaming Hub & Asynchronous Pub-Sub Mesh
Consumes WAL / CDC events, applies strict Multi-Tenant and Row-Level Security (RLS)
filtering, and broadcasts change events to connected WebSocket/SSE subscribers.
"""

from __future__ import annotations

import asyncio
import dataclasses
import enum
import time
from typing import Any, Callable, Dict, List, Optional, Set, Tuple


class WalAction(str, enum.Enum):
    INSERT = "INSERT"
    UPDATE = "UPDATE"
    DELETE = "DELETE"


@dataclasses.dataclass(frozen=True)
class WalEvent:
    event_id: str
    tenant_id: str
    table: str
    action: WalAction
    new_record: Optional[Dict[str, Any]] = None
    old_record: Optional[Dict[str, Any]] = None
    schema_name: str = "public"
    commit_lsn: int = 0
    commit_timestamp: float = dataclasses.field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "tenant_id": self.tenant_id,
            "schema": self.schema_name,
            "table": self.table,
            "action": self.action.value,
            "new": self.new_record,
            "old": self.old_record,
            "commit_lsn": self.commit_lsn,
            "commit_timestamp": self.commit_timestamp,
        }


# Type for custom RLS predicate: (record, subscriber_context) -> bool
RlsPredicate = Callable[[Dict[str, Any], "SubscriberContext"], bool]


@dataclasses.dataclass
class RlsPolicy:
    name: str
    # If True, admin role bypasses RLS
    allow_admin_bypass: bool = True
    # If specified, requires record[user_field] == subscriber.user_id
    user_id_field: Optional[str] = None
    # Custom functional filter for complex predicate rules
    custom_predicate: Optional[RlsPredicate] = None

    def evaluate(self, record: Optional[Dict[str, Any]], subscriber: "SubscriberContext") -> bool:
        if record is None:
            return True

        # Admin bypass
        if self.allow_admin_bypass and subscriber.role == "admin":
            return True

        # User ownership check
        if self.user_id_field and self.user_id_field in record:
            if str(record[self.user_id_field]) != str(subscriber.user_id):
                return False

        # Custom predicate evaluation
        if self.custom_predicate:
            try:
                if not self.custom_predicate(record, subscriber):
                    return False
            except Exception:
                # Fail-closed security rule
                return False

        return True


@dataclasses.dataclass
class SubscriberContext:
    connection_id: str
    user_id: str
    tenant_id: str
    role: str = "member"
    queue: asyncio.Queue = dataclasses.field(default_factory=asyncio.Queue)
    subscribed_channels: Set[str] = dataclasses.field(default_factory=set)
    channel_policies: Dict[str, RlsPolicy] = dataclasses.field(default_factory=dict)
    connected_at: float = dataclasses.field(default_factory=time.time)


class RealtimeHub:
    """
    High-throughput asynchronous pub-sub hub with tenant boundary enforcement
    and dynamic Row-Level Security (RLS) filtering.
    """

    def __init__(self, max_buffer_per_channel: int = 100) -> None:
        self.max_buffer_per_channel = max_buffer_per_channel
        # Channel -> Set[connection_id]
        self._channels: Dict[str, Set[str]] = {}
        # connection_id -> SubscriberContext
        self._subscribers: Dict[str, SubscriberContext] = {}
        # Metrics
        self.events_processed: int = 0
        self.events_delivered: int = 0
        self.events_dropped_rls: int = 0
        self.events_dropped_tenant: int = 0

    def register_client(
        self,
        connection_id: str,
        user_id: str,
        tenant_id: str,
        role: str = "member",
        max_queue_size: int = 1000,
    ) -> SubscriberContext:
        """Register a new active WebSocket/SSE client connection."""
        if connection_id in self._subscribers:
            self.unregister_client(connection_id)

        ctx = SubscriberContext(
            connection_id=connection_id,
            user_id=user_id,
            tenant_id=tenant_id,
            role=role,
            queue=asyncio.Queue(maxsize=max_queue_size),
        )
        self._subscribers[connection_id] = ctx
        return ctx

    def unregister_client(self, connection_id: str) -> Optional[SubscriberContext]:
        """Clean up disconnected client and all channel subscriptions."""
        ctx = self._subscribers.pop(connection_id, None)
        if not ctx:
            return None

        for channel in list(ctx.subscribed_channels):
            subs = self._channels.get(channel)
            if subs:
                subs.discard(connection_id)
                if not subs:
                    del self._channels[channel]

        return ctx

    def subscribe(
        self,
        connection_id: str,
        channel: str,
        rls_policy: Optional[RlsPolicy] = None,
    ) -> bool:
        """
        Subscribe a client connection to a channel.
        Enforces tenant isolation: channel must strictly belong to client's tenant.
        """
        ctx = self._subscribers.get(connection_id)
        if not ctx:
            raise ValueError(f"Subscriber '{connection_id}' is not registered")

        # Validate channel format and tenant scoping
        # Valid channel formats: tenant:<tenant_id>:<table_or_topic>...
        parts = channel.split(":")
        if len(parts) >= 2 and parts[0] == "tenant":
            channel_tenant_id = parts[1]
            if channel_tenant_id != ctx.tenant_id:
                self.events_dropped_tenant += 1
                raise PermissionError(
                    f"Tenant isolation violation: Client tenant '{ctx.tenant_id}' cannot subscribe to channel '{channel}'"
                )

        self._channels.setdefault(channel, set()).add(connection_id)
        ctx.subscribed_channels.add(channel)

        if rls_policy:
            ctx.channel_policies[channel] = rls_policy
        else:
            # Default open RLS policy within tenant boundary
            ctx.channel_policies[channel] = RlsPolicy(name=f"default_open_{channel}", user_id_field=None)

        return True

    def unsubscribe(self, connection_id: str, channel: str) -> bool:
        """Unsubscribe a client from a specific channel."""
        ctx = self._subscribers.get(connection_id)
        if not ctx or channel not in ctx.subscribed_channels:
            return False

        ctx.subscribed_channels.remove(channel)
        ctx.channel_policies.pop(channel, None)

        subs = self._channels.get(channel)
        if subs:
            subs.discard(connection_id)
            if not subs:
                del self._channels[channel]

        return True

    async def ingest_wal_event(self, event: WalEvent) -> int:
        """
        Ingests a WAL change event from the database engine and broadcasts
        it to matching channels with RLS security filtering.
        """
        self.events_processed += 1
        delivered_count = 0

        # Candidate channels:
        # 1. Table-wide channel: tenant:<tenant_id>:<table_name>
        # 2. Record-specific channel: tenant:<tenant_id>:<table_name>:<record_id>
        candidate_channels = [
            f"tenant:{event.tenant_id}:{event.table}",
        ]

        active_record = event.new_record if event.action != WalAction.DELETE else event.old_record
        if active_record and "id" in active_record:
            candidate_channels.append(f"tenant:{event.tenant_id}:{event.table}:{active_record['id']}")

        # Target subscribers across all matching channels (deduplicated)
        target_connection_ids: Set[str] = set()
        for ch in candidate_channels:
            if ch in self._channels:
                target_connection_ids.update(self._channels[ch])

        for conn_id in target_connection_ids:
            sub = self._subscribers.get(conn_id)
            if not sub:
                continue

            # Tenant boundary verification
            if sub.tenant_id != event.tenant_id:
                self.events_dropped_tenant += 1
                continue

            # RLS Policy evaluation
            allowed = True
            for ch in candidate_channels:
                policy = sub.channel_policies.get(ch)
                if policy:
                    # Check new record on INSERT/UPDATE, old record on DELETE
                    if not policy.evaluate(active_record, sub):
                        allowed = False
                        break

            if not allowed:
                self.events_dropped_rls += 1
                continue

            # Deliver event payload to subscriber's queue
            try:
                sub.queue.put_nowait(event.to_dict())
                delivered_count += 1
                self.events_delivered += 1
            except asyncio.QueueFull:
                # Handle backpressure: drop oldest or log warning
                try:
                    _ = sub.queue.get_nowait()
                    sub.queue.put_nowait(event.to_dict())
                    delivered_count += 1
                    self.events_delivered += 1
                except Exception:
                    pass

        return delivered_count

    def get_stats(self) -> Dict[str, Any]:
        return {
            "active_connections": len(self._subscribers),
            "active_channels": len(self._channels),
            "events_processed": self.events_processed,
            "events_delivered": self.events_delivered,
            "events_dropped_rls": self.events_dropped_rls,
            "events_dropped_tenant": self.events_dropped_tenant,
        }
