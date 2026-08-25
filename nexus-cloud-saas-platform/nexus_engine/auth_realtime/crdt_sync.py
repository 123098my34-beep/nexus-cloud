"""
Nexus Engine: Conflict-Free Replicated Data Types (CRDT) Engine
Implements LWW-Element-Set and Last-Write-Wins State Map with deterministic
tie-breaking, delta-state synchronization, and Strong Eventual Consistency (SEC).
"""

from __future__ import annotations

import copy
import dataclasses
import time
from typing import Any, Dict, Generic, List, Optional, Set, Tuple, TypeVar

T = TypeVar("T")


# ---------------------------------------------------------------------------
# Hybrid Logical / Monotonic Clock Helper
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class HybridClock:
    """
    Hybrid Logical Clock (HLC) ensuring strictly increasing timestamps
    even under system clock drift or multiple updates in the same millisecond.
    """
    peer_id: str
    logical_time: int = 0
    counter: int = 0

    def tick(self, wall_time_ms: Optional[int] = None) -> Tuple[int, int, str]:
        now_ms = wall_time_ms if wall_time_ms is not None else int(time.time() * 1000)
        if now_ms > self.logical_time:
            self.logical_time = now_ms
            self.counter = 0
        else:
            self.counter += 1
        return (self.logical_time, self.counter, self.peer_id)

    def update(self, remote_time: int, remote_counter: int) -> None:
        now_ms = int(time.time() * 1000)
        max_time = max(now_ms, self.logical_time, remote_time)
        if max_time == self.logical_time and max_time == remote_time:
            self.counter = max(self.counter, remote_counter) + 1
        elif max_time == self.logical_time:
            self.counter += 1
        elif max_time == remote_time:
            self.counter = remote_counter + 1
        else:
            self.counter = 0
        self.logical_time = max_time


# ---------------------------------------------------------------------------
# LWW-Element-Set (Last-Write-Wins Element Set)
# ---------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class ElementRecord:
    timestamp: float
    counter: int
    peer_id: str

    def compare_key(self) -> Tuple[float, int, str]:
        return (self.timestamp, self.counter, self.peer_id)


class LWWElementSet(Generic[T]):
    """
    LWW-Element-Set CRDT.
    Maintains an Add-Set and a Remove-Set.
    An element is present if its latest Add timestamp is strictly greater than
    its latest Remove timestamp (or breaks ties deterministically via peer_id).
    """

    def __init__(self, peer_id: str) -> None:
        self.peer_id = peer_id
        self._add_set: Dict[T, ElementRecord] = {}
        self._remove_set: Dict[T, ElementRecord] = {}
        self._clock = HybridClock(peer_id=peer_id)

    def add(self, element: T, timestamp: Optional[float] = None) -> None:
        t_ms, counter, pid = self._clock.tick()
        t = timestamp if timestamp is not None else (t_ms / 1000.0)
        record = ElementRecord(timestamp=t, counter=counter, peer_id=pid)

        existing = self._add_set.get(element)
        if existing is None or record.compare_key() > existing.compare_key():
            self._add_set[element] = record

    def remove(self, element: T, timestamp: Optional[float] = None) -> None:
        t_ms, counter, pid = self._clock.tick()
        t = timestamp if timestamp is not None else (t_ms / 1000.0)
        record = ElementRecord(timestamp=t, counter=counter, peer_id=pid)

        existing = self._remove_set.get(element)
        if existing is None or record.compare_key() > existing.compare_key():
            self._remove_set[element] = record

    def contains(self, element: T) -> bool:
        add_rec = self._add_set.get(element)
        if add_rec is None:
            return False

        rem_rec = self._remove_set.get(element)
        if rem_rec is None:
            return True

        # Last-Write-Wins comparison with deterministic tie-breaker
        # If add timestamp == remove timestamp, bias towards Add (or tiebreak via peer_id)
        if add_rec.compare_key() >= rem_rec.compare_key():
            return True
        return False

    def read(self) -> Set[T]:
        result: Set[T] = set()
        for elem in self._add_set:
            if self.contains(elem):
                result.add(elem)
        return result

    def merge(self, other: "LWWElementSet[T]") -> "LWWElementSet[T]":
        """
        Merge state from another LWW-Element-Set replica.
        Mathematically Commutative (A + B = B + A), Associative ((A + B) + C = A + (B + C)),
        and Idempotent (A + A = A).
        """
        for elem, rec in other._add_set.items():
            curr = self._add_set.get(elem)
            if curr is None or rec.compare_key() > curr.compare_key():
                self._add_set[elem] = rec

        for elem, rec in other._remove_set.items():
            curr = self._remove_set.get(elem)
            if curr is None or rec.compare_key() > curr.compare_key():
                self._remove_set[elem] = rec

        return self


# ---------------------------------------------------------------------------
# LWW-Map (Last-Write-Wins Key-Value State Map)
# ---------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class MapEntry:
    value: Any
    timestamp: float
    counter: int
    peer_id: str
    is_deleted: bool = False

    def compare_key(self) -> Tuple[float, int, str]:
        return (self.timestamp, self.counter, self.peer_id)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "value": self.value,
            "timestamp": self.timestamp,
            "counter": self.counter,
            "peer_id": self.peer_id,
            "is_deleted": self.is_deleted,
        }


class LWWMap:
    """
    Last-Write-Wins Key-Value Map CRDT for document synchronization.
    Supports atomic property updates, deletions via tombstones,
    delta exports, and deterministic multi-peer conflict convergence.
    """

    def __init__(self, peer_id: str) -> None:
        self.peer_id = peer_id
        self._entries: Dict[str, MapEntry] = {}
        self._clock = HybridClock(peer_id=peer_id)

    def set(self, key: str, value: Any, timestamp: Optional[float] = None) -> None:
        t_ms, counter, pid = self._clock.tick()
        t = timestamp if timestamp is not None else (t_ms / 1000.0)
        entry = MapEntry(
            value=value,
            timestamp=t,
            counter=counter,
            peer_id=pid,
            is_deleted=False
        )
        existing = self._entries.get(key)
        if existing is None or entry.compare_key() > existing.compare_key():
            self._entries[key] = entry

    def delete(self, key: str, timestamp: Optional[float] = None) -> None:
        t_ms, counter, pid = self._clock.tick()
        t = timestamp if timestamp is not None else (t_ms / 1000.0)
        entry = MapEntry(
            value=None,
            timestamp=t,
            counter=counter,
            peer_id=pid,
            is_deleted=True
        )
        existing = self._entries.get(key)
        if existing is None or entry.compare_key() > existing.compare_key():
            self._entries[key] = entry

    def get(self, key: str) -> Optional[Any]:
        entry = self._entries.get(key)
        if entry is None or entry.is_deleted:
            return None
        return entry.value

    def has(self, key: str) -> bool:
        entry = self._entries.get(key)
        return entry is not None and not entry.is_deleted

    def to_dict(self) -> Dict[str, Any]:
        """Materialize current active state as a plain dictionary."""
        result: Dict[str, Any] = {}
        for k, entry in self._entries.items():
            if not entry.is_deleted:
                result[k] = entry.value
        return result

    def get_delta(self, since_timestamp: float = 0.0) -> Dict[str, Dict[str, Any]]:
        """Generate delta payload containing only updates after since_timestamp."""
        delta: Dict[str, Dict[str, Any]] = {}
        for k, entry in self._entries.items():
            if entry.timestamp >= since_timestamp:
                delta[k] = entry.to_dict()
        return delta

    def apply_delta(self, delta: Dict[str, Dict[str, Any]]) -> int:
        """Apply remote delta updates with deterministic LWW resolution."""
        applied_count = 0
        for key, raw_entry in delta.items():
            entry = MapEntry(
                value=raw_entry["value"],
                timestamp=raw_entry["timestamp"],
                counter=raw_entry.get("counter", 0),
                peer_id=raw_entry["peer_id"],
                is_deleted=raw_entry.get("is_deleted", False),
            )
            existing = self._entries.get(key)
            if existing is None or entry.compare_key() > existing.compare_key():
                self._entries[key] = entry
                applied_count += 1
        return applied_count

    def merge(self, other: "LWWMap") -> "LWWMap":
        """
        Merge entire state of another replica into this map.
        Guarantees commutative, associative, and idempotent convergence.
        """
        for key, entry in other._entries.items():
            existing = self._entries.get(key)
            if existing is None or entry.compare_key() > existing.compare_key():
                self._entries[key] = entry
        return self


# ---------------------------------------------------------------------------
# Collaborative Document Sync Manager
# ---------------------------------------------------------------------------

class CrdtDocumentSyncManager:
    """
    Coordinates collaborative synchronization across multiple replicas
    with support for out-of-order network queues and offline conflict resolution.
    """

    def __init__(self) -> None:
        self._replicas: Dict[str, LWWMap] = {}

    def create_replica(self, peer_id: str, initial_data: Optional[Dict[str, Any]] = None) -> LWWMap:
        replica = LWWMap(peer_id=peer_id)
        if initial_data:
            for k, v in initial_data.items():
                replica.set(k, v)
        self._replicas[peer_id] = replica
        return replica

    def get_replica(self, peer_id: str) -> Optional[LWWMap]:
        return self._replicas.get(peer_id)

    def sync_pair(self, peer_a_id: str, peer_b_id: str) -> bool:
        rep_a = self._replicas.get(peer_a_id)
        rep_b = self._replicas.get(peer_b_id)
        if not rep_a or not rep_b:
            return False

        # Two-way state merge
        rep_a_copy = copy.deepcopy(rep_a)
        rep_a.merge(rep_b)
        rep_b.merge(rep_a_copy)
        return True

    def sync_all(self) -> None:
        """Fully mesh-sync all registered replicas."""
        all_replicas = list(self._replicas.values())
        for i in range(len(all_replicas)):
            for j in range(i + 1, len(all_replicas)):
                rep_i = all_replicas[i]
                rep_j = all_replicas[j]
                rep_i_copy = copy.deepcopy(rep_i)
                rep_i.merge(rep_j)
                rep_j.merge(rep_i_copy)
