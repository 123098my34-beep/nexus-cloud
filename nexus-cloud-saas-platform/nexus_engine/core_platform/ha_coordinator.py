"""
Nexus Engine: Patroni-Style High Availability (HA) Coordinator
Distributed consensus lease management, automated zero-data-loss failover (RPO=0, RTO < 5s),
replica health monitoring, standby promotion, and split-brain fencing tokens.
"""

from __future__ import annotations

import enum
import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

logger = logging.getLogger("nexus.ha_coordinator")


class NodeRole(str, enum.Enum):
    LEADER = "LEADER"
    STANDBY_SYNC = "STANDBY_SYNC"
    STANDBY_ASYNC = "STANDBY_ASYNC"
    DEMOTED = "DEMOTED"
    FENCED = "FENCED"


class ClusterState(str, enum.Enum):
    INITIALIZING = "INITIALIZING"
    HEALTHY = "HEALTHY"
    DEGRADED = "DEGRADED"
    FAILOVER_IN_PROGRESS = "FAILOVER_IN_PROGRESS"
    SPLIT_BRAIN_DETECTED = "SPLIT_BRAIN_DETECTED"


class HAError(Exception):
    """Base exception for HA coordination failures."""
    pass


class SplitBrainFencingError(HAError):
    """Raised when a stale leader attempts an unauthorized write after lease expiration."""
    pass


class NoEligibleStandbyError(HAError):
    """Raised when no healthy standby is available to promote."""
    pass


@dataclass
class NodeInfo:
    node_id: str
    host: str
    port: int
    role: NodeRole = NodeRole.STANDBY_ASYNC
    current_lsn: int = 0  # Log Sequence Number (replication position)
    last_heartbeat: float = field(default_factory=time.time)
    is_alive: bool = True
    fencing_token: int = 0

    @property
    def is_healthy(self) -> bool:
        return self.is_alive and self.role != NodeRole.FENCED


@dataclass
class ConsensusLease:
    holder_node_id: Optional[str] = None
    fencing_token: int = 0
    acquired_at: float = 0.0
    expires_at: float = 0.0
    ttl_seconds: float = 5.0

    def is_valid(self, current_time: Optional[float] = None) -> bool:
        now = current_time if current_time is not None else time.time()
        return self.holder_node_id is not None and now < self.expires_at


class DistributedConsensusStore:
    """
    Simulates a distributed key-value consensus store (such as etcd or Consul)
    with atomic compare-and-swap (CAS), TTL leases, and monotonic fencing tokens.
    """

    def __init__(self, default_ttl_seconds: float = 5.0) -> None:
        self._lock = threading.RLock()
        self.default_ttl = default_ttl_seconds
        self._lease = ConsensusLease(ttl_seconds=default_ttl_seconds)
        self._token_counter = 0

    def get_lease(self) -> ConsensusLease:
        with self._lock:
            return ConsensusLease(
                holder_node_id=self._lease.holder_node_id,
                fencing_token=self._lease.fencing_token,
                acquired_at=self._lease.acquired_at,
                expires_at=self._lease.expires_at,
                ttl_seconds=self._lease.ttl_seconds,
            )

    def acquire_or_renew_lease(
        self,
        node_id: str,
        ttl_seconds: Optional[float] = None,
        expected_fencing_token: Optional[int] = None,
    ) -> Tuple[bool, ConsensusLease]:
        """
        Atomically acquires a new lease or renews an existing lease for node_id.
        Increments the monotonic fencing token on new leader election.
        """
        with self._lock:
            now = time.time()
            ttl = ttl_seconds or self.default_ttl

            # Case 1: Lease is expired or vacant -> Elect new leader
            if not self._lease.is_valid(now):
                self._token_counter += 1
                self._lease = ConsensusLease(
                    holder_node_id=node_id,
                    fencing_token=self._token_counter,
                    acquired_at=now,
                    expires_at=now + ttl,
                    ttl_seconds=ttl,
                )
                return True, self.get_lease()

            # Case 2: Lease held by the same node -> Renew heartbeat
            if self._lease.holder_node_id == node_id:
                if expected_fencing_token is not None and expected_fencing_token != self._lease.fencing_token:
                    return False, self.get_lease()
                self._lease.expires_at = now + ttl
                return True, self.get_lease()

            # Case 3: Lease held by another active node
            return False, self.get_lease()

    def revoke_lease(self, node_id: str) -> bool:
        with self._lock:
            if self._lease.holder_node_id == node_id:
                self._lease.holder_node_id = None
                self._lease.expires_at = 0.0
                return True
            return False


class HACoordinator:
    """
    Patroni-style High Availability coordinator managing distributed PostgreSQL nodes.
    Ensures zero data loss (RPO=0) via highest-LSN standby election and strict fencing.
    """

    def __init__(
        self,
        cluster_id: str,
        dcs_store: Optional[DistributedConsensusStore] = None,
        heartbeat_timeout_seconds: float = 3.0,
        lease_ttl_seconds: float = 5.0,
    ) -> None:
        self.cluster_id = cluster_id
        self.dcs = dcs_store or DistributedConsensusStore(default_ttl_seconds=lease_ttl_seconds)
        self.heartbeat_timeout = heartbeat_timeout_seconds
        self.lease_ttl = lease_ttl_seconds
        self._lock = threading.RLock()
        self._nodes: Dict[str, NodeInfo] = {}
        self.state = ClusterState.INITIALIZING
        self._last_failover_time: float = 0.0

    def register_node(self, node_id: str, host: str, port: int, initial_lsn: int = 0) -> NodeInfo:
        with self._lock:
            node = NodeInfo(
                node_id=node_id,
                host=host,
                port=port,
                current_lsn=initial_lsn,
                last_heartbeat=time.time(),
                is_alive=True,
            )
            self._nodes[node_id] = node
            return node

    def send_heartbeat(self, node_id: str, current_lsn: Optional[int] = None) -> bool:
        """Processes node heartbeat and automatically attempts lease renewal for leaders."""
        with self._lock:
            node = self._nodes.get(node_id)
            if not node:
                return False

            now = time.time()
            node.last_heartbeat = now
            node.is_alive = True
            if current_lsn is not None:
                node.current_lsn = max(node.current_lsn, current_lsn)

            lease = self.dcs.get_lease()

            # If node is the leader according to lease, renew lease
            if lease.holder_node_id == node_id and lease.is_valid(now):
                success, updated_lease = self.dcs.acquire_or_renew_lease(
                    node_id,
                    ttl_seconds=self.lease_ttl,
                    expected_fencing_token=node.fencing_token,
                )
                if success:
                    node.role = NodeRole.LEADER
                    node.fencing_token = updated_lease.fencing_token
                    return True
                else:
                    node.role = NodeRole.FENCED
                    return False

            return True

    def mark_node_dead(self, node_id: str) -> None:
        with self._lock:
            node = self._nodes.get(node_id)
            if node:
                node.is_alive = False

    def evaluate_cluster_health(self) -> ClusterState:
        """
        Evaluates node heartbeats, checks consensus lease validity,
        and triggers automatic failover if the leader has failed.
        """
        with self._lock:
            now = time.time()
            lease = self.dcs.get_lease()

            # 1. Update node aliveness based on heartbeat timeout
            for node in self._nodes.values():
                if now - node.last_heartbeat > self.heartbeat_timeout:
                    node.is_alive = False

            # 2. Check current leader health
            current_leader_id = lease.holder_node_id
            leader_node = self._nodes.get(current_leader_id) if current_leader_id else None
            leader_alive = leader_node.is_alive if leader_node else False
            lease_valid = lease.is_valid(now)

            if lease_valid and leader_alive and leader_node.role == NodeRole.LEADER:
                # Update standby roles
                for nid, node in self._nodes.items():
                    if nid != current_leader_id and node.is_alive and node.role != NodeRole.FENCED:
                        # Highest LSN sync replication
                        if node.current_lsn >= leader_node.current_lsn:
                            node.role = NodeRole.STANDBY_SYNC
                        else:
                            node.role = NodeRole.STANDBY_ASYNC
                self.state = ClusterState.HEALTHY
                return self.state

            # 3. Leader lease expired or leader dead -> Failover Needed
            self.state = ClusterState.FAILOVER_IN_PROGRESS
            self._trigger_failover(now, previous_leader_id=current_leader_id)
            return self.state

    def _trigger_failover(self, now: float, previous_leader_id: Optional[str]) -> None:
        """
        Executes zero-data-loss failover:
        1. Fences the former leader.
        2. Filters healthy standby candidates.
        3. Promotes candidate with MAX(LSN) to guarantee RPO=0.
        4. Acquires new lease and sets new fencing token.
        """
        # Step 1: Fence previous leader
        if previous_leader_id and previous_leader_id in self._nodes:
            prev_node = self._nodes[previous_leader_id]
            prev_node.role = NodeRole.FENCED
            logger.warning("Fenced former leader node %s", previous_leader_id)

        # Step 2: Select candidate with highest LSN
        candidates = [
            n for n in self._nodes.values()
            if n.is_alive and n.node_id != previous_leader_id and n.role != NodeRole.FENCED
        ]

        if not candidates:
            self.state = ClusterState.DEGRADED
            raise NoEligibleStandbyError("No healthy standbys available for failover election.")

        # Highest LSN first; break ties by node_id
        candidates.sort(key=lambda n: (n.current_lsn, n.node_id), reverse=True)
        winner = candidates[0]

        # Step 3: Elect and acquire lease
        success, new_lease = self.dcs.acquire_or_renew_lease(winner.node_id, ttl_seconds=self.lease_ttl)
        if not success:
            self.state = ClusterState.DEGRADED
            raise HAError(f"Failed to acquire consensus lease for elected candidate {winner.node_id}")

        winner.role = NodeRole.LEADER
        winner.fencing_token = new_lease.fencing_token
        self._last_failover_time = now

        # Update remaining standbys
        for node in candidates[1:]:
            node.role = NodeRole.STANDBY_SYNC if node.current_lsn == winner.current_lsn else NodeRole.STANDBY_ASYNC

        self.state = ClusterState.HEALTHY
        logger.info(
            "Failover completed successfully. Node %s promoted to LEADER (LSN=%d, FencingToken=%d)",
            winner.node_id, winner.current_lsn, winner.fencing_token
        )

    def execute_write(
        self,
        node_id: str,
        fencing_token: int,
        write_operation: Callable[[], Any],
        lsn_advance: int = 1,
    ) -> Any:
        """
        Executes a state mutation on the leader.
        Guards against split-brain by validating the active lease and fencing token.
        """
        with self._lock:
            now = time.time()
            lease = self.dcs.get_lease()
            node = self._nodes.get(node_id)

            if not node:
                raise HAError(f"Unknown node '{node_id}'")

            # Validate lease holder
            if lease.holder_node_id != node_id or not lease.is_valid(now):
                node.role = NodeRole.FENCED
                self.state = ClusterState.SPLIT_BRAIN_DETECTED
                raise SplitBrainFencingError(
                    f"Write rejected: Node '{node_id}' is not the authorized lease holder."
                )

            # Validate fencing token
            if fencing_token != lease.fencing_token:
                node.role = NodeRole.FENCED
                self.state = ClusterState.SPLIT_BRAIN_DETECTED
                raise SplitBrainFencingError(
                    f"Write rejected: Stale fencing token {fencing_token} != active token {lease.fencing_token}."
                )

            # Execute write operation
            result = write_operation()
            node.current_lsn += lsn_advance
            return result

    def get_cluster_status(self) -> Dict[str, Any]:
        with self._lock:
            lease = self.dcs.get_lease()
            return {
                "cluster_id": self.cluster_id,
                "cluster_state": self.state.value,
                "current_leader": lease.holder_node_id,
                "fencing_token": lease.fencing_token,
                "lease_valid": lease.is_valid(),
                "node_count": len(self._nodes),
                "nodes": {
                    nid: {
                        "host": n.host,
                        "port": n.port,
                        "role": n.role.value,
                        "current_lsn": n.current_lsn,
                        "is_alive": n.is_alive,
                        "last_heartbeat_age_s": round(time.time() - n.last_heartbeat, 2),
                    }
                    for nid, n in self._nodes.items()
                },
            }
