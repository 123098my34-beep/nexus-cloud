#!/usr/bin/env python3
"""
Exhaustive Unit, Stress & Invariant Test Suite for Patroni-Style HA Coordinator
and OpenTelemetry Telemetry Pipeline.
"""

import math
import secrets
import time
import unittest
from typing import List

from nexus_engine.core_platform.ha_coordinator import (
    ClusterState,
    DistributedConsensusStore,
    HACoordinator,
    NoEligibleStandbyError,
    NodeRole,
    SplitBrainFencingError,
)
from nexus_engine.core_platform.telemetry_pipeline import (
    SLIMetricType,
    SLOAlertLevel,
    SLOTarget,
    SpanStatus,
    TelemetryPipeline,
    TraceSpan,
    Tracer,
)


class TestHACoordinator(unittest.TestCase):
    """Verifies consensus lease management, failover, RPO=0 election, and split-brain fencing."""

    def setUp(self):
        self.dcs = DistributedConsensusStore(default_ttl_seconds=0.5)
        self.ha = HACoordinator(
            cluster_id="nexus-db-cluster-1",
            dcs_store=self.dcs,
            heartbeat_timeout_seconds=2.0,  # Longer timeout so standbys stay alive
            lease_ttl_seconds=0.5,          # Short lease TTL for fast test execution
        )

        # Register 3 distributed PostgreSQL compute/storage nodes
        self.node1 = self.ha.register_node("node-1-primary", host="10.0.1.1", port=5432, initial_lsn=1000)
        self.node2 = self.ha.register_node("node-2-standby", host="10.0.1.2", port=5432, initial_lsn=980)
        self.node3 = self.ha.register_node("node-3-standby", host="10.0.1.3", port=5432, initial_lsn=995)

    def test_initial_leader_election_and_heartbeats(self):
        """Initial election elects first node and heartbeat maintains active lease."""
        state = self.ha.evaluate_cluster_health()
        self.assertEqual(state, ClusterState.HEALTHY)

        status = self.ha.get_cluster_status()
        self.assertEqual(status["current_leader"], "node-1-primary")
        self.assertEqual(status["fencing_token"], 1)

        # Send heartbeats from all nodes
        self.assertTrue(self.ha.send_heartbeat("node-1-primary", current_lsn=1050))
        self.assertTrue(self.ha.send_heartbeat("node-2-standby", current_lsn=1040))
        self.assertTrue(self.ha.send_heartbeat("node-3-standby", current_lsn=1050))

        # Node 3 is in sync (LSN 1050 == Leader LSN 1050) -> STANDBY_SYNC
        self.ha.evaluate_cluster_health()
        status_after = self.ha.get_cluster_status()
        self.assertEqual(status_after["nodes"]["node-3-standby"]["role"], "STANDBY_SYNC")
        self.assertEqual(status_after["nodes"]["node-2-standby"]["role"], "STANDBY_ASYNC")

    def test_zero_data_loss_failover_highest_lsn(self):
        """When leader crashes, node with highest LSN is promoted (RPO=0)."""
        self.ha.evaluate_cluster_health()
        self.assertEqual(self.ha.dcs.get_lease().holder_node_id, "node-1-primary")

        # Advance node-3 LSN to 1200, node-2 to 1100
        self.ha.send_heartbeat("node-2-standby", current_lsn=1100)
        self.ha.send_heartbeat("node-3-standby", current_lsn=1200)

        # Simulate leader crash (mark dead and let lease expire)
        self.ha.mark_node_dead("node-1-primary")
        time.sleep(0.55)  # Wait for 0.5s TTL expiration

        # Standbys send heartbeats
        self.ha.send_heartbeat("node-2-standby", current_lsn=1100)
        self.ha.send_heartbeat("node-3-standby", current_lsn=1200)

        # Failover evaluation
        t0 = time.perf_counter()
        state = self.ha.evaluate_cluster_health()
        failover_duration_ms = (time.perf_counter() - t0) * 1000

        self.assertEqual(state, ClusterState.HEALTHY)
        self.assertLess(failover_duration_ms, 50.0, "Failover election must execute in <50ms")

        # Node 3 (LSN 1200 > 1100) must be promoted to LEADER
        status = self.ha.get_cluster_status()
        self.assertEqual(status["current_leader"], "node-3-standby")
        self.assertEqual(status["fencing_token"], 2)  # Monotonic increment
        self.assertEqual(status["nodes"]["node-1-primary"]["role"], "FENCED")

    def test_split_brain_fencing_protection(self):
        """Stale former leader attempting writes after lease expiry is fenced."""
        self.ha.evaluate_cluster_health()
        leader_id = "node-1-primary"
        initial_token = self.ha.dcs.get_lease().fencing_token

        # Authorized write succeeds
        def test_mutation():
            return {"rows_inserted": 5}

        write_res = self.ha.execute_write(leader_id, initial_token, test_mutation, lsn_advance=10)
        self.assertEqual(write_res["rows_inserted"], 5)

        # Simulate network partition: leader-1 partitioned, lease expires, node-3 promoted
        self.ha.mark_node_dead("node-1-primary")
        time.sleep(0.55)
        self.ha.send_heartbeat("node-3-standby", current_lsn=1050)
        self.ha.evaluate_cluster_health()  # Promotes node-3 with token=2

        # Partition heals: Old leader-1 attempts write with stale token 1
        with self.assertRaises(SplitBrainFencingError):
            self.ha.execute_write("node-1-primary", initial_token, test_mutation)

        # Verify old leader is FENCED
        status = self.ha.get_cluster_status()
        self.assertEqual(status["nodes"]["node-1-primary"]["role"], "FENCED")


class TestTelemetryPipeline(unittest.TestCase):
    """Verifies OpenTelemetry tracing, latency percentiles, error budgets, and burn-rate alerts."""

    def setUp(self):
        self.pipeline = TelemetryPipeline(buffer_size=10000)

        # Register Availability SLO (99.9% target over 1h window)
        self.avail_slo = SLOTarget(
            name="api_availability_99_9",
            metric_type=SLIMetricType.AVAILABILITY,
            target_percent=99.9,
            window_seconds=3600.0,
        )
        self.pipeline.register_slo(self.avail_slo)

        # Register Latency SLO (95% requests < 50ms)
        self.latency_slo = SLOTarget(
            name="p95_latency_50ms",
            metric_type=SLIMetricType.LATENCY,
            target_percent=95.0,
            latency_threshold_ms=50.0,
            window_seconds=3600.0,
        )
        self.pipeline.register_slo(self.latency_slo)

    def test_distributed_trace_spans_and_hierarchy(self):
        """Verifies trace_id propagation and parent-child span nesting."""
        tracer = self.pipeline.tracer
        tracer.clear()

        # Create nested spans: HTTP Request -> RLS Auth -> SQL Query
        with tracer.start_span("http_request", attributes={"http.route": "/api/v1/data"}) as root_span:
            time.sleep(0.01)  # 10ms

            with tracer.start_span("rls_auth", parent_span=root_span, attributes={"tenant_id": "tenant_1"}) as rls_span:
                time.sleep(0.005)  # 5ms
                rls_span.add_event("auth_checked")

            with tracer.start_span("sql_query", parent_span=root_span, attributes={"db.table": "orders"}) as sql_span:
                time.sleep(0.005)  # 5ms

        spans = tracer.get_spans()
        self.assertEqual(len(spans), 3)

        # Verify trace_id propagation
        trace_ids = {s.trace_id for s in spans}
        self.assertEqual(len(trace_ids), 1, "All child spans must share the root trace_id")

        # Verify parent-child links
        sql = next(s for s in spans if s.name == "sql_query")
        self.assertEqual(sql.parent_id, root_span.span_id)
        self.assertGreater(root_span.duration_ms, 15.0)

    def test_latency_percentile_calculations(self):
        """Verifies p50, p90, p95, p99 calculations across span population."""
        # Ingest 100 spans with durations 1ms to 100ms
        now = time.time()
        for i in range(1, 101):
            s = TraceSpan(name="test_endpoint", start_time=now - 10, end_time=now)
            s.duration_ms = float(i)
            s.status = SpanStatus.OK
            self.pipeline.ingest_span(s)

        pcts = self.pipeline.calculate_percentiles(filter_name="test_endpoint")
        self.assertEqual(pcts["p50"], 50.0)
        self.assertEqual(pcts["p90"], 90.0)
        self.assertEqual(pcts["p95"], 95.0)
        self.assertEqual(pcts["p99"], 99.0)
        self.assertEqual(pcts["max"], 100.0)

    def test_slo_error_budget_and_burn_rate_alerts(self):
        """Verifies error budget consumption and burn-rate alert triggers."""
        now = time.time()

        # Ingest 1000 total events: 998 Success, 2 Errors -> Actual = 99.8% (Target = 99.9%)
        # Allowable error rate = 0.1% = 0.001. Actual error rate = 2/1000 = 0.002.
        # Burn Rate = 0.002 / 0.001 = 2.0x -> ELEVATED Alert Level
        for i in range(1000):
            s = TraceSpan(name="api_req", start_time=now - 50, end_time=now - 49)
            s.duration_ms = 15.0
            if i < 2:
                s.status = SpanStatus.ERROR
            else:
                s.status = SpanStatus.OK
            self.pipeline.ingest_span(s)

        res = self.pipeline.evaluate_slo("api_availability_99_9", now=now)
        self.assertEqual(res.total_events, 1000)
        self.assertEqual(res.bad_events, 2)
        self.assertEqual(res.actual_percent, 99.8)
        self.assertFalse(res.is_sli_met)
        self.assertEqual(res.burn_rate, 2.0)
        self.assertEqual(res.alert_level, SLOAlertLevel.ELEVATED)
        self.assertEqual(res.error_budget_remaining_percent, 0.0)

        # Test Critical Burn Rate: 10 errors out of 100 requests (10% error rate vs 0.1% allowable -> 100x burn rate)
        self.pipeline._span_buffer.clear()
        for i in range(100):
            s = TraceSpan(name="api_req", start_time=now - 10, end_time=now - 9)
            s.duration_ms = 10.0
            s.status = SpanStatus.ERROR if i < 10 else SpanStatus.OK
            self.pipeline.ingest_span(s)

        res_crit = self.pipeline.evaluate_slo("api_availability_99_9", now=now)
        self.assertEqual(res_crit.alert_level, SLOAlertLevel.CRITICAL_BURN)
        self.assertGreaterEqual(res_crit.burn_rate, 14.4)


if __name__ == "__main__":
    unittest.main()
