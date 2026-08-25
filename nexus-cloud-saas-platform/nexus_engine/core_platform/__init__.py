"""
Nexus Engine: Core Platform HA Coordinator & Telemetry Pipeline
"""

from nexus_engine.core_platform.ha_coordinator import (
    NodeRole,
    ClusterState,
    HAError,
    SplitBrainFencingError,
    NoEligibleStandbyError,
    NodeInfo,
    ConsensusLease,
    DistributedConsensusStore,
    HACoordinator,
)
from nexus_engine.core_platform.telemetry_pipeline import (
    SpanStatus,
    SLIMetricType,
    SLOAlertLevel,
    TraceSpan,
    SpanContextManager,
    Tracer,
    SLOTarget,
    SLOResult,
    TelemetryPipeline,
)
