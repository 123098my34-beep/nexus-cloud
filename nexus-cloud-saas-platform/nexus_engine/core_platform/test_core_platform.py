"""
Nexus Platform - Core Platform Test & Verification Suite
Tripartite AZR Verification: Property-Based Fuzzing, Invariant Proofs & Adversarial Testing.
"""

import unittest
import random
import uuid
import time
import os
import sys

# Add directory to sys.path
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from billing_ledger import (
    TransparentBillingLedger,
    AccountType,
    EntryType,
    MetricType,
    BudgetEnforcementMode,
    SpendAlertLevel,
    SpendCeilingExceededError,
    UnbalancedTransactionError,
    AccountNotFoundError
)
from transactional_outbox import OutboxEngine, OutboxStatus
from migration_linter import MigrationSafetyLinter, Severity, SafetyRule
from resilience_mesh import (
    CircuitBreaker,
    CircuitState,
    CircuitBreakerOpenError,
    RetryExecutor,
    MaxRetriesExceededError,
    DeadLetterQueue,
    ReplayStatus
)


class TestBillingLedger(unittest.TestCase):
    """Verifies customer-obsessed financial ledger invariants and hard spend ceilings."""

    def setUp(self):
        self.ledger = TransparentBillingLedger()

    def test_double_entry_invariant_randomized_fuzzing(self):
        """Property-Based Invariant: Sum(Debits) == Sum(Credits) across 1000+ randomized transactions."""
        num_tenants = 10
        for i in range(num_tenants):
            t_id = f"tenant_{i}"
            # Setup tenant with budget of $500.00 (500_000_000 micros)
            self.ledger.setup_tenant(
                tenant_id=t_id,
                spend_ceiling_micros=500_000_000,
                initial_deposit_micros=100_000_000,
                promo_credit_micros=50_000_000
            )

        metrics = [
            MetricType.COMPUTE_MS,
            MetricType.STORAGE_BYTE_HOURS,
            MetricType.BANDWIDTH_BYTES,
            MetricType.API_REQUESTS
        ]

        # Execute 1000 randomized usage and deposit events
        for _ in range(1000):
            t_id = f"tenant_{random.randint(0, num_tenants - 1)}"
            action = random.choice(["usage", "deposit", "promo"])
            
            if action == "usage":
                metric = random.choice(metrics)
                if metric == MetricType.COMPUTE_MS:
                    qty = random.randint(10, 50000)
                elif metric == MetricType.STORAGE_BYTE_HOURS:
                    qty = random.randint(1024 * 1024, 1024 * 1024 * 1024 * 10)
                elif metric == MetricType.BANDWIDTH_BYTES:
                    qty = random.randint(1024, 1024 * 1024 * 50)
                else:
                    qty = random.randint(1, 10000)
                
                try:
                    self.ledger.record_usage(t_id, metric, qty)
                except SpendCeilingExceededError:
                    # Expected if budget limit reached
                    pass
            elif action == "deposit":
                amt = random.randint(1_000_000, 20_000_000)
                self.ledger.record_deposit(t_id, amt)
            else:
                amt = random.randint(500_000, 10_000_000)
                self.ledger.grant_promotional_credit(t_id, amt)

        # Global Invariant Verification
        self.assertTrue(self.ledger.audit_global_balance(), "Global ledger balance invariant violated!")
        
        # Verify every individual transaction is balanced
        for tx in self.ledger.transactions:
            self.assertEqual(tx.total_debits(), tx.total_credits(), f"Transaction {tx.tx_id} is unbalanced")
            self.assertTrue(tx.is_balanced())

    def test_hard_spend_ceiling_alert_and_blocking(self):
        """Verifies 80% warning and 100% hard block on spend ceiling."""
        t_id = "test_customer_cap"
        # Spend ceiling $10.00 = 10_000_000 micros
        self.ledger.setup_tenant(
            tenant_id=t_id,
            spend_ceiling_micros=10_000_000,
            initial_deposit_micros=20_000_000
        )

        # Rate: 2 micros per ms. 3.5 million ms = 7,000,000 micros (70% -> NORMAL)
        self.ledger.record_usage(t_id, MetricType.COMPUTE_MS, 3_500_000)
        summary = self.ledger.get_tenant_financial_summary(t_id)
        self.assertEqual(summary["alert_level"], SpendAlertLevel.NORMAL.value)
        self.assertAlmostEqual(summary["spend_percentage"], 70.0, places=2)

        # Additional 750,000 ms = 1,500,000 micros (Total 8.5M / 10M = 85% -> WARNING_80)
        self.ledger.record_usage(t_id, MetricType.COMPUTE_MS, 750_000)
        summary = self.ledger.get_tenant_financial_summary(t_id)
        self.assertEqual(summary["alert_level"], SpendAlertLevel.WARNING_80.value)
        self.assertAlmostEqual(summary["spend_percentage"], 85.0, places=2)

        # Additional 1,000,000 ms = 2,000,000 micros (Total 10.5M -> Exceeds 100% -> STRICT_BLOCK)
        with self.assertRaises(SpendCeilingExceededError):
            self.ledger.record_usage(t_id, MetricType.COMPUTE_MS, 1_000_000)

        # Confirm ledger still in balance
        self.assertTrue(self.ledger.audit_global_balance())


class TestTransactionalOutbox(unittest.TestCase):
    """Verifies atomic dual-write, deduplication, and idempotent worker dispatching."""

    def setUp(self):
        self.outbox = OutboxEngine(db_path=":memory:")

    def test_atomic_dual_write_success(self):
        """Business state and outbox event commit atomically."""
        entity_id = "dep_123"
        t_id = "tenant_alpha"
        success, event_id = self.outbox.execute_atomic_mutation(
            tenant_id=t_id,
            entity_id=entity_id,
            entity_type="DEPLOYMENT",
            entity_state="QUEUED",
            entity_data={"branch": "feature-auth", "commit": "a1b2c3d"},
            outbox_event_type="DEPLOYMENT_REQUESTED",
            outbox_payload={"deploy_id": entity_id, "region": "us-east-1"},
            dedup_key="deploy_req_123"
        )
        self.assertTrue(success)
        self.assertIsNotNone(event_id)

        # Verify entity exists
        entity = self.outbox.get_business_entity(entity_id)
        self.assertIsNotNone(entity)
        self.assertEqual(entity["state"], "QUEUED")

        # Verify outbox event exists with PENDING status
        event = self.outbox.get_event(event_id)
        self.assertIsNotNone(event)
        self.assertEqual(event.status, OutboxStatus.PENDING)

    def test_atomic_rollback_on_failure(self):
        """Simulated crash causes rollback of BOTH business data and outbox event."""
        entity_id = "dep_fail"
        t_id = "tenant_beta"
        success, event_id = self.outbox.execute_atomic_mutation(
            tenant_id=t_id,
            entity_id=entity_id,
            entity_type="DEPLOYMENT",
            entity_state="QUEUED",
            entity_data={"branch": "broken"},
            outbox_event_type="DEPLOYMENT_REQUESTED",
            outbox_payload={"deploy_id": entity_id},
            simulate_rollback=True
        )
        self.assertFalse(success)
        self.assertIsNone(event_id)

        # Verify entity was NOT saved
        entity = self.outbox.get_business_entity(entity_id)
        self.assertIsNone(entity)

    def test_idempotent_worker_processing_and_deduplication(self):
        """Verifies at-least-once delivery with zero duplicate side effects."""
        handled_events = []

        def deployment_handler(event):
            handled_events.append(event.payload["deploy_id"])
            return True

        self.outbox.register_handler("DEPLOYMENT_REQUESTED", deployment_handler)

        # Enqueue event
        success, event_id = self.outbox.execute_atomic_mutation(
            tenant_id="tenant_gamma",
            entity_id="dep_456",
            entity_type="DEPLOYMENT",
            entity_state="QUEUED",
            entity_data={"branch": "main"},
            outbox_event_type="DEPLOYMENT_REQUESTED",
            outbox_payload={"deploy_id": "dep_456"},
            dedup_key="unique_dedup_456"
        )
        self.assertTrue(success)

        # Process first time
        stats = self.outbox.process_pending_events()
        self.assertEqual(stats["processed"], 1)
        self.assertEqual(len(handled_events), 1)

        event = self.outbox.get_event(event_id)
        self.assertEqual(event.status, OutboxStatus.COMPLETED)

        # Simulate redelivery or duplicate insertion with same dedup_key
        # Force event status back to PENDING to simulate worker crash before ack
        conn = self.outbox._conn
        conn.execute("UPDATE outbox_events SET status = 'PENDING' WHERE id = ?", (event_id,))
        conn.commit()
        # conn.close()

        # Process second time -> Should be skipped idempotently
        stats2 = self.outbox.process_pending_events()
        self.assertEqual(stats2["skipped_idempotent"], 1)
        self.assertEqual(len(handled_events), 1, "Side effect must NOT run more than once!")


class TestMigrationLinter(unittest.TestCase):
    """Verifies DDL static analysis, lock detection, and zero-downtime safety checks."""

    def setUp(self):
        self.linter = MigrationSafetyLinter()

    def test_dangerous_ddl_rejections(self):
        """Blocks unsafe table-locking DDL statements with critical severity."""
        dangerous_sql = """
        -- Unsafe 1: NOT NULL column without default
        ALTER TABLE users ADD COLUMN age INTEGER NOT NULL;

        -- Unsafe 2: CREATE INDEX non-concurrently
        CREATE INDEX idx_users_email ON users(email);

        -- Unsafe 3: DROP INDEX non-concurrently
        DROP INDEX idx_users_old;

        -- Unsafe 4: Column Type Mutation (Full table lock rewrite)
        ALTER TABLE orders ALTER COLUMN amount TYPE NUMERIC(12, 4);

        -- Unsafe 5: Direct column rename
        ALTER TABLE projects RENAME COLUMN name TO title;
        """
        report = self.linter.lint_script(dangerous_sql)
        self.assertFalse(report.passed)
        self.assertEqual(report.critical_count, 5)

        rules_flagged = [i.rule for i in report.issues]
        self.assertIn(SafetyRule.NOT_NULL_WITHOUT_DEFAULT, rules_flagged)
        self.assertIn(SafetyRule.NON_CONCURRENT_INDEX_CREATION, rules_flagged)
        self.assertIn(SafetyRule.NON_CONCURRENT_INDEX_DROP, rules_flagged)
        self.assertIn(SafetyRule.COLUMN_TYPE_MUTATION, rules_flagged)
        self.assertIn(SafetyRule.DIRECT_COLUMN_RENAME, rules_flagged)

        # Check remediation SQL is provided
        for issue in report.issues:
            self.assertTrue(len(issue.remediation_sql) > 0)
            self.assertTrue(len(issue.risk_explanation) > 0)

    def test_safe_zero_downtime_ddl_passes(self):
        """Accepts safe zero-downtime expand/contract migration patterns."""
        safe_sql = """
        -- Safe 1: Add column with DEFAULT
        ALTER TABLE users ADD COLUMN is_active BOOLEAN DEFAULT true NOT NULL;

        -- Safe 2: Add nullable column
        ALTER TABLE users ADD COLUMN bio TEXT;

        -- Safe 3: Concurrent index creation
        CREATE INDEX CONCURRENTLY idx_users_email ON users(email);

        -- Safe 4: Concurrent index drop
        DROP INDEX CONCURRENTLY idx_users_old;

        -- Safe 5: Foreign key with supporting concurrent index
        CREATE INDEX CONCURRENTLY idx_orders_user_id ON orders(user_id);
        ALTER TABLE orders ADD CONSTRAINT fk_orders_users FOREIGN KEY (user_id) REFERENCES users(id);
        """
        report = self.linter.lint_script(safe_sql)
        self.assertTrue(report.passed, f"Safe migration failed: {[i.message for i in report.issues]}")
        self.assertEqual(report.critical_count, 0)


class TestResilienceMesh(unittest.TestCase):
    """Verifies circuit breaker state machine, full-jitter retry, and DLQ replay."""

    def test_circuit_breaker_lifecycle(self):
        """Verifies CLOSED -> OPEN -> HALF_OPEN -> CLOSED transitions."""
        cb = CircuitBreaker(
            name="payment_gateway",
            failure_threshold=3,
            recovery_cooldown_seconds=0.1,
            half_open_success_threshold=2
        )

        self.assertEqual(cb.state, CircuitState.CLOSED)

        # Trigger 3 failures to trip circuit
        def failing_call():
            raise ConnectionError("Gateway timeout")

        for _ in range(3):
            with self.assertRaises(ConnectionError):
                cb.call(failing_call)

        # Circuit should now be OPEN
        self.assertEqual(cb.state, CircuitState.OPEN)

        # In OPEN state, calls should fast-fail or use fallback
        with self.assertRaises(CircuitBreakerOpenError):
            cb.call(lambda: "success")

        fallback_result = cb.call(lambda: "success", fallback=lambda: "cached_fallback")
        self.assertEqual(fallback_result, "cached_fallback")

        # Wait for cooldown to transition to HALF_OPEN
        time.sleep(0.15)
        self.assertEqual(cb.state, CircuitState.HALF_OPEN)

        # Execute 2 consecutive successes to close circuit
        res1 = cb.call(lambda: "recovered_1")
        self.assertEqual(res1, "recovered_1")
        self.assertEqual(cb.state, CircuitState.HALF_OPEN)

        res2 = cb.call(lambda: "recovered_2")
        self.assertEqual(res2, "recovered_2")
        self.assertEqual(cb.state, CircuitState.CLOSED)

    def test_full_jitter_retry_executor(self):
        """Verifies exponential retry with jitter recovers on transient failures."""
        attempts = 0

        def flaky_api():
            nonlocal attempts
            attempts += 1
            if attempts < 3:
                raise TimeoutError("Temporary glitch")
            return "final_success"

        result = RetryExecutor.execute_with_retry(
            flaky_api,
            max_attempts=4,
            base_delay_ms=5.0,
            max_delay_ms=50.0,
            retryable_exceptions=(TimeoutError,)
        )
        self.assertEqual(result, "final_success")
        self.assertEqual(attempts, 3)

    def test_dead_letter_queue_capture_and_replay(self):
        """Verifies DLQ failure capture, diagnostics, and deterministic replay."""
        dlq = DeadLetterQueue()
        t_id = "tenant_dlq"

        # Capture a poisoned task
        captured = dlq.capture_failure(
            tenant_id=t_id,
            source_service="webhook_dispatcher",
            operation_name="send_stripe_event",
            payload={"event_id": "evt_999", "amount": 5000},
            exception=ValueError("Invalid webhook signature"),
            attempt_count=3
        )
        self.assertIsNotNone(captured.id)
        self.assertEqual(captured.replay_status, ReplayStatus.PENDING)

        # Replay with repaired handler
        replayed_payloads = []

        def fixed_handler(payload):
            replayed_payloads.append(payload["event_id"])
            return True

        success = dlq.replay_message(captured.id, fixed_handler)
        self.assertTrue(success)
        self.assertEqual(captured.replay_status, ReplayStatus.REPLAYED_SUCCESS)
        self.assertIn("evt_999", replayed_payloads)


if __name__ == "__main__":
    unittest.main(verbosity=2)
