#!/usr/bin/env python3
"""
Comprehensive Test Suite for Non-Technical Founder Empowerment Suite
Tests Natural Architect, Security Guardian, Log Translator, and Workflow Automator.
"""

import unittest
from nexus_engine.non_technical_suite.natural_architect import NaturalArchitect
from nexus_engine.non_technical_suite.security_guardian import SecurityGuardian, FindingSeverity, VulnerabilityType
from nexus_engine.non_technical_suite.log_translator import LogTranslator, ErrorCategory
from nexus_engine.non_technical_suite.workflow_automator import (
    WorkflowAutomator,
    WorkflowDefinition,
    WorkflowTrigger,
    WorkflowAction,
    ActionType
)


class TestNonTechnicalFounderSuite(unittest.TestCase):

    def setUp(self):
        self.architect = NaturalArchitect()
        self.guardian = SecurityGuardian()
        self.translator = LogTranslator()
        self.automator = WorkflowAutomator()

    # -------------------------------------------------------------
    # 1. Natural Language Prompt-to-SaaS Architect Tests
    # -------------------------------------------------------------
    def test_natural_architect_dental_saas_synthesis(self):
        """Synthesizes complete dental clinic SaaS architecture from English prompt."""
        prompt = "A multi-clinic dental management SaaS with appointments, patient dental records, invoices, and dentist/assistant roles"
        spec = self.architect.synthesize_from_prompt(prompt, tenant_id="dental_group_alpha")

        # 1. Verify Project & Tenant
        self.assertEqual(spec.tenant_id, "dental_group_alpha")
        self.assertTrue(len(spec.tables) >= 5)

        # 2. Verify Core Multi-Tenant Tables Exist
        table_names = {t.name for t in spec.tables}
        self.assertIn("users", table_names)
        self.assertIn("clinics", table_names)
        self.assertIn("patients", table_names)
        self.assertIn("appointments", table_names)
        self.assertIn("dental_records", table_names)
        self.assertIn("invoices", table_names)

        # 3. Verify Every Table Has Standard Safety Columns (id, tenant_id, version_id)
        for tbl in spec.tables:
            col_names = {c.name for c in tbl.columns}
            self.assertIn("id", col_names, f"Table {tbl.name} missing primary key 'id'")
            self.assertIn("tenant_id", col_names, f"Table {tbl.name} missing 'tenant_id'")
            self.assertIn("version_id", col_names, f"Table {tbl.name} missing 'version_id'")

        # 4. Verify Foreign Key Relations
        appt_tbl = next(t for t in spec.tables if t.name == "appointments")
        fk_cols = [col.name for col in appt_tbl.columns if col.is_foreign_key]
        self.assertIn("patient_id", fk_cols)
        self.assertIn("dentist_id", fk_cols)
        self.assertIn("clinic_id", fk_cols)

        # 5. Verify Cedar Security Policies Generated
        self.assertTrue(len(spec.cedar_policies) >= 3)
        policies_str = "\n".join(spec.cedar_policies)
        self.assertIn("permit", policies_str)
        self.assertIn("forbid", policies_str)
        self.assertIn("dental_group_alpha", policies_str)

        # 6. Verify Event Triggers
        trigger_names = {e.name for e in spec.event_triggers}
        self.assertIn("on_appointment_booked", trigger_names)
        self.assertIn("on_invoice_paid", trigger_names)

        # 7. Verify Executable SQL DDL and TypeScript
        self.assertIn("CREATE TABLE IF NOT EXISTS appointments", spec.sql_ddl)
        self.assertIn("CREATE INDEX IF NOT EXISTS", spec.sql_ddl)
        self.assertIn("export interface Appointment", spec.typescript_interfaces)

    # -------------------------------------------------------------
    # 2. Security Guardian Scanning & 1-Click Auto-Fix Tests
    # -------------------------------------------------------------
    def test_security_guardian_scan_and_auto_fix(self):
        """Scans unsafe schema, reports low health score, and applies 1-click auto-fix."""
        vulnerable_sql = """
        CREATE TABLE customer_orders (
            id TEXT PRIMARY KEY,
            customer_id TEXT REFERENCES customers(id),
            amount_cents INTEGER
        );
        """
        code_with_secret = "const stripeKey = 'sk_live_51AbCdeFgHiJkLmNoPqRsTuVwXyZ123456789';"

        # 1. Initial Scan
        report = self.guardian.scan_schema_and_code(
            schema_sql=vulnerable_sql,
            queries_or_code=[code_with_secret]
        )

        self.assertFalse(report.is_launch_ready)
        self.assertLess(report.health_score, 70)
        self.assertEqual(report.grade, "F")
        self.assertTrue(any(f.vuln_type == VulnerabilityType.MISSING_TENANT_ISOLATION for f in report.findings))
        self.assertTrue(any(f.vuln_type == VulnerabilityType.UNINDEXED_FOREIGN_KEY for f in report.findings))
        self.assertTrue(any(f.vuln_type == VulnerabilityType.HARDCODED_SECRET for f in report.findings))

        # 2. Apply 1-Click Auto-Fix on Schema
        fixed_sql = self.guardian.auto_fix_schema(vulnerable_sql, tenant_id="tenant_org_fix")
        self.assertIn("tenant_id TEXT NOT NULL", fixed_sql)
        self.assertIn("CREATE INDEX IF NOT EXISTS idx_customer_orders_customer_id", fixed_sql)

        # 3. Rescan Clean Schema
        clean_report = self.guardian.scan_schema_and_code(fixed_sql)
        self.assertTrue(clean_report.is_launch_ready)
        self.assertGreaterEqual(clean_report.health_score, 95)
        self.assertEqual(clean_report.grade, "A+")

    # -------------------------------------------------------------
    # 3. Plain-English Log Translator & Self-Healing Tests
    # -------------------------------------------------------------
    def test_log_translator_and_self_healing(self):
        """Translates technical database & spend exceptions into founder plain English."""
        # 1. Connection Pool Exhaustion
        raw_error_1 = "OperationalError: connection pool exhausted (max 90 active connections reached)"
        t1 = self.translator.translate_error(raw_error_1)
        self.assertEqual(t1.category, ErrorCategory.DATABASE_CONCURRENCY)
        self.assertIn("Too many users", t1.plain_english_what_happened)
        self.assertTrue(t1.is_self_healing_available)
        heal_res1 = self.translator.execute_self_healing(t1)
        self.assertTrue(heal_res1["success"])

        # 2. Spend Ceiling Block ($0.00 Overages)
        raw_error_2 = "nexus_engine.core_platform.billing_ledger.SpendCeilingExceededError: current spend exceeds $100.00 ceiling"
        t2 = self.translator.translate_error(raw_error_2)
        self.assertEqual(t2.category, ErrorCategory.FINANCIAL_SPEND_LIMIT)
        self.assertIn("monthly spending cap was reached", t2.plain_english_what_happened)
        self.assertIn("$0.00", t2.nexus_remediation_and_fix)

        # 3. Row-Level Security Access Violation
        raw_error_3 = "RLSAccessViolationError: Query attempted cross-tenant access to org_beta data from org_alpha"
        t3 = self.translator.translate_error(raw_error_3)
        self.assertEqual(t3.category, ErrorCategory.SECURITY_PERMISSIONS)
        self.assertIn("tried to access or modify data belonging to another company", t3.plain_english_what_happened)
        self.assertIn("No data leak occurred", t3.nexus_remediation_and_fix)

        # 4. Formatted Markdown Card Verification
        card = t1.to_formatted_card()
        self.assertIn("1. What Happened?", card)
        self.assertIn("2. Why It Matters for Your Customers:", card)
        self.assertIn("3. How Nexus Solves It:", card)

    # -------------------------------------------------------------
    # 4. Zero-Code Business Event & Webhook Automator Tests
    # -------------------------------------------------------------
    def test_workflow_automator_execution_and_idempotency(self):
        """Defines multi-step event workflow, executes atomically, and verifies idempotency."""
        # 1. Define Workflow: Payment Succeeded -> Update Subscription -> Queue Welcome Email
        wf = WorkflowDefinition(
            id="wf_payment_activation",
            name="Activate Paid Subscription & Send Welcome",
            description="When Stripe payment succeeds, activate subscription and emit welcome email outbox event.",
            tenant_id="tenant_saas_pro",
            trigger=WorkflowTrigger(
                event_name="stripe.payment_succeeded",
                filter_condition="payload.get('amount_cents', 0) > 0"
            ),
            actions=[
                WorkflowAction(
                    action_type=ActionType.DATABASE_UPDATE,
                    target="subscriptions",
                    parameters={
                        "customer_id": "{{payload.customer_id}}",
                        "status": "ACTIVE",
                        "plan": "{{payload.plan_id}}"
                    }
                ),
                WorkflowAction(
                    action_type=ActionType.EMIT_OUTBOX_EVENT,
                    target="welcome_email_queued",
                    parameters={
                        "customer_id": "{{payload.customer_id}}",
                        "email": "{{payload.customer_email}}"
                    }
                )
            ]
        )
        self.automator.register_workflow(wf)

        # 2. Trigger Event
        event_payload = {
            "customer_id": "cust_9988",
            "customer_email": "founder@example.com",
            "amount_cents": 4900,
            "plan_id": "pro_tier"
        }
        idempotency_key = "idemp_evt_stripe_charge_101"

        logs = self.automator.trigger_event(
            event_name="stripe.payment_succeeded",
            payload=event_payload,
            tenant_id="tenant_saas_pro",
            idempotency_key=idempotency_key
        )

        self.assertEqual(len(logs), 1)
        log = logs[0]
        self.assertEqual(log.status, "COMPLETED")
        self.assertEqual(len(log.executed_actions), 2)
        self.assertEqual(log.executed_actions[0].status, "SUCCESS")
        self.assertEqual(log.executed_actions[1].output["event_emitted"], "welcome_email_queued")
        self.assertEqual(log.executed_actions[1].output["payload"]["customer_id"], "cust_9988")

        # 3. Test Idempotency (Duplicate Event Delivery with Same Key)
        duplicate_logs = self.automator.trigger_event(
            event_name="stripe.payment_succeeded",
            payload=event_payload,
            tenant_id="tenant_saas_pro",
            idempotency_key=idempotency_key
        )
        self.assertEqual(len(duplicate_logs), 1)
        self.assertEqual(duplicate_logs[0].execution_id, log.execution_id)

        # 4. Test Condition Filter (Amount == 0 should be skipped)
        zero_payload = {"customer_id": "cust_free", "amount_cents": 0}
        zero_logs = self.automator.trigger_event(
            event_name="stripe.payment_succeeded",
            payload=zero_payload,
            tenant_id="tenant_saas_pro"
        )
        self.assertEqual(len(zero_logs), 1)
        self.assertEqual(zero_logs[0].status, "SKIPPED")


if __name__ == "__main__":
    unittest.main()
