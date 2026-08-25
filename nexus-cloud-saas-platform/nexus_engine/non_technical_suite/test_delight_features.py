#!/usr/bin/env python3
"""
Unit & Integration Tests for Non-Technical Delight Features:
1. AI Co-Founder Business Assistant
2. Visual Paywall & Pricing Builder
3. High-Converting Landing Page Builder
"""

import unittest
from nexus_engine.non_technical_suite.ai_cofounder import AICoFounder
from nexus_engine.non_technical_suite.visual_paywall_builder import VisualPaywallBuilder, PricingTier
from nexus_engine.non_technical_suite.landing_page_builder import LandingPageBuilder


class TestNonTechnicalDelightSuite(unittest.TestCase):

    def setUp(self):
        self.cofounder = AICoFounder(tenant_id="tenant_dental")
        self.paywall = VisualPaywallBuilder(tenant_id="tenant_dental")
        self.landing = LandingPageBuilder()

    def test_ai_cofounder_revenue_and_growth_responses(self):
        """Verifies plain-English financial & growth intelligence from AI Co-Founder."""
        # 1. Ask about revenue
        res_rev = self.cofounder.ask("How much money and revenue did we make this month?", live_context={"total_revenue_usd": 3400.0, "active_subscribers": 50})
        self.assertIn("$3,400.00", res_rev.answer)
        self.assertIn("50 active paying customers", res_rev.answer)
        self.assertTrue(len(res_rev.suggested_actions) >= 1)

        # 2. Ask about user signups
        res_growth = self.cofounder.ask("How many users and signups do we have?", live_context={"total_users": 150, "signups_today": 12})
        self.assertIn("150 total registered users", res_growth.answer)
        self.assertIn("12 new signups today", res_growth.answer)

        # 3. Ask about health
        res_health = self.cofounder.ask("Is the system healthy or broken?")
        self.assertIn("100% healthy", res_health.answer)

    def test_visual_paywall_feature_gating_and_html(self):
        """Verifies tier ranking, feature gating rules, and HTML pricing grid output."""
        # Feature gating checks
        self.assertTrue(self.paywall.check_feature_access(user_plan="pro", required_plan="starter"))
        self.assertTrue(self.paywall.check_feature_access(user_plan="business", required_plan="pro"))
        self.assertFalse(self.paywall.check_feature_access(user_plan="starter", required_plan="pro"))

        # HTML generation
        html = self.paywall.generate_html_pricing_table()
        self.assertIn("Starter", html)
        self.assertIn("Pro", html)
        self.assertIn("Business", html)
        self.assertIn("$29", html)

    def test_landing_page_generation(self):
        """Verifies marketing copy generation and responsive HTML rendering."""
        spec = self.landing.generate_spec_from_concept("DentalFlow", "A dental clinic management platform")
        self.assertEqual(spec.title, "DentalFlow — The Modern Solution")
        self.assertTrue(len(spec.features) >= 3)
        self.assertTrue(len(spec.faq_items) >= 3)

        html = self.landing.render_html_landing_page(spec)
        self.assertIn("<!DOCTYPE html>", html)
        self.assertIn("DentalFlow", html)
        self.assertIn("Start Free Trial", html)


if __name__ == "__main__":
    unittest.main()
