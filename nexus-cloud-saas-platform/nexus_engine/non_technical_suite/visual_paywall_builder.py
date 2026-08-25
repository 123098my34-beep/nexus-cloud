"""
Nexus Engine: 1-Click Visual Pricing & Paywall Builder
Enables non-technical founders to define pricing tiers (Free, Pro, Enterprise)
and automatically generates Stripe Checkout integration, customer billing portals,
and database-level feature gating.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Any, Optional


@dataclass
class PricingTier:
    id: str
    name: str
    price_usd_monthly: int
    price_usd_annual: int
    features: List[str]
    allowed_records_limit: int = 1000
    stripe_price_id: str = ""
    is_popular: bool = False


class VisualPaywallBuilder:
    """Manages monetization, subscription tiers, and feature gating for non-technical founders."""

    def __init__(self, tenant_id: str = "demo_tenant"):
        self.tenant_id = tenant_id
        self.tiers: Dict[str, PricingTier] = {
            "starter": PricingTier(
                id="starter",
                name="Starter",
                price_usd_monthly=0,
                price_usd_annual=0,
                features=["Up to 50 items", "Basic Analytics", "Community Support"],
                allowed_records_limit=50
            ),
            "pro": PricingTier(
                id="pro",
                name="Pro",
                price_usd_monthly=29,
                price_usd_annual=290,
                features=["Unlimited items", "Custom Domain", "Priority Email Support", "Automated Workflows"],
                allowed_records_limit=10000,
                stripe_price_id="price_pro_monthly",
                is_popular=True
            ),
            "business": PricingTier(
                id="business",
                name="Business",
                price_usd_monthly=99,
                price_usd_annual=990,
                features=["Unlimited everything", "Dedicated Database Branch", "Team Collaboration (5 seats)", "24/7 SLA"],
                allowed_records_limit=100000,
                stripe_price_id="price_business_monthly"
            )
        }

    def add_custom_tier(self, tier: PricingTier):
        self.tiers[tier.id] = tier

    def check_feature_access(self, user_plan: str, required_plan: str) -> bool:
        """Verifies if user's subscription tier satisfies feature requirements."""
        hierarchy = {"starter": 1, "free": 1, "pro": 2, "business": 3, "enterprise": 4}
        user_rank = hierarchy.get(user_plan.lower(), 1)
        req_rank = hierarchy.get(required_plan.lower(), 1)
        return user_rank >= req_rank

    def generate_html_pricing_table(self) -> str:
        """Generates ready-to-use HTML/Tailwind pricing cards."""
        cards_html = []
        for tier in self.tiers.values():
            badge = '<span class="popular-badge">MOST POPULAR</span>' if tier.is_popular else ''
            feat_list = "".join([f"<li>✓ {f}</li>" for f in tier.features])
            price_display = f"${tier.price_usd_monthly}<span class='period'>/mo</span>" if tier.price_usd_monthly > 0 else "Free"
            
            cards_html.append(f"""
            <div class="pricing-card {'popular' if tier.is_popular else ''}">
                {badge}
                <h3>{tier.name}</h3>
                <div class="price">{price_display}</div>
                <ul class="feature-list">{feat_list}</ul>
                <button class="cta-btn" onclick="startCheckout('{tier.id}')">Get Started</button>
            </div>
            """)
        return f'<div class="pricing-grid">{"".join(cards_html)}</div>'
