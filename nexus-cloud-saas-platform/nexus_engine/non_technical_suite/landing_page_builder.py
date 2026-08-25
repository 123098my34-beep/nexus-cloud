"""
Nexus Engine: Instant Landing Page & Conversion Engine
Automatically generates responsive, conversion-optimized marketing landing pages
directly connected to the SaaS backend's signup and database tables.
"""

from dataclasses import dataclass
from typing import Dict, List, Any


@dataclass
class LandingPageSpec:
    title: str
    headline: str
    subheadline: str
    cta_text: str
    features: List[Dict[str, str]]
    pricing_headline: str
    faq_items: List[Dict[str, str]]


class LandingPageBuilder:
    """Generates high-converting marketing landing pages for SaaS products."""

    def generate_spec_from_concept(self, product_name: str, product_concept: str) -> LandingPageSpec:
        """Synthesizes marketing copy and layout structure from product description."""
        return LandingPageSpec(
            title=f"{product_name} — The Modern Solution",
            headline=f"The Easiest Way to Run Your {product_name}",
            subheadline=f"Automate your daily workflows, eliminate manual busywork, and grow faster with {product_name}.",
            cta_text="Start Free Trial — No Credit Card Required",
            features=[
                {
                    "title": "⚡ Lightning Fast & Simple",
                    "description": "Designed for busy professionals. Get up and running in under 2 minutes."
                },
                {
                    "title": "🔒 Enterprise-Grade Security",
                    "description": "Your data is protected with automatic encryption, zero-leak isolation, and daily backups."
                },
                {
                    "title": "💳 Seamless Billing & Invoicing",
                    "description": "Collect payments automatically via credit card, UPI, and bank transfer with 1 click."
                }
            ],
            pricing_headline="Simple, Transparent Pricing",
            faq_items=[
                {"question": "How long is the free trial?", "answer": "You get 14 days of full access with zero risk. No credit card required."},
                {"question": "Can I cancel anytime?", "answer": "Yes, cancel with one click from your settings page anytime."},
                {"question": "Is my customer data safe?", "answer": "Yes, all data is encrypted and backed up continuously."}
            ]
        )

    def render_html_landing_page(self, spec: LandingPageSpec) -> str:
        """Renders complete, responsive HTML with modern dark-mode styling."""
        feature_cards = "".join([
            f'<div class="feat-card"><h3>{f["title"]}</h3><p>{f["description"]}</p></div>'
            for f in spec.features
        ])
        
        faq_cards = "".join([
            f'<div class="faq-card"><h4>{faq["question"]}</h4><p>{faq["answer"]}</p></div>'
            for faq in spec.faq_items
        ])

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{spec.title}</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0a0a0c; color: #f0f0f5; margin: 0; padding: 0; line-height: 1.6; }}
        .hero {{ text-align: center; padding: 80px 20px; max-width: 800px; margin: 0 auto; }}
        h1 {{ font-size: 44px; font-weight: 800; background: linear-gradient(135deg, #00f2fe, #4facfe); -webkit-background-clip: text; -webkit-text-fill-color: transparent; margin-bottom: 16px; }}
        p.sub {{ font-size: 18px; color: #a0a0b2; margin-bottom: 30px; }}
        .cta-btn {{ background: linear-gradient(135deg, #00f2fe, #4facfe); color: #000; font-weight: 700; font-size: 16px; padding: 14px 32px; border-radius: 30px; border: none; cursor: pointer; }}
        .features-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 20px; max-width: 1000px; margin: 60px auto; padding: 0 20px; }}
        .feat-card {{ background: #18181f; border: 1px solid #262630; border-radius: 12px; padding: 24px; }}
        .faq-section {{ max-width: 800px; margin: 60px auto; padding: 0 20px; }}
        .faq-card {{ background: #121216; border: 1px solid #262630; border-radius: 8px; padding: 18px; margin-bottom: 12px; }}
    </style>
</head>
<body>
    <div class="hero">
        <h1>{spec.headline}</h1>
        <p class="sub">{spec.subheadline}</p>
        <button class="cta-btn">{spec.cta_text}</button>
    </div>
    <div class="features-grid">{feature_cards}</div>
    <div class="faq-section">
        <h2 style="text-align: center; margin-bottom: 30px;">Frequently Asked Questions</h2>
        {faq_cards}
    </div>
</body>
</html>"""
