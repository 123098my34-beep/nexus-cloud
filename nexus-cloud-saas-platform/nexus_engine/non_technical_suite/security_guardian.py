"""
Nexus Engine: Automated Zero-Jargon Security & Vulnerability Guardian
Scans schemas, queries, and configurations for data-leakage and performance risks,
outputs a founder-friendly Security Health Score (0-100%), and generates 1-click Auto-Fixes.
"""

from __future__ import annotations
import re
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Any, Set, Tuple


class FindingSeverity(str, Enum):
    CRITICAL = "CRITICAL"  # Immediate BOLA / Data-leakage risk
    HIGH = "HIGH"          # Hardcoded secrets, unindexed locks
    MEDIUM = "MEDIUM"      # Missing check constraints / nullable fields
    LOW = "LOW"            # Naming conventions / minor performance warning


class VulnerabilityType(str, Enum):
    MISSING_TENANT_ISOLATION = "MISSING_TENANT_ISOLATION"
    HARDCODED_SECRET = "HARDCODED_SECRET"
    UNINDEXED_FOREIGN_KEY = "UNINDEXED_FOREIGN_KEY"
    UNPROTECTED_PUBLIC_MUTATION = "UNPROTECTED_PUBLIC_MUTATION"
    DANGEROUS_TABLE_LOCK = "DANGEROUS_TABLE_LOCK"


@dataclass
class SecurityFinding:
    id: str
    vuln_type: VulnerabilityType
    severity: FindingSeverity
    title: str
    plain_english_risk: str
    technical_detail: str
    affected_entity: str
    auto_fixable: bool
    remediation_sql: Optional[str] = None
    suggested_action: Optional[str] = None


@dataclass
class FounderSecurityReport:
    health_score: int  # 0 to 100
    grade: str        # 'A+', 'A', 'B', 'C', 'F'
    is_launch_ready: bool
    plain_english_verdict: str
    total_findings_count: int
    findings: List[SecurityFinding]
    remediation_sql_bundle: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "health_score": self.health_score,
            "grade": self.grade,
            "is_launch_ready": self.is_launch_ready,
            "plain_english_verdict": self.plain_english_verdict,
            "total_findings_count": self.total_findings_count,
            "findings": [
                {
                    "id": f.id,
                    "type": f.vuln_type.value,
                    "severity": f.severity.value,
                    "title": f.title,
                    "plain_english_risk": f.plain_english_risk,
                    "technical_detail": f.technical_detail,
                    "affected_entity": f.affected_entity,
                    "auto_fixable": f.auto_fixable,
                    "remediation_sql": f.remediation_sql,
                    "suggested_action": f.suggested_action
                } for f in self.findings
            ],
            "remediation_sql_bundle": self.remediation_sql_bundle
        }


class SecurityGuardian:
    """
    Automated zero-jargon security auditor for non-technical SaaS founders.
    """

    SECRET_PATTERNS = [
        (re.compile(r"sk_live_[0-9a-zA-Z]{24,}"), "Stripe Live Secret Key"),
        (re.compile(r"ghp_[0-9a-zA-Z]{36,}"), "GitHub Personal Access Token"),
        (re.compile(r"ey[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*"), "Hardcoded JWT Token"),
        (re.compile(r"(?:password|secret|api_key|token)\s*=\s*['\"][A-Za-z0-9@#$%^&+=_-]{8,}['\"]", re.IGNORECASE), "Exposed Password / API Secret")
    ]

    def __init__(self):
        pass

    def scan_schema_and_code(
        self,
        schema_sql: str,
        queries_or_code: Optional[List[str]] = None,
        config_dict: Optional[Dict[str, Any]] = None
    ) -> FounderSecurityReport:
        """
        Scans DDL schemas, queries, and configs to produce a complete Founder Security Report.
        """
        findings: List[SecurityFinding] = []
        queries = queries_or_code or []
        config = config_dict or {}

        # 1. Audit Schema DDL for Multi-Tenant Isolation (BOLA Prevention)
        self._audit_schema_tenant_isolation(schema_sql, findings)

        # 2. Audit Foreign Keys for Missing Indexes
        self._audit_foreign_key_indexes(schema_sql, findings)

        # 3. Audit for Dangerous Table-Locking DDL
        self._audit_ddl_table_locks(schema_sql, findings)

        # 4. Audit for Hardcoded Secrets
        full_text_to_scan = schema_sql + "\n" + "\n".join(queries) + "\n" + json.dumps(config)
        self._audit_hardcoded_secrets(full_text_to_scan, findings)

        # 5. Calculate Health Score and Grade
        score, grade, is_ready, verdict = self._calculate_health_score(findings)

        # 6. Bundle 1-Click Remediation SQL
        remediation_bundle = "\n\n".join(
            f.remediation_sql for f in findings if f.remediation_sql
        )

        return FounderSecurityReport(
            health_score=score,
            grade=grade,
            is_launch_ready=is_ready,
            plain_english_verdict=verdict,
            total_findings_count=len(findings),
            findings=findings,
            remediation_sql_bundle=remediation_bundle
        )

    def auto_fix_schema(self, schema_sql: str, tenant_id: str = "tenant_default") -> str:
        """
        Applies 1-Click automated remediations to the provided SQL schema.
        Injects missing tenant_id columns and creates missing foreign key indexes.
        """
        report = self.scan_schema_and_code(schema_sql)
        patched_sql = schema_sql

        # 1. Apply tenant_id auto-injections
        for f in report.findings:
            if f.vuln_type == VulnerabilityType.MISSING_TENANT_ISOLATION and f.remediation_sql:
                # Add column directly into CREATE TABLE statement if present
                table_name = f.affected_entity
                pattern = rf"(CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?{table_name}\s*\(\s*)"
                replacement = rf"\1tenant_id TEXT NOT NULL DEFAULT '{tenant_id}',\n    "
                if re.search(pattern, patched_sql, re.IGNORECASE):
                    patched_sql = re.sub(pattern, replacement, patched_sql, count=1, flags=re.IGNORECASE)
                else:
                    patched_sql += f"\n\n{f.remediation_sql}"

        # 2. Append missing foreign key indexes
        for f in report.findings:
            if f.vuln_type == VulnerabilityType.UNINDEXED_FOREIGN_KEY and f.remediation_sql:
                if f.remediation_sql not in patched_sql:
                    patched_sql += f"\n{f.remediation_sql}"

        return patched_sql.strip()

    def _audit_schema_tenant_isolation(self, schema_sql: str, findings: List[SecurityFinding]):
        """Detects tables missing tenant_id isolation."""
        table_matches = re.finditer(
            r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?([\"\w]+)\s*\((.*?)\);",
            schema_sql,
            re.IGNORECASE | re.DOTALL
        )

        for match in table_matches:
            table_name = match.group(1).replace('"', '').strip()
            cols_body = match.group(2).strip()

            # Ignore system/internal tables
            if table_name.lower() in ["schema_migrations", "wal_records", "nexus_metadata"]:
                continue

            has_tenant_col = bool(re.search(r"\btenant_id\b", cols_body, re.IGNORECASE))
            if not has_tenant_col:
                findings.append(SecurityFinding(
                    id=f"SEC-BOLA-{table_name.upper()}",
                    vuln_type=VulnerabilityType.MISSING_TENANT_ISOLATION,
                    severity=FindingSeverity.CRITICAL,
                    title=f"Missing Customer Data Boundary on '{table_name}'",
                    plain_english_risk=(
                        f"Customer A could potentially see Customer B's {table_name} records because "
                        "the database doesn't tag which company owns this data."
                    ),
                    technical_detail=f"Table '{table_name}' is missing a required 'tenant_id' isolation column.",
                    affected_entity=table_name,
                    auto_fixable=True,
                    remediation_sql=f"ALTER TABLE {table_name} ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'tenant_default';",
                    suggested_action="Add 'tenant_id TEXT NOT NULL' to partition records per company."
                ))

    def _audit_foreign_key_indexes(self, schema_sql: str, findings: List[SecurityFinding]):
        """Detects foreign key references without index coverage."""
        fk_matches = re.finditer(
            r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?([\"\w]+)\s*\((.*?)\);",
            schema_sql,
            re.IGNORECASE | re.DOTALL
        )

        for match in fk_matches:
            table_name = match.group(1).replace('"', '').strip()
            cols_body = match.group(2).strip()

            for line in cols_body.split("\n"):
                fk_match = re.search(r"^\s*([a-zA-Z0-9_]+)\s+.*?\bREFERENCES\s+([a-zA-Z0-9_]+)\s*\(", line, re.IGNORECASE)
                if fk_match:
                    fk_col = fk_match.group(1).strip()
                    target_table = fk_match.group(2).strip()

                    # Check if an index exists for this column
                    idx_pattern = rf"CREATE\s+INDEX\s+.*?\bON\s+{table_name}\s*\([^)]*\b{fk_col}\b[^)]*\)"
                    if not re.search(idx_pattern, schema_sql, re.IGNORECASE):
                        idx_name = f"idx_{table_name}_{fk_col}"
                        findings.append(SecurityFinding(
                            id=f"SEC-IDX-{table_name.upper()}-{fk_col.upper()}",
                            vuln_type=VulnerabilityType.UNINDEXED_FOREIGN_KEY,
                            severity=FindingSeverity.HIGH,
                            title=f"Unindexed Relation '{table_name}.{fk_col}' (Performance & Lock Risk)",
                            plain_english_risk=(
                                f"Queries linking {table_name} to {target_table} will scan the entire database slowly, "
                                "causing slowdowns or database freezes as your app grows."
                            ),
                            technical_detail=f"Foreign key '{fk_col}' referencing '{target_table}' lacks a supporting B-Tree index.",
                            affected_entity=f"{table_name}.{fk_col}",
                            auto_fixable=True,
                            remediation_sql=f"CREATE INDEX IF NOT EXISTS {idx_name} ON {table_name} ({fk_col});",
                            suggested_action=f"Create index '{idx_name}' to speed up joined queries by up to 100x."
                        ))

    def _audit_ddl_table_locks(self, schema_sql: str, findings: List[SecurityFinding]):
        """Detects unsafe DDL taking table locks."""
        alter_matches = re.finditer(
            r"ALTER\s+TABLE\s+([\"\w]+)\s+ADD\s+COLUMN\s+([\"\w]+)\s+([A-Z]+)\s+NOT\s+NULL(?!\s+DEFAULT)",
            schema_sql,
            re.IGNORECASE
        )
        for m in alter_matches:
            tbl = m.group(1).replace('"', '')
            col = m.group(2).replace('"', '')
            findings.append(SecurityFinding(
                id=f"SEC-LOCK-{tbl.upper()}-{col.upper()}",
                vuln_type=VulnerabilityType.DANGEROUS_TABLE_LOCK,
                severity=FindingSeverity.HIGH,
                title=f"Downtime Risk: Adding Column '{col}' to '{tbl}' Locks Database",
                plain_english_risk="Running this database change on a live app will freeze all active users and cause 500 errors.",
                technical_detail=f"ALTER TABLE {tbl} ADD COLUMN {col} NOT NULL without DEFAULT triggers an ACCESS EXCLUSIVE table lock.",
                affected_entity=tbl,
                auto_fixable=True,
                remediation_sql=f"-- Safe 3-Step Recipe:\n-- 1. ADD COLUMN nullable;\nALTER TABLE {tbl} ADD COLUMN {col} TEXT;\n-- 2. Backfill;\n-- 3. Set NOT NULL.",
                suggested_action="Use 3-step expand/contract migration recipe."
            ))

    def _audit_hardcoded_secrets(self, text_to_scan: str, findings: List[SecurityFinding]):
        """Detects raw secrets or private tokens in plain text."""
        for pattern, secret_type in self.SECRET_PATTERNS:
            match = pattern.search(text_to_scan)
            if match:
                matched_str = match.group(0)
                masked = matched_str[:6] + "..." + matched_str[-4:] if len(matched_str) > 10 else "***"
                findings.append(SecurityFinding(
                    id=f"SEC-SECRET-{abs(hash(secret_type)) % 10000}",
                    vuln_type=VulnerabilityType.HARDCODED_SECRET,
                    severity=FindingSeverity.CRITICAL,
                    title=f"Exposed {secret_type} Detected",
                    plain_english_risk="A live secret or private key is written directly in the code, which could let unauthorized people access your systems.",
                    technical_detail=f"Found unmasked secret matching '{secret_type}' ({masked}).",
                    affected_entity="Source Code / Config",
                    auto_fixable=False,
                    remediation_sql=None,
                    suggested_action="Move this secret into a secure Environment Variable."
                ))

    def _calculate_health_score(self, findings: List[SecurityFinding]) -> Tuple[int, str, bool, str]:
        """Calculates 0-100% health score and founder verdict."""
        score = 100
        for f in findings:
            if f.severity == FindingSeverity.CRITICAL:
                score -= 25
            elif f.severity == FindingSeverity.HIGH:
                score -= 15
            elif f.severity == FindingSeverity.MEDIUM:
                score -= 8
            elif f.severity == FindingSeverity.LOW:
                score -= 3

        score = max(0, min(100, score))

        if score >= 95:
            grade = "A+"
            is_ready = True
            verdict = "Your SaaS architecture is in top-tier security health and ready for live customers."
        elif score >= 90:
            grade = "A"
            is_ready = True
            verdict = "Strong security posture with minimal minor warnings. Ready for deployment."
        elif score >= 80:
            grade = "B"
            is_ready = True
            verdict = "Good foundation, but a few unindexed relations should be patched before heavy traffic."
        elif score >= 70:
            grade = "C"
            is_ready = False
            verdict = "Caution: Critical data isolation or exposed secrets must be resolved before launching."
        else:
            grade = "F"
            is_ready = False
            verdict = "High Risk: Critical data leaks or database-locking vulnerabilities detected. Auto-Fix recommended."

        return score, grade, is_ready, verdict
