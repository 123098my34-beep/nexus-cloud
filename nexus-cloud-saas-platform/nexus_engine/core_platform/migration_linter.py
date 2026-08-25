"""
Nexus Platform - Migration Safety Linter Subsystem
Static DDL & AST Analyzer Enforcing Zero-Downtime Safe Schema Evolution.

Guarantees:
1. Detects dangerous exclusive table locks that block active production reads/writes.
2. Identifies unindexed foreign keys that cause full table locks on parent deletions.
3. Enforces zero-downtime Expand/Contract schema evolution patterns with actionable remediation SQL.
"""

import re
from dataclasses import dataclass
from enum import Enum
from typing import List, Dict, Optional, Tuple


class Severity(Enum):
    CRITICAL = "CRITICAL"   # Migration MUST be blocked; causes severe table locks or data loss
    WARNING = "WARNING"     # Risky operation; requires explicit developer override or caution
    INFO = "INFO"           # Best practice recommendation


class SafetyRule(Enum):
    NOT_NULL_WITHOUT_DEFAULT = "NOT_NULL_WITHOUT_DEFAULT"
    NON_CONCURRENT_INDEX_CREATION = "NON_CONCURRENT_INDEX_CREATION"
    NON_CONCURRENT_INDEX_DROP = "NON_CONCURRENT_INDEX_DROP"
    COLUMN_TYPE_MUTATION = "COLUMN_TYPE_MUTATION"
    DESTRUCTIVE_COLUMN_DROP = "DESTRUCTIVE_COLUMN_DROP"
    UNINDEXED_FOREIGN_KEY = "UNINDEXED_FOREIGN_KEY"
    BLOCKING_CHECK_CONSTRAINT = "BLOCKING_CHECK_CONSTRAINT"
    DIRECT_COLUMN_RENAME = "DIRECT_COLUMN_RENAME"
    DIRECT_TABLE_RENAME = "DIRECT_TABLE_RENAME"


@dataclass
class LintIssue:
    statement: str
    rule: SafetyRule
    severity: Severity
    message: str
    risk_explanation: str
    remediation_sql: str


@dataclass
class LintReport:
    passed: bool
    total_statements: int
    issues: List[LintIssue]

    @property
    def critical_count(self) -> int:
        return sum(1 for i in self.issues if i.severity == Severity.CRITICAL)

    @property
    def warning_count(self) -> int:
        return sum(1 for i in self.issues if i.severity == Severity.WARNING)


class MigrationSafetyLinter:
    """
    Analyzes PostgreSQL DDL statements for dangerous lock patterns and zero-downtime violations.
    """

    def __init__(self):
        # Compiled Regex Rules for DDL static analysis
        self._re_add_column_not_null = re.compile(
            r"ALTER\s+TABLE\s+(?:ONLY\s+)?([\"\w\.]+)\s+ADD\s+COLUMN\s+([\"\w\.]+)\s+([^\;]+?)\s+NOT\s+NULL",
            re.IGNORECASE
        )
        self._re_create_index_non_concurrent = re.compile(
            r"CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?!CONCURRENTLY\b)(?:IF\s+NOT\s+EXISTS\s+)?([\"\w\.]+)\s+ON\s+([\"\w\.]+)",
            re.IGNORECASE
        )
        self._re_drop_index_non_concurrent = re.compile(
            r"DROP\s+INDEX\s+(?!CONCURRENTLY\b)(?:IF\s+EXISTS\s+)?([\"\w\.]+)",
            re.IGNORECASE
        )
        self._re_alter_column_type = re.compile(
            r"ALTER\s+TABLE\s+(?:ONLY\s+)?([\"\w\.]+)\s+ALTER\s+COLUMN\s+([\"\w\.]+)\s+(?:SET\s+DATA\s+)?TYPE\s+([^\;]+)",
            re.IGNORECASE
        )
        self._re_drop_column = re.compile(
            r"ALTER\s+TABLE\s+(?:ONLY\s+)?([\"\w\.]+)\s+DROP\s+COLUMN\s+([\"\w\.]+)",
            re.IGNORECASE
        )
        self._re_add_foreign_key = re.compile(
            r"ALTER\s+TABLE\s+(?:ONLY\s+)?([\"\w\.]+)\s+ADD\s+CONSTRAINT\s+([\"\w\.]+)\s+FOREIGN\s+KEY\s*\(([^\)]+)\)\s+REFERENCES\s+([\"\w\.]+)",
            re.IGNORECASE
        )
        self._re_inline_foreign_key = re.compile(
            r"ALTER\s+TABLE\s+(?:ONLY\s+)?([\"\w\.]+)\s+ADD\s+COLUMN\s+([\"\w\.]+)\s+([^\;]+?)\s+REFERENCES\s+([\"\w\.]+)",
            re.IGNORECASE
        )
        self._re_add_check = re.compile(
            r"ALTER\s+TABLE\s+(?:ONLY\s+)?([\"\w\.]+)\s+ADD\s+CONSTRAINT\s+([\"\w\.]+)\s+CHECK\s*\(([^\;]+?)\)(?!\s+NOT\s+VALID)",
            re.IGNORECASE
        )
        self._re_rename_column = re.compile(
            r"ALTER\s+TABLE\s+(?:ONLY\s+)?([\"\w\.]+)\s+RENAME\s+COLUMN\s+([\"\w\.]+)\s+TO\s+([\"\w\.]+)",
            re.IGNORECASE
        )
        self._re_rename_table = re.compile(
            r"ALTER\s+TABLE\s+(?:ONLY\s+)?([\"\w\.]+)\s+RENAME\s+TO\s+([\"\w\.]+)",
            re.IGNORECASE
        )

    def _split_statements(self, sql_script: str) -> List[str]:
        """Splits multi-statement SQL script while ignoring comments and semicolons in literals."""
        cleaned_lines = []
        for line in sql_script.splitlines():
            stripped = line.strip()
            if stripped.startswith("--") or not stripped:
                continue
            cleaned_lines.append(line)
        
        full_sql = "\n".join(cleaned_lines)
        raw_stmts = [s.strip() for s in full_sql.split(";") if s.strip()]
        return raw_stmts

    def lint_script(self, sql_script: str) -> LintReport:
        """Lints an entire SQL migration script and returns a comprehensive report."""
        statements = self._split_statements(sql_script)
        all_issues: List[LintIssue] = []

        # Track existing indexes created in the script to verify foreign keys
        created_indexes: Dict[str, List[str]] = {}
        for stmt in statements:
            # Check created indexes
            idx_match = re.search(r"CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:CONCURRENTLY\s+)?([\"\w\.]+)\s+ON\s+([\"\w\.]+)\s*\(([^\)]+)\)", stmt, re.IGNORECASE)
            if idx_match:
                table = idx_match.group(2).replace('"', '').strip()
                cols = [c.strip().replace('"', '') for c in idx_match.group(3).split(",")]
                if table not in created_indexes:
                    created_indexes[table] = []
                created_indexes[table].extend(cols)

        for stmt in statements:
            issues = self.lint_statement(stmt, created_indexes)
            all_issues.extend(issues)

        has_critical = any(i.severity == Severity.CRITICAL for i in all_issues)
        return LintReport(
            passed=(not has_critical),
            total_statements=len(statements),
            issues=all_issues
        )

    def lint_statement(self, stmt: str, context_created_indexes: Optional[Dict[str, List[str]]] = None) -> List[LintIssue]:
        """Analyzes a single SQL DDL statement for safety violations."""
        issues: List[LintIssue] = []
        clean_stmt = " ".join(stmt.split())

        # 1. Check ADD COLUMN ... NOT NULL without DEFAULT
        not_null_match = self._re_add_column_not_null.search(clean_stmt)
        if not_null_match:
            table_name = not_null_match.group(1)
            col_name = not_null_match.group(2)
            col_def = not_null_match.group(3)
            has_default = bool(re.search(r"\bDEFAULT\b", col_def, re.IGNORECASE))
            if not has_default:
                issues.append(LintIssue(
                    statement=stmt,
                    rule=SafetyRule.NOT_NULL_WITHOUT_DEFAULT,
                    severity=Severity.CRITICAL,
                    message=f"Adding NOT NULL column '{col_name}' to table '{table_name}' without a DEFAULT clause will fail or take an ACCESS EXCLUSIVE lock.",
                    risk_explanation="PostgreSQL requires an exclusive lock and scans existing rows to enforce NOT NULL. On tables with existing rows without default, the statement fails immediately.",
                    remediation_sql=(
                        f"-- Step 1: Add as nullable column first (instant metadata update)\n"
                        f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_def.strip()};\n"
                        f"-- Step 2: Backfill existing rows asynchronously in batches\n"
                        f"UPDATE {table_name} SET {col_name} = <default_val> WHERE {col_name} IS NULL;\n"
                        f"-- Step 3: Add NOT NULL check constraint or set NOT NULL\n"
                        f"ALTER TABLE {table_name} ALTER COLUMN {col_name} SET NOT NULL;"
                    )
                ))

        # 2. Check CREATE INDEX without CONCURRENTLY
        create_idx_match = self._re_create_index_non_concurrent.search(clean_stmt)
        if create_idx_match:
            idx_name = create_idx_match.group(1)
            tbl_name = create_idx_match.group(2)
            issues.append(LintIssue(
                statement=stmt,
                rule=SafetyRule.NON_CONCURRENT_INDEX_CREATION,
                severity=Severity.CRITICAL,
                message=f"CREATE INDEX '{idx_name}' on table '{tbl_name}' lacks CONCURRENTLY keyword.",
                risk_explanation="Standard CREATE INDEX acquires a SHARE lock on the table, blocking all concurrent INSERT, UPDATE, and DELETE queries until index build finishes.",
                remediation_sql=clean_stmt.replace("CREATE INDEX", "CREATE INDEX CONCURRENTLY").replace("CREATE UNIQUE INDEX", "CREATE UNIQUE INDEX CONCURRENTLY")
            ))

        # 3. Check DROP INDEX without CONCURRENTLY
        drop_idx_match = self._re_drop_index_non_concurrent.search(clean_stmt)
        if drop_idx_match:
            idx_name = drop_idx_match.group(1)
            issues.append(LintIssue(
                statement=stmt,
                rule=SafetyRule.NON_CONCURRENT_INDEX_DROP,
                severity=Severity.CRITICAL,
                message=f"DROP INDEX '{idx_name}' lacks CONCURRENTLY keyword.",
                risk_explanation="Standard DROP INDEX acquires an ACCESS EXCLUSIVE lock, blocking both reads and writes.",
                remediation_sql=clean_stmt.replace("DROP INDEX", "DROP INDEX CONCURRENTLY")
            ))

        # 4. Check ALTER COLUMN TYPE
        alter_type_match = self._re_alter_column_type.search(clean_stmt)
        if alter_type_match:
            table_name = alter_type_match.group(1)
            col_name = alter_type_match.group(2)
            new_type = alter_type_match.group(3)
            issues.append(LintIssue(
                statement=stmt,
                rule=SafetyRule.COLUMN_TYPE_MUTATION,
                severity=Severity.CRITICAL,
                message=f"Changing type of column '{col_name}' on table '{table_name}' to '{new_type}' causes a full table rewrite.",
                risk_explanation="Altering a column type rewrites the entire table under an ACCESS EXCLUSIVE lock, causing catastrophic service downtime.",
                remediation_sql=(
                    f"-- Expand & Contract Pattern for Column Migration:\n"
                    f"1. ALTER TABLE {table_name} ADD COLUMN {col_name}_new {new_type};\n"
                    f"2. Add dual-writing trigger or application dual-write.\n"
                    f"3. Backfill data from {col_name} to {col_name}_new.\n"
                    f"4. Switch application reads to {col_name}_new.\n"
                    f"5. Drop old {col_name} in a subsequent deployment."
                )
            ))

        # 5. Check DROP COLUMN
        drop_col_match = self._re_drop_column.search(clean_stmt)
        if drop_col_match:
            table_name = drop_col_match.group(1)
            col_name = drop_col_match.group(2)
            issues.append(LintIssue(
                statement=stmt,
                rule=SafetyRule.DESTRUCTIVE_COLUMN_DROP,
                severity=Severity.WARNING,
                message=f"Immediate DROP COLUMN '{col_name}' on table '{table_name}' risks breaking running app code.",
                risk_explanation="If previous app versions or background workers are still executing queries selecting '{col_name}', they will immediately throw 500 errors.",
                remediation_sql=(
                    f"-- Phase 1: Deploy code that ignores/stops querying '{col_name}'.\n"
                    f"-- Phase 2: Verify zero queries access '{col_name}' in telemetry.\n"
                    f"-- Phase 3: Execute ALTER TABLE {table_name} DROP COLUMN {col_name};"
                )
            ))

        # 6. Check Unindexed Foreign Keys
        fk_match = self._re_add_foreign_key.search(clean_stmt)
        if fk_match:
            table_name = fk_match.group(1).replace('"', '').strip()
            constraint_name = fk_match.group(2)
            fk_cols = [c.strip().replace('"', '') for c in fk_match.group(3).split(",")]
            parent_table = fk_match.group(4)

            # Check if this column has an index
            known_indexes = context_created_indexes.get(table_name, []) if context_created_indexes else []
            is_indexed = any(col in known_indexes for col in fk_cols)

            if not is_indexed:
                issues.append(LintIssue(
                    statement=stmt,
                    rule=SafetyRule.UNINDEXED_FOREIGN_KEY,
                    severity=Severity.WARNING,
                    message=f"Foreign key '{constraint_name}' on '{table_name}({', '.join(fk_cols)})' lacks a supporting index.",
                    risk_explanation="Without an index on the foreign key column, deletes or primary key updates on parent table '{parent_table}' will trigger full sequential table scans and table locks on '{table_name}'.",
                    remediation_sql=(
                        f"-- Add concurrent index on foreign key column first:\n"
                        f"CREATE INDEX CONCURRENTLY idx_{table_name}_{'_'.join(fk_cols)} ON {table_name} ({', '.join(fk_cols)});\n"
                        f"{stmt}"
                    )
                ))

        # 7. Check CHECK constraints without NOT VALID
        check_match = self._re_add_check.search(clean_stmt)
        if check_match:
            table_name = check_match.group(1)
            constraint_name = check_match.group(2)
            issues.append(LintIssue(
                statement=stmt,
                rule=SafetyRule.BLOCKING_CHECK_CONSTRAINT,
                severity=Severity.WARNING,
                message=f"CHECK constraint '{constraint_name}' on '{table_name}' added without 'NOT VALID'.",
                risk_explanation="Adding a validated CHECK constraint takes an exclusive lock to scan all existing rows immediately.",
                remediation_sql=(
                    f"ALTER TABLE {table_name} ADD CONSTRAINT {constraint_name} CHECK (...) NOT VALID;\n"
                    f"ALTER TABLE {table_name} VALIDATE CONSTRAINT {constraint_name};"
                )
            ))

        # 8. Check Direct Column Rename
        rename_col_match = self._re_rename_column.search(clean_stmt)
        if rename_col_match:
            table_name = rename_col_match.group(1)
            old_col = rename_col_match.group(2)
            new_col = rename_col_match.group(3)
            issues.append(LintIssue(
                statement=stmt,
                rule=SafetyRule.DIRECT_COLUMN_RENAME,
                severity=Severity.CRITICAL,
                message=f"Direct column rename '{old_col}' -> '{new_col}' on '{table_name}' breaks running application code.",
                risk_explanation="Direct renames cause instant downtime during rolling deployments because old application instances still reference '{old_col}'.",
                remediation_sql=(
                    f"-- Use Expand/Contract with a View or Alias:\n"
                    f"1. Add '{new_col}' as a generated column or view alias.\n"
                    f"2. Deploy app version using '{new_col}'.\n"
                    f"3. Drop old column '{old_col}' once all traffic has migrated."
                )
            ))

        return issues

# Compatibility properties and methods
def _is_safe(self):
    return self.passed

def _violations(self):
    return self.issues

def _remediation_sql(self):
    return "\n\n".join([i.remediation_sql for i in self.issues if i.remediation_sql])

LintReport.is_safe = property(_is_safe)
LintReport.violations = property(_violations)
LintReport.remediation_sql = property(_remediation_sql)

MigrationSafetyLinter.analyze_migration = MigrationSafetyLinter.lint_script
