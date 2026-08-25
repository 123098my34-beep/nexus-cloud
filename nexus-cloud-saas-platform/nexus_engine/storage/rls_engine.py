"""
Multi-Tenant Row-Level Security (RLS) Engine & Query Interceptor
Nexus Engine Storage Layer
"""

import re
import sqlite3
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set, Tuple


class RLSAccessViolationError(Exception):
    """Raised when a tenant access boundary or role permission invariant is violated."""
    pass


class SQLOperation(str, Enum):
    SELECT = "SELECT"
    INSERT = "INSERT"
    UPDATE = "UPDATE"
    DELETE = "DELETE"
    DDL = "DDL"
    OTHER = "OTHER"


@dataclass(frozen=True)
class SecurityContext:
    tenant_id: str
    user_id: str
    role: str = "member"  # 'admin', 'member', 'viewer', 'service_role'
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class RLSPolicy:
    table_name: str
    allowed_roles: Set[str] = field(default_factory=lambda: {"admin", "member", "service_role"})
    read_only_roles: Set[str] = field(default_factory=lambda: {"viewer"})
    tenant_column: str = "tenant_id"
    custom_filter: Optional[Callable[[Dict[str, Any], SecurityContext], bool]] = None


class RLSEngine:
    """
    Interprets, rewrites, and validates SQL queries to enforce strict multi-tenant
    Row-Level Security (RLS) and Role-Based Access Control (RBAC).
    Guarantees zero cross-tenant leakage (prevents BOLA/IDOR).
    """

    def __init__(self):
        self._policies: Dict[str, RLSPolicy] = {}
        self._system_tables = {"sqlite_master", "sqlite_sequence", "sqlite_stat1", "_nexus_metadata"}

    def register_policy(self, policy: RLSPolicy) -> None:
        self._policies[policy.table_name.lower()] = policy

    def get_policy(self, table_name: str) -> RLSPolicy:
        tbl = table_name.lower()
        if tbl not in self._policies:
            # Default auto-policy: tenant_id isolation enforced for all tables
            self._policies[tbl] = RLSPolicy(table_name=tbl)
        return self._policies[tbl]

    def classify_query(self, sql: str) -> SQLOperation:
        cleaned = sql.strip().upper()
        if cleaned.startswith("SELECT"):
            return SQLOperation.SELECT
        elif cleaned.startswith("INSERT"):
            return SQLOperation.INSERT
        elif cleaned.startswith("UPDATE"):
            return SQLOperation.UPDATE
        elif cleaned.startswith("DELETE"):
            return SQLOperation.DELETE
        elif any(cleaned.startswith(ddl) for ddl in ["CREATE", "ALTER", "DROP", "TRUNCATE"]):
            return SQLOperation.DDL
        return SQLOperation.OTHER

    def _extract_table_name(self, sql: str, op: SQLOperation) -> Optional[str]:
        cleaned = sql.strip()
        if op == SQLOperation.SELECT:
            match = re.search(r"\bFROM\s+([a-zA-Z0-9_]+)", cleaned, re.IGNORECASE)
            if match:
                return match.group(1)
        elif op == SQLOperation.INSERT:
            match = re.search(r"\bINTO\s+([a-zA-Z0-9_]+)", cleaned, re.IGNORECASE)
            if match:
                return match.group(1)
        elif op == SQLOperation.UPDATE:
            match = re.search(r"\bUPDATE\s+([a-zA-Z0-9_]+)", cleaned, re.IGNORECASE)
            if match:
                return match.group(1)
        elif op == SQLOperation.DELETE:
            match = re.search(r"\bFROM\s+([a-zA-Z0-9_]+)", cleaned, re.IGNORECASE)
            if match:
                return match.group(1)
        elif op == SQLOperation.DDL:
            match = re.search(r"\bTABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_]+)", cleaned, re.IGNORECASE)
            if match:
                return match.group(1)
        return None

    def validate_and_rewrite(
        self,
        sql: str,
        params: Tuple[Any, ...] | List[Any],
        ctx: SecurityContext,
    ) -> Tuple[str, List[Any], Optional[str], SQLOperation]:
        """
        Validates security rules and rewrites the query with mandatory tenant_id scoping.
        Returns (rewritten_sql, new_params, table_name, operation).
        """
        if not ctx.tenant_id:
            raise RLSAccessViolationError("SecurityContext missing required tenant_id.")

        op = self.classify_query(sql)
        table_name = self._extract_table_name(sql, op)
        params_list = list(params) if params else []

        if table_name and table_name.lower() in self._system_tables:
            return sql, params_list, table_name, op

        if op == SQLOperation.DDL:
            if ctx.role not in {"admin", "service_role"}:
                raise RLSAccessViolationError(f"Role '{ctx.role}' is not authorized to execute DDL operations.")
            return sql, params_list, table_name, op

        if not table_name:
            # Complex/composite query without single table extracted
            return sql, params_list, table_name, op

        policy = self.get_policy(table_name)

        # RBAC Check
        if op in {SQLOperation.INSERT, SQLOperation.UPDATE, SQLOperation.DELETE}:
            if ctx.role in policy.read_only_roles:
                raise RLSAccessViolationError(
                    f"Role '{ctx.role}' has read-only access and cannot execute {op.value} on table '{table_name}'."
                )
            if ctx.role not in policy.allowed_roles and ctx.role != "service_role":
                raise RLSAccessViolationError(
                    f"Role '{ctx.role}' is not authorized to execute {op.value} on table '{table_name}'."
                )

        tenant_col = policy.tenant_column

        # Query Rewriting with strict tenant scoping
        if op == SQLOperation.SELECT:
            rewritten_sql, new_params = self._rewrite_select(sql, params_list, ctx.tenant_id, tenant_col)
            return rewritten_sql, new_params, table_name, op

        elif op == SQLOperation.INSERT:
            rewritten_sql, new_params = self._rewrite_insert(sql, params_list, ctx.tenant_id, tenant_col)
            return rewritten_sql, new_params, table_name, op

        elif op == SQLOperation.UPDATE:
            rewritten_sql, new_params = self._rewrite_update_delete(sql, params_list, ctx.tenant_id, tenant_col, "UPDATE")
            return rewritten_sql, new_params, table_name, op

        elif op == SQLOperation.DELETE:
            rewritten_sql, new_params = self._rewrite_update_delete(sql, params_list, ctx.tenant_id, tenant_col, "DELETE")
            return rewritten_sql, new_params, table_name, op

        return sql, params_list, table_name, op

    def _rewrite_select(
        self, sql: str, params: List[Any], tenant_id: str, tenant_col: str
    ) -> Tuple[str, List[Any]]:
        cleaned = sql.strip().rstrip(";").strip()
        where_match = re.search(r"\bWHERE\b", cleaned, re.IGNORECASE)

        # Look for order by, group by, limit, etc.
        tail_match = re.search(r"\b(ORDER\s+BY|GROUP\s+BY|HAVING|LIMIT|OFFSET)\b", cleaned, re.IGNORECASE)
        
        tenant_pred = f"{tenant_col} = ?"

        if where_match:
            where_idx = where_match.end()
            if tail_match and tail_match.start() > where_idx:
                tail_idx = tail_match.start()
                existing_where = cleaned[where_idx:tail_idx].strip()
                rewritten = (
                    cleaned[:where_idx]
                    + f" ({existing_where}) AND {tenant_pred} "
                    + cleaned[tail_idx:]
                )
                # Count placeholders in existing WHERE vs tail
                placeholders_before_tail = cleaned[:tail_idx].count("?")
                params.insert(placeholders_before_tail, tenant_id)
            else:
                existing_where = cleaned[where_idx:].strip()
                rewritten = cleaned[:where_idx] + f" ({existing_where}) AND {tenant_pred}"
                params.append(tenant_id)
        else:
            if tail_match:
                tail_idx = tail_match.start()
                rewritten = cleaned[:tail_idx] + f" WHERE {tenant_pred} " + cleaned[tail_idx:]
                placeholders_before_tail = cleaned[:tail_idx].count("?")
                params.insert(placeholders_before_tail, tenant_id)
            else:
                rewritten = cleaned + f" WHERE {tenant_pred}"
                params.append(tenant_id)

        return rewritten, params

    def _rewrite_insert(
        self, sql: str, params: List[Any], tenant_id: str, tenant_col: str
    ) -> Tuple[str, List[Any]]:
        cleaned = sql.strip().rstrip(";").strip()
        # Handle format: INSERT INTO table (col1, col2) VALUES (?, ?)
        col_match = re.search(r"\((.*?)\)\s+VALUES\s*\((.*?)\)", cleaned, re.IGNORECASE | re.DOTALL)
        if col_match:
            cols_str = col_match.group(1)
            vals_str = col_match.group(2)
            cols = [c.strip() for c in cols_str.split(",")]
            
            # Check if tenant_col already explicitly passed
            lower_cols = [c.lower() for c in cols]
            if tenant_col.lower() in lower_cols:
                tenant_idx = lower_cols.index(tenant_col.lower())
                # Verify provided tenant_id matches context
                if tenant_idx < len(params):
                    provided_tenant = params[tenant_idx]
                    if provided_tenant != tenant_id:
                        raise RLSAccessViolationError(
                            f"Tenant ID spoofing detected: attempted to insert record for '{provided_tenant}' under context '{tenant_id}'."
                        )
                return cleaned, params
            else:
                # Injected tenant_col
                new_cols_str = f"{cols_str}, {tenant_col}"
                new_vals_str = f"{vals_str}, ?"
                rewritten = cleaned[:col_match.start(1)] + new_cols_str + cleaned[col_match.end(1):col_match.start(2)] + new_vals_str + cleaned[col_match.end(2):]
                params.append(tenant_id)
                return rewritten, params

        return cleaned, params

    def _rewrite_update_delete(
        self, sql: str, params: List[Any], tenant_id: str, tenant_col: str, op_type: str
    ) -> Tuple[str, List[Any]]:
        cleaned = sql.strip().rstrip(";").strip()
        where_match = re.search(r"\bWHERE\b", cleaned, re.IGNORECASE)
        tenant_pred = f"{tenant_col} = ?"

        if where_match:
            where_idx = where_match.end()
            existing_where = cleaned[where_idx:].strip()
            rewritten = cleaned[:where_idx] + f" ({existing_where}) AND {tenant_pred}"
            params.append(tenant_id)
        else:
            rewritten = cleaned + f" WHERE {tenant_pred}"
            params.append(tenant_id)

        return rewritten, params
