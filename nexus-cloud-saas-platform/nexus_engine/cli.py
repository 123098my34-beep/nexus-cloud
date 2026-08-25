#!/usr/bin/env python3
"""
Nexus CLI: Unified Command Line Interface for Full-Stack Cloud Development
"""

import sys
import os
import json
import argparse
import time
from typing import Dict, Any, Optional

from nexus_engine.storage.branch_manager import BranchManager
from nexus_engine.storage.rls_engine import RLSEngine, SecurityContext
from nexus_engine.compute.runtime_manager import MicroRuntimeManager
from nexus_engine.compute.route_dispatcher import RouteDispatcher
from nexus_engine.auth_realtime.crypto_auth import CryptoAuth
from nexus_engine.auth_realtime.realtime_hub import RealtimeHub
from nexus_engine.core_platform.billing_ledger import TransparentBillingLedger
from nexus_engine.core_platform.migration_linter import MigrationSafetyLinter
from nexus_engine.core_platform.transactional_outbox import OutboxEngine


class NexusPlatformDaemon:
    """Unified local and cloud runtime coordinator for Nexus Engine."""

    def __init__(self, workspace_root: str = "/tmp/nexus_workspace"):
        self.workspace_root = workspace_root
        os.makedirs(self.workspace_root, exist_ok=True)
        
        # Initialize Subsystems
        self.branch_mgr = BranchManager(base_dir=os.path.join(self.workspace_root, "branches"))
        self.rls = RLSEngine()
        self.compute = MicroRuntimeManager()
        self.router = RouteDispatcher(self.compute)
        self.auth = CryptoAuth()
        self.realtime = RealtimeHub()
        self.ledger = TransparentBillingLedger()
        self.outbox = OutboxEngine(db_path=os.path.join(self.workspace_root, "outbox.db"))
        self.linter = MigrationSafetyLinter()

    def create_tenant_project(self, tenant_id: str, budget_micros: int = 100_000_000) -> Dict[str, Any]:
        """Initializes a new tenant project with main database branch, auth keys, and budget."""
        admin_ctx = SecurityContext(tenant_id=tenant_id, user_id="system_init", role="admin")
        
        # 1. Seed initial schema
        init_sql = """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id TEXT NOT NULL,
            email TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'member',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS documents (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            title TEXT NOT NULL,
            content TEXT,
            version_id INTEGER DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """
        meta = self.branch_mgr.create_tenant_database(tenant_id, initial_schema_sql=init_sql, sec_ctx=admin_ctx)
        
        # 2. Provision API Key & Root Admin
        api_key, key_hash = self.auth.create_api_key(tenant_id=tenant_id, name="Root Key", roles=["admin"])
        
        # 3. Initialize Billing Budget (Customer Obsession Hard Ceiling)
        self.ledger.setup_tenant(tenant_id=tenant_id, spend_ceiling_micros=budget_micros, initial_deposit_micros=20_000_000)
        
        return {
            "tenant_id": tenant_id,
            "branch": meta.branch_id,
            "api_key": api_key,
            "budget_limit_usd": budget_micros / 1_000_000,
            "status": "READY"
        }

    def fork_preview_environment(self, tenant_id: str, branch_name: str) -> Dict[str, Any]:
        """Forks an instant zero-copy preview branch in <30ms."""
        admin_ctx = SecurityContext(tenant_id=tenant_id, user_id="system_branch", role="admin")
        start_t = time.perf_counter()
        meta = self.branch_mgr.fork_branch(tenant_id, branch_id=branch_name, base_branch="main", sec_ctx=admin_ctx)
        duration_ms = (time.perf_counter() - start_t) * 1000
        
        return {
            "tenant_id": tenant_id,
            "branch": branch_name,
            "fork_latency_ms": round(duration_ms, 2),
            "status": "ACTIVE"
        }


def main():
    parser = argparse.ArgumentParser(description="Nexus: The Unified Customer-Obsessed Full-Stack Cloud")
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # init
    init_parser = subparsers.add_parser("init", help="Initialize a new tenant project")
    init_parser.add_argument("--tenant", required=True, help="Tenant identifier")
    init_parser.add_argument("--budget", type=int, default=50, help="Monthly budget limit in USD")

    # branch
    branch_parser = subparsers.add_parser("branch", help="Ephemeral database branching commands")
    branch_sub = branch_parser.add_subparsers(dest="branch_action", help="Branch action")
    
    fork_parser = branch_sub.add_parser("create", help="Create a new zero-copy branch")
    fork_parser.add_argument("--tenant", required=True)
    fork_parser.add_argument("--name", required=True)

    diff_parser = branch_sub.add_parser("diff", help="Diff schema between branches")
    diff_parser.add_argument("--tenant", required=True)
    diff_parser.add_argument("--source", required=True)
    diff_parser.add_argument("--target", default="main")

    # migrate
    mig_parser = subparsers.add_parser("migrate", help="Audit and run safe zero-downtime DDL")
    mig_parser.add_argument("--sql", required=True, help="SQL migration string or file path")

    args = parser.parse_args()

    daemon = NexusPlatformDaemon()

    if args.command == "init":
        res = daemon.create_tenant_project(args.tenant, budget_micros=args.budget * 1_000_000)
        print(json.dumps(res, indent=2))

    elif args.command == "branch" and args.branch_action == "create":
        res = daemon.fork_preview_environment(args.tenant, args.name)
        print(json.dumps(res, indent=2))

    elif args.command == "branch" and args.branch_action == "diff":
        diff = daemon.branch_mgr.diff_branches(args.tenant, args.source, args.target)
        print(json.dumps({
            "is_identical": diff.is_identical,
            "tables_added": diff.tables_added,
            "tables_dropped": diff.tables_dropped,
            "columns_added": diff.columns_added
        }, indent=2))

    elif args.command == "migrate":
        sql_content = args.sql
        if os.path.exists(args.sql):
            with open(args.sql, "r") as f:
                sql_content = f.read()
        report = daemon.linter.analyze_migration(sql_content)
        print(json.dumps({
            "is_safe": report.is_safe,
            "dangerous_violations_count": len(report.violations),
            "violations": [{"severity": v.severity.name, "rule": v.rule_id, "message": v.message} for v in report.violations],
            "actionable_remediation": report.remediation_sql
        }, indent=2))

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
