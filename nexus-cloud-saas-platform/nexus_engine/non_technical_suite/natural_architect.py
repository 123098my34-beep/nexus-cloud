"""
Nexus Engine: Natural Language Prompt-to-SaaS Architect
Translates English business ideas into relational multi-tenant schemas,
AWS Cedar formal security policies, event-driven outbox triggers, and TypeScript models.
"""

from __future__ import annotations
import re
import json
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Any, Set, Tuple


@dataclass
class ColumnSpec:
    name: str
    data_type: str  # 'TEXT', 'INTEGER', 'NUMERIC', 'BOOLEAN', 'TIMESTAMP', 'JSON'
    is_primary_key: bool = False
    is_nullable: bool = True
    default_value: Optional[str] = None
    is_foreign_key: bool = False
    references_table: Optional[str] = None
    references_column: Optional[str] = None


@dataclass
class TableSpec:
    name: str
    description: str
    columns: List[ColumnSpec]
    indexes: List[str] = field(default_factory=list)

    @property
    def primary_key_column(self) -> Optional[str]:
        for col in self.columns:
            if col.is_primary_key:
                return col.name
        return None

    @property
    def foreign_keys(self) -> List[Tuple[str, str, str]]:
        """Returns list of (column_name, target_table, target_column)."""
        fks = []
        for col in self.columns:
            if col.is_foreign_key and col.references_table and col.references_column:
                fks.append((col.name, col.references_table, col.references_column))
        return fks


@dataclass
class RoleSpec:
    name: str
    description: str
    allowed_actions: List[str]
    accessible_resources: List[str]
    is_admin: bool = False


@dataclass
class EventTriggerSpec:
    name: str
    source_table: str
    trigger_action: str  # 'INSERT', 'UPDATE', 'DELETE'
    event_type: str
    description: str
    payload_fields: List[str]


@dataclass
class SaaSArchitectureSpec:
    project_name: str
    business_summary: str
    tenant_id: str
    tables: List[TableSpec]
    roles: List[RoleSpec]
    cedar_policies: List[str]
    event_triggers: List[EventTriggerSpec]
    sql_ddl: str
    typescript_interfaces: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "project_name": self.project_name,
            "business_summary": self.business_summary,
            "tenant_id": self.tenant_id,
            "tables_count": len(self.tables),
            "tables": [
                {
                    "name": t.name,
                    "description": t.description,
                    "columns": [
                        {
                            "name": c.name,
                            "type": c.data_type,
                            "primary_key": c.is_primary_key,
                            "nullable": c.is_nullable,
                            "foreign_key": f"{c.references_table}.{c.references_column}" if c.is_foreign_key else None
                        } for c in t.columns
                    ],
                    "indexes": t.indexes
                } for t in self.tables
            ],
            "roles": [{"name": r.name, "description": r.description, "is_admin": r.is_admin} for r in self.roles],
            "cedar_policies": self.cedar_policies,
            "event_triggers": [
                {
                    "name": e.name,
                    "table": e.source_table,
                    "action": e.trigger_action,
                    "event_type": e.event_type,
                    "description": e.description
                } for e in self.event_triggers
            ],
            "sql_ddl": self.sql_ddl,
            "typescript_interfaces": self.typescript_interfaces
        }


class NaturalArchitect:
    """
    Synthesizes complete, production-grade SaaS architectures directly
    from natural language English business descriptions.
    """

    # Domain vocabulary patterns
    COMMON_ENTITIES = {
        "user": ["users", "accounts", "profiles", "members", "staff", "dentists", "doctors", "patients", "clients", "customers", "agents"],
        "clinic": ["clinics", "organizations", "branches", "practices", "offices", "hospitals"],
        "appointment": ["appointments", "bookings", "sessions", "visits", "slots", "reservations"],
        "record": ["records", "dental_records", "medical_histories", "notes", "treatments", "charts", "examinations"],
        "invoice": ["invoices", "bills", "payments", "transactions", "receipts", "charges"],
        "product": ["products", "items", "inventory", "supplies", "services", "catalog"],
        "order": ["orders", "purchases", "subscriptions", "contracts"],
        "task": ["tasks", "projects", "todos", "tickets", "issues", "milestones"],
        "message": ["messages", "notifications", "reminders", "emails", "alerts"]
    }

    def __init__(self):
        pass

    def synthesize_from_prompt(self, prompt: str, tenant_id: str = "tenant_default") -> SaaSArchitectureSpec:
        """
        Main entrypoint: parses natural language prompt and synthesizes a full SaaS architecture.
        """
        clean_prompt = prompt.strip()
        project_name = self._extract_project_name(clean_prompt)
        
        # 1. Extract and infer Entities & Tables
        tables = self._infer_tables(clean_prompt, tenant_id)
        
        # 2. Extract and infer User Roles
        roles = self._infer_roles(clean_prompt)
        
        # 3. Synthesize AWS Cedar-inspired Security Policies
        cedar_policies = self._synthesize_cedar_policies(tables, roles, tenant_id)
        
        # 4. Synthesize Event-Driven Business Triggers
        event_triggers = self._synthesize_event_triggers(tables)
        
        # 5. Generate Executable SQL DDL
        sql_ddl = self._generate_sql_ddl(tables)
        
        # 6. Generate TypeScript Interfaces
        typescript_models = self._generate_typescript_models(tables)

        return SaaSArchitectureSpec(
            project_name=project_name,
            business_summary=clean_prompt,
            tenant_id=tenant_id,
            tables=tables,
            roles=roles,
            cedar_policies=cedar_policies,
            event_triggers=event_triggers,
            sql_ddl=sql_ddl,
            typescript_interfaces=typescript_models
        )

    def _extract_project_name(self, prompt: str) -> str:
        # Check for explicit name patterns e.g., "A multi-clinic dental management SaaS"
        words = re.findall(r"\b[a-zA-Z]+\b", prompt)
        keywords = [w for w in words if w.lower() not in {"a", "an", "the", "with", "and", "for", "in", "of", "to", "is"}]
        if len(keywords) >= 2:
            return "-".join(k.lower() for k in keywords[:3])
        return "nexus-generated-saas"

    def _infer_tables(self, prompt: str, tenant_id: str) -> List[TableSpec]:
        """Infers tables and normalized columns from prompt description."""
        prompt_lower = prompt.lower()
        detected_tables: Dict[str, TableSpec] = {}

        # 1. Base Users Table (Always present in multi-tenant SaaS)
        detected_tables["users"] = TableSpec(
            name="users",
            description="System users, team members, and authentication profiles.",
            columns=[
                ColumnSpec("id", "TEXT", is_primary_key=True, is_nullable=False),
                ColumnSpec("tenant_id", "TEXT", is_nullable=False, default_value=f"'{tenant_id}'"),
                ColumnSpec("email", "TEXT", is_nullable=False),
                ColumnSpec("full_name", "TEXT", is_nullable=False),
                ColumnSpec("role", "TEXT", is_nullable=False, default_value="'member'"),
                ColumnSpec("is_active", "BOOLEAN", is_nullable=False, default_value="1"),
                ColumnSpec("created_at", "TIMESTAMP", is_nullable=False, default_value="CURRENT_TIMESTAMP"),
                ColumnSpec("updated_at", "TIMESTAMP", is_nullable=False, default_value="CURRENT_TIMESTAMP"),
                ColumnSpec("version_id", "INTEGER", is_nullable=False, default_value="1")
            ],
            indexes=["idx_users_tenant_email", "idx_users_tenant_role"]
        )

        # 2. Dental / Clinic Domain Detection
        if any(w in prompt_lower for w in ["clinic", "dental", "dentist", "doctor", "patient", "medical"]):
            detected_tables["clinics"] = TableSpec(
                name="clinics",
                description="Clinic branches, practice locations, and facility metadata.",
                columns=[
                    ColumnSpec("id", "TEXT", is_primary_key=True, is_nullable=False),
                    ColumnSpec("tenant_id", "TEXT", is_nullable=False),
                    ColumnSpec("name", "TEXT", is_nullable=False),
                    ColumnSpec("address", "TEXT", is_nullable=True),
                    ColumnSpec("phone_number", "TEXT", is_nullable=True),
                    ColumnSpec("created_at", "TIMESTAMP", is_nullable=False, default_value="CURRENT_TIMESTAMP"),
                    ColumnSpec("version_id", "INTEGER", is_nullable=False, default_value="1")
                ],
                indexes=["idx_clinics_tenant"]
            )

            detected_tables["patients"] = TableSpec(
                name="patients",
                description="Patient profiles, medical histories, and contact information.",
                columns=[
                    ColumnSpec("id", "TEXT", is_primary_key=True, is_nullable=False),
                    ColumnSpec("tenant_id", "TEXT", is_nullable=False),
                    ColumnSpec("clinic_id", "TEXT", is_nullable=False, is_foreign_key=True, references_table="clinics", references_column="id"),
                    ColumnSpec("first_name", "TEXT", is_nullable=False),
                    ColumnSpec("last_name", "TEXT", is_nullable=False),
                    ColumnSpec("email", "TEXT", is_nullable=True),
                    ColumnSpec("phone", "TEXT", is_nullable=False),
                    ColumnSpec("emergency_contact", "TEXT", is_nullable=True),
                    ColumnSpec("created_at", "TIMESTAMP", is_nullable=False, default_value="CURRENT_TIMESTAMP"),
                    ColumnSpec("version_id", "INTEGER", is_nullable=False, default_value="1")
                ],
                indexes=["idx_patients_tenant_clinic", "idx_patients_phone"]
            )

            detected_tables["appointments"] = TableSpec(
                name="appointments",
                description="Scheduled visits, patient bookings, and calendar appointments.",
                columns=[
                    ColumnSpec("id", "TEXT", is_primary_key=True, is_nullable=False),
                    ColumnSpec("tenant_id", "TEXT", is_nullable=False),
                    ColumnSpec("clinic_id", "TEXT", is_nullable=False, is_foreign_key=True, references_table="clinics", references_column="id"),
                    ColumnSpec("patient_id", "TEXT", is_nullable=False, is_foreign_key=True, references_table="patients", references_column="id"),
                    ColumnSpec("dentist_id", "TEXT", is_nullable=False, is_foreign_key=True, references_table="users", references_column="id"),
                    ColumnSpec("scheduled_start", "TIMESTAMP", is_nullable=False),
                    ColumnSpec("scheduled_end", "TIMESTAMP", is_nullable=False),
                    ColumnSpec("status", "TEXT", is_nullable=False, default_value="'SCHEDULED'"),
                    ColumnSpec("notes", "TEXT", is_nullable=True),
                    ColumnSpec("created_at", "TIMESTAMP", is_nullable=False, default_value="CURRENT_TIMESTAMP"),
                    ColumnSpec("version_id", "INTEGER", is_nullable=False, default_value="1")
                ],
                indexes=["idx_appointments_tenant_patient", "idx_appointments_tenant_dentist", "idx_appointments_start"]
            )

            detected_tables["dental_records"] = TableSpec(
                name="dental_records",
                description="Clinical examination charts, procedure history, and treatment notes.",
                columns=[
                    ColumnSpec("id", "TEXT", is_primary_key=True, is_nullable=False),
                    ColumnSpec("tenant_id", "TEXT", is_nullable=False),
                    ColumnSpec("patient_id", "TEXT", is_nullable=False, is_foreign_key=True, references_table="patients", references_column="id"),
                    ColumnSpec("appointment_id", "TEXT", is_nullable=True, is_foreign_key=True, references_table="appointments", references_column="id"),
                    ColumnSpec("author_dentist_id", "TEXT", is_nullable=False, is_foreign_key=True, references_table="users", references_column="id"),
                    ColumnSpec("diagnosis", "TEXT", is_nullable=False),
                    ColumnSpec("treatment_plan", "TEXT", is_nullable=True),
                    ColumnSpec("procedure_codes", "TEXT", is_nullable=True),
                    ColumnSpec("created_at", "TIMESTAMP", is_nullable=False, default_value="CURRENT_TIMESTAMP"),
                    ColumnSpec("version_id", "INTEGER", is_nullable=False, default_value="1")
                ],
                indexes=["idx_records_tenant_patient", "idx_records_tenant_appt"]
            )

        # 3. Invoice / Financial Billing Detection
        if any(w in prompt_lower for w in ["invoice", "invoices", "billing", "bill", "payment", "fee", "charge", "dental"]):
            detected_tables["invoices"] = TableSpec(
                name="invoices",
                description="Billing statements, treatment charges, and payment tracking.",
                columns=[
                    ColumnSpec("id", "TEXT", is_primary_key=True, is_nullable=False),
                    ColumnSpec("tenant_id", "TEXT", is_nullable=False),
                    ColumnSpec("customer_id", "TEXT", is_nullable=False),
                    ColumnSpec("amount_micros", "INTEGER", is_nullable=False, default_value="0"),
                    ColumnSpec("currency", "TEXT", is_nullable=False, default_value="'USD'"),
                    ColumnSpec("status", "TEXT", is_nullable=False, default_value="'DRAFT'"),
                    ColumnSpec("due_date", "TIMESTAMP", is_nullable=True),
                    ColumnSpec("paid_at", "TIMESTAMP", is_nullable=True),
                    ColumnSpec("created_at", "TIMESTAMP", is_nullable=False, default_value="CURRENT_TIMESTAMP"),
                    ColumnSpec("version_id", "INTEGER", is_nullable=False, default_value="1")
                ],
                indexes=["idx_invoices_tenant_customer", "idx_invoices_status"]
            )

        # 4. Generic Project / Task / CRM fallback if no specialized domain matched
        if len(detected_tables) == 1:  # Only users
            detected_tables["items"] = TableSpec(
                name="items",
                description="Primary business resource records.",
                columns=[
                    ColumnSpec("id", "TEXT", is_primary_key=True, is_nullable=False),
                    ColumnSpec("tenant_id", "TEXT", is_nullable=False),
                    ColumnSpec("user_id", "TEXT", is_nullable=False, is_foreign_key=True, references_table="users", references_column="id"),
                    ColumnSpec("title", "TEXT", is_nullable=False),
                    ColumnSpec("description", "TEXT", is_nullable=True),
                    ColumnSpec("status", "TEXT", is_nullable=False, default_value="'ACTIVE'"),
                    ColumnSpec("created_at", "TIMESTAMP", is_nullable=False, default_value="CURRENT_TIMESTAMP"),
                    ColumnSpec("version_id", "INTEGER", is_nullable=False, default_value="1")
                ],
                indexes=["idx_items_tenant_user"]
            )

        return list(detected_tables.values())

    def _infer_roles(self, prompt: str) -> List[RoleSpec]:
        """Infers system user roles from prompt keywords."""
        prompt_lower = prompt.lower()
        roles: List[RoleSpec] = [
            RoleSpec("admin", "Full administrative permissions across all tenant resources.", allowed_actions=["*"], accessible_resources=["*"], is_admin=True)
        ]

        if "dentist" in prompt_lower or "doctor" in prompt_lower:
            roles.append(RoleSpec(
                name="dentist",
                description="Licensed dental practitioners managing appointments and patient records.",
                allowed_actions=["read", "write", "update"],
                accessible_resources=["appointments", "patients", "dental_records", "invoices"]
            ))

        if "assistant" in prompt_lower or "receptionist" in prompt_lower or "staff" in prompt_lower:
            roles.append(RoleSpec(
                name="assistant",
                description="Clinical assistants and receptionists managing schedules and patient intake.",
                allowed_actions=["read", "write", "update"],
                accessible_resources=["appointments", "patients", "invoices"]
            ))

        if "patient" in prompt_lower or "customer" in prompt_lower or "client" in prompt_lower:
            roles.append(RoleSpec(
                name="patient",
                description="End-user patients viewing their personal appointments and invoices.",
                allowed_actions=["read"],
                accessible_resources=["appointments", "invoices"]
            ))

        if len(roles) == 1:
            roles.append(RoleSpec("member", "Standard team member with read and write access.", allowed_actions=["read", "write"], accessible_resources=["*"]))
            roles.append(RoleSpec("viewer", "Read-only access for auditing.", allowed_actions=["read"], accessible_resources=["*"]))

        return roles

    def _synthesize_cedar_policies(self, tables: List[TableSpec], roles: List[RoleSpec], tenant_id: str) -> List[str]:
        """Synthesizes AWS Cedar-inspired formal security policies enforcing default-deny and role permissions."""
        policies: List[str] = []

        # 1. Universal Admin Full Access Permit
        policies.append(f"""// 1. Admin Full Tenant Management Policy
permit(
    principal in Tenant::"{tenant_id}",
    action,
    resource
)
when {{
    principal["role"] == "admin"
}};""")

        # 2. Per-Role Granular Policies
        for role in roles:
            if role.is_admin:
                continue

            for res in role.accessible_resources:
                target_resource = f'Resource::"{res}"' if res != "*" else "resource"
                actions_str = ", ".join(f'Action::"{a}"' for a in role.allowed_actions)
                action_clause = f"action in [{actions_str}]" if len(role.allowed_actions) > 1 else f'action == Action::"{role.allowed_actions[0]}"'

                policies.append(f"""// {role.name.capitalize()} Policy for {res}
permit(
    principal in Tenant::"{tenant_id}",
    {action_clause},
    resource in {target_resource}
)
when {{
    principal["role"] == "{role.name}"
}};""")

        # 3. Universal Safety Forbid on Hard Table Drop
        policies.append(f"""// Safety Invariant: Forbid destructive table drops for non-superadmins
forbid(
    principal,
    action in [Action::"drop_table", Action::"purge_tenant_database"],
    resource
)
unless {{
    principal["role"] == "admin" && principal["mfa_enabled"] == True
}};""")

        return policies

    def _synthesize_event_triggers(self, tables: List[TableSpec]) -> List[EventTriggerSpec]:
        """Synthesizes transactional outbox business events."""
        triggers: List[EventTriggerSpec] = []
        table_names = {t.name for t in tables}

        if "appointments" in table_names:
            triggers.append(EventTriggerSpec(
                name="on_appointment_booked",
                source_table="appointments",
                trigger_action="INSERT",
                event_type="appointment.booked",
                description="Triggers automated SMS/email reminder scheduling when a new appointment is booked.",
                payload_fields=["id", "patient_id", "dentist_id", "scheduled_start", "clinic_id"]
            ))
            triggers.append(EventTriggerSpec(
                name="on_appointment_cancelled",
                source_table="appointments",
                trigger_action="UPDATE",
                event_type="appointment.cancelled",
                description="Emits cancellation event and frees practitioner schedule slot.",
                payload_fields=["id", "patient_id", "status"]
            ))

        if "invoices" in table_names:
            triggers.append(EventTriggerSpec(
                name="on_invoice_paid",
                source_table="invoices",
                trigger_action="UPDATE",
                event_type="invoice.paid",
                description="Generates payment receipt and updates customer account balance in billing ledger.",
                payload_fields=["id", "customer_id", "amount_micros", "currency", "paid_at"]
            ))

        if "dental_records" in table_names:
            triggers.append(EventTriggerSpec(
                name="on_treatment_recorded",
                source_table="dental_records",
                trigger_action="INSERT",
                event_type="clinical.treatment_recorded",
                description="Logs clinical diagnosis to medical audit trail and suggests billing code invoice items.",
                payload_fields=["id", "patient_id", "author_dentist_id", "procedure_codes"]
            ))

        if not triggers and "items" in table_names:
            triggers.append(EventTriggerSpec(
                name="on_item_created",
                source_table="items",
                trigger_action="INSERT",
                event_type="item.created",
                description="Broadcasts real-time state mutation to subscribed client channels.",
                payload_fields=["id", "user_id", "title", "status"]
            ))

        return triggers

    def _generate_sql_ddl(self, tables: List[TableSpec]) -> str:
        """Generates clean, safe, indexed SQL DDL statements."""
        sql_parts: List[str] = ["-- ========================================================",
                                "-- Auto-Generated Multi-Tenant Schema DDL (Nexus Cloud)",
                                "-- ========================================================\n"]

        for tbl in tables:
            col_defs = []
            for c in tbl.columns:
                pk_str = " PRIMARY KEY" if c.is_primary_key else ""
                null_str = " NOT NULL" if not c.is_nullable else ""
                def_str = f" DEFAULT {c.default_value}" if c.default_value is not None else ""
                fk_str = f" REFERENCES {c.references_table}({c.references_column})" if c.is_foreign_key else ""
                col_defs.append(f"    {c.name} {c.data_type}{pk_str}{null_str}{def_str}{fk_str}")

            create_sql = f"CREATE TABLE IF NOT EXISTS {tbl.name} (\n" + ",\n".join(col_defs) + "\n);"
            sql_parts.append(create_sql)

            # Indexes for performance and BOLA prevention
            for idx in tbl.indexes:
                # Infer columns from index name or create on foreign keys
                cols_to_index = ["tenant_id"]
                for c in tbl.columns:
                    if c.is_foreign_key:
                        cols_to_index.append(c.name)
                
                idx_sql = f"CREATE INDEX IF NOT EXISTS {idx} ON {tbl.name} ({', '.join(cols_to_index[:2])});"
                sql_parts.append(idx_sql)

            sql_parts.append("")

        return "\n".join(sql_parts)

    def _generate_typescript_models(self, tables: List[TableSpec]) -> str:
        """Generates TypeScript models and database entity interfaces."""
        type_mapping = {
            "TEXT": "string",
            "INTEGER": "number",
            "NUMERIC": "number",
            "BOOLEAN": "boolean",
            "TIMESTAMP": "string",
            "JSON": "Record<string, any>"
        }

        ts_parts = [
            "/**",
            " * Auto-Generated TypeScript Data Contracts (Nexus Cloud SDK)",
            " */\n"
        ]

        for tbl in tables:
            interface_name = "".join(part.capitalize() for part in tbl.name.split("_")).rstrip("s")
            ts_parts.append(f"export interface {interface_name} {{")
            for c in tbl.columns:
                ts_type = type_mapping.get(c.data_type, "string")
                optional_marker = "?" if c.is_nullable and not c.is_primary_key else ""
                ts_parts.append(f"  {c.name}{optional_marker}: {ts_type};")
            ts_parts.append("}\n")

            ts_parts.append(f"export type New{interface_name} = Omit<{interface_name}, 'id' | 'created_at' | 'updated_at' | 'version_id'>;\n")
            ts_parts.append(f"export type Update{interface_name} = Partial<New{interface_name}>;\n")

        return "\n".join(ts_parts)
