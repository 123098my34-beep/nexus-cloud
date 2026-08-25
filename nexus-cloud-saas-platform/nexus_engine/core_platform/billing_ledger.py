"""
Nexus Platform - Core Billing & Financial Ledger Subsystem
Customer-Obsessed, Zero-Float Double-Entry Financial Engine with Hard Budget Spend Ceilings.

Guarantees:
1. Strict integer arithmetic in micro-units (1 USD = 1,000,000 micros = 100 cents). No floating-point errors.
2. Invariant: Sum of Debits == Sum of Credits for every transaction.
3. Hard Spend Ceilings: Prevents surprise cloud bills with automatic 80% warnings and 100% hard blocking.
4. Real-time usage metering across compute (ms), storage (bytes), and bandwidth (bytes).
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Tuple, Set
import datetime
import uuid
import threading


class AccountType(Enum):
    ASSET = "ASSET"                     # e.g. Cash, Accounts Receivable
    LIABILITY = "LIABILITY"             # e.g. Customer Pre-paid Deposits
    EQUITY = "EQUITY"                   # e.g. Retained Earnings
    REVENUE = "REVENUE"                 # e.g. Compute Revenue, Storage Revenue, Bandwidth Revenue
    EXPENSE = "EXPENSE"                 # e.g. Tenant Usage Cost, Infrastructure Cost
    CUSTOMER_CREDIT = "CUSTOMER_CREDIT" # Promotional / Free credits allocated to tenant


class EntryType(Enum):
    DEBIT = "DEBIT"
    CREDIT = "CREDIT"


class MetricType(Enum):
    COMPUTE_MS = "COMPUTE_MS"           # Milliseconds of microVM / Isolate execution
    STORAGE_BYTE_HOURS = "STORAGE_BYTE_HOURS" # Byte-hours of managed Postgres storage
    BANDWIDTH_BYTES = "BANDWIDTH_BYTES" # Bytes transferred across edge network
    API_REQUESTS = "API_REQUESTS"       # Edge API invocations


class BudgetEnforcementMode(Enum):
    STRICT_BLOCK = "STRICT_BLOCK"       # Reject chargeable calls once 100% budget reached
    ALERT_ONLY = "ALERT_ONLY"           # Notify tenant but allow continued service


class SpendAlertLevel(Enum):
    NORMAL = "NORMAL"                   # < 80%
    WARNING_80 = "WARNING_80"           # 80% - 99.9%
    CRITICAL_100 = "CRITICAL_100"       # >= 100%


class LedgerError(Exception):
    """Base exception for ledger operations."""
    pass


class UnbalancedTransactionError(LedgerError):
    """Raised when sum(Debits) != sum(Credits)."""
    pass


class SpendCeilingExceededError(LedgerError):
    """Raised when tenant exceeds 100% of hard spend ceiling in STRICT_BLOCK mode."""
    pass


class AccountNotFoundError(LedgerError):
    """Raised when target account does not exist."""
    pass


@dataclass(frozen=True)
class Posting:
    """A single leg of a double-entry transaction."""
    account_id: str
    entry_type: EntryType
    amount_micros: int  # Must be positive integer

    def __post_init__(self):
        if not isinstance(self.amount_micros, int):
            raise TypeError(f"amount_micros must be an integer, got {type(self.amount_micros).__name__}")
        if self.amount_micros <= 0:
            raise ValueError(f"amount_micros must be strictly positive, got {self.amount_micros}")


@dataclass(frozen=True)
class Transaction:
    """An immutable atomic double-entry financial transaction."""
    tx_id: str
    timestamp: datetime.datetime
    description: str
    postings: List[Posting]
    metadata: Dict[str, str] = field(default_factory=dict)

    def total_debits(self) -> int:
        return sum(p.amount_micros for p in self.postings if p.entry_type == EntryType.DEBIT)

    def total_credits(self) -> int:
        return sum(p.amount_micros for p in self.postings if p.entry_type == EntryType.CREDIT)

    def is_balanced(self) -> bool:
        return self.total_debits() == self.total_credits()


@dataclass
class Account:
    """A financial account in the chart of accounts."""
    account_id: str
    account_type: AccountType
    name: str
    tenant_id: Optional[str] = None  # None for system accounts
    balance_micros: int = 0          # Debit balance - Credit balance for Assets/Expenses; reversed for Liabilities/Revenue/Equity

    def apply_posting(self, posting: Posting):
        # Assets and Expenses increase with Debits, decrease with Credits.
        # Liabilities, Equity, and Revenue increase with Credits, decrease with Debits.
        if self.account_type in (AccountType.ASSET, AccountType.EXPENSE):
            if posting.entry_type == EntryType.DEBIT:
                self.balance_micros += posting.amount_micros
            else:
                self.balance_micros -= posting.amount_micros
        else:
            if posting.entry_type == EntryType.CREDIT:
                self.balance_micros += posting.amount_micros
            else:
                self.balance_micros -= posting.amount_micros


@dataclass
class TenantBudget:
    """Hard spend budget settings for customer obsession."""
    tenant_id: str
    spend_ceiling_micros: int       # Hard budget cap in micro-units (e.g. 50_000_000 = $50.00)
    current_period_spend_micros: int = 0
    enforcement_mode: BudgetEnforcementMode = BudgetEnforcementMode.STRICT_BLOCK
    alert_level: SpendAlertLevel = SpendAlertLevel.NORMAL
    alerts_triggered: List[Tuple[datetime.datetime, SpendAlertLevel, int]] = field(default_factory=list)

    @property
    def percentage_used(self) -> float:
        if self.spend_ceiling_micros <= 0:
            return 100.0
        return (self.current_period_spend_micros / self.spend_ceiling_micros) * 100.0


@dataclass
class UnitRates:
    """Pricing rates in micro-units (1 USD = 1,000,000 micros)."""
    compute_per_ms_micros: int = 2          # $0.000002 per ms ($2.00 / 1M ms)
    storage_per_gb_hour_micros: int = 15    # ~$0.015 per GB-hour
    bandwidth_per_mb_micros: int = 50       # $0.05 per GB = $0.00005 per MB
    api_request_per_10k_micros: int = 20    # $0.00002 per 10k requests


class TransparentBillingLedger:
    """
    Thread-safe double-entry billing ledger and usage metering system.
    """

    def __init__(self, rates: Optional[UnitRates] = None):
        self._lock = threading.RLock()
        self.rates = rates or UnitRates()
        self.accounts: Dict[str, Account] = {}
        self.transactions: List[Transaction] = []
        self.budgets: Dict[str, TenantBudget] = {}
        self.usage_records: Dict[str, List[Dict]] = {}

        # Initialize System Accounts
        self._init_system_accounts()

    def _init_system_accounts(self):
        system_accounts = [
            ("sys:cash", AccountType.ASSET, "System Cash / Settlement Clearing"),
            ("sys:accounts_receivable", AccountType.ASSET, "System Accounts Receivable"),
            ("sys:rev_compute", AccountType.REVENUE, "Revenue - Compute Isolates"),
            ("sys:rev_storage", AccountType.REVENUE, "Revenue - Postgres Database Storage"),
            ("sys:rev_bandwidth", AccountType.REVENUE, "Revenue - Edge Bandwidth"),
            ("sys:rev_api", AccountType.REVENUE, "Revenue - API Invocations"),
            ("sys:promo_expense", AccountType.EXPENSE, "Marketing Promotional Credits Expense"),
        ]
        for acc_id, acc_type, name in system_accounts:
            self.accounts[acc_id] = Account(account_id=acc_id, account_type=acc_type, name=name)

    def setup_tenant(self, tenant_id: str, spend_ceiling_micros: int, initial_deposit_micros: int = 0, promo_credit_micros: int = 0):
        """Initializes tenant ledger accounts and budget ceiling."""
        with self._lock:
            # Create Tenant Accounts
            dep_acc_id = f"tenant:{tenant_id}:deposit"
            cred_acc_id = f"tenant:{tenant_id}:promo_credit"
            exp_acc_id = f"tenant:{tenant_id}:usage_expense"

            self.accounts[dep_acc_id] = Account(
                account_id=dep_acc_id,
                account_type=AccountType.LIABILITY,
                name=f"Tenant {tenant_id} Customer Prepaid Deposit",
                tenant_id=tenant_id
            )
            self.accounts[cred_acc_id] = Account(
                account_id=cred_acc_id,
                account_type=AccountType.CUSTOMER_CREDIT,
                name=f"Tenant {tenant_id} Promotional Credits",
                tenant_id=tenant_id
            )
            self.accounts[exp_acc_id] = Account(
                account_id=exp_acc_id,
                account_type=AccountType.EXPENSE,
                name=f"Tenant {tenant_id} Usage Expense",
                tenant_id=tenant_id
            )

            # Set Budget
            self.budgets[tenant_id] = TenantBudget(
                tenant_id=tenant_id,
                spend_ceiling_micros=spend_ceiling_micros
            )
            self.usage_records[tenant_id] = []

            # Handle Initial Deposit if provided
            if initial_deposit_micros > 0:
                self.record_deposit(tenant_id, initial_deposit_micros, "Initial prepaid deposit")

            # Handle Promo Credit if provided
            if promo_credit_micros > 0:
                self.grant_promotional_credit(tenant_id, promo_credit_micros, "Welcome promotional credits")

    def record_deposit(self, tenant_id: str, amount_micros: int, description: str = "Prepaid deposit") -> Transaction:
        """Records a customer prepaid deposit: Debit sys:cash, Credit tenant deposit liability."""
        with self._lock:
            dep_acc = f"tenant:{tenant_id}:deposit"
            if dep_acc not in self.accounts:
                raise AccountNotFoundError(f"Deposit account for tenant {tenant_id} not found")

            postings = [
                Posting(account_id="sys:cash", entry_type=EntryType.DEBIT, amount_micros=amount_micros),
                Posting(account_id=dep_acc, entry_type=EntryType.CREDIT, amount_micros=amount_micros),
            ]
            tx = Transaction(
                tx_id=str(uuid.uuid4()),
                timestamp=datetime.datetime.now(datetime.timezone.utc),
                description=description,
                postings=postings,
                metadata={"tenant_id": tenant_id, "type": "DEPOSIT"}
            )
            return self._commit_transaction(tx)

    def grant_promotional_credit(self, tenant_id: str, amount_micros: int, description: str = "Promotional grant") -> Transaction:
        """Records promotional credit: Debit sys:promo_expense, Credit tenant:promo_credit."""
        with self._lock:
            cred_acc = f"tenant:{tenant_id}:promo_credit"
            if cred_acc not in self.accounts:
                raise AccountNotFoundError(f"Credit account for tenant {tenant_id} not found")

            postings = [
                Posting(account_id="sys:promo_expense", entry_type=EntryType.DEBIT, amount_micros=amount_micros),
                Posting(account_id=cred_acc, entry_type=EntryType.CREDIT, amount_micros=amount_micros),
            ]
            tx = Transaction(
                tx_id=str(uuid.uuid4()),
                timestamp=datetime.datetime.now(datetime.timezone.utc),
                description=description,
                postings=postings,
                metadata={"tenant_id": tenant_id, "type": "PROMO_GRANT"}
            )
            return self._commit_transaction(tx)

    def calculate_cost_micros(self, metric_type: MetricType, quantity: int) -> int:
        """Calculates cost in integer micro-units without floats."""
        if quantity <= 0:
            return 0
        
        if metric_type == MetricType.COMPUTE_MS:
            return quantity * self.rates.compute_per_ms_micros
        elif metric_type == MetricType.STORAGE_BYTE_HOURS:
            # 1 GB-hour = 1,073,741,824 byte-hours
            gb_hours = quantity / (1024 * 1024 * 1024)
            # Integer arithmetic using integer division and ceiling
            bytes_in_gb = 1024 * 1024 * 1024
            return (quantity * self.rates.storage_per_gb_hour_micros + (bytes_in_gb - 1)) // bytes_in_gb
        elif metric_type == MetricType.BANDWIDTH_BYTES:
            bytes_in_mb = 1024 * 1024
            return (quantity * self.rates.bandwidth_per_mb_micros + (bytes_in_mb - 1)) // bytes_in_mb
        elif metric_type == MetricType.API_REQUESTS:
            return (quantity * self.rates.api_request_per_10k_micros + 9999) // 10000
        else:
            raise ValueError(f"Unknown metric type {metric_type}")

    def record_usage(
        self,
        tenant_id: str,
        metric_type: MetricType,
        quantity: int,
        metadata: Optional[Dict[str, str]] = None
    ) -> Transaction:
        """
        Meters usage in real-time, verifies hard budget spend ceilings, and records double-entry transaction.
        """
        with self._lock:
            cost_micros = self.calculate_cost_micros(metric_type, quantity)
            if cost_micros == 0:
                cost_micros = 1 # Minimum 1 micro for tracked events

            budget = self.budgets.get(tenant_id)
            if not budget:
                raise AccountNotFoundError(f"Budget profile for tenant {tenant_id} not found")

            # Check Hard Spend Ceiling
            projected_spend = budget.current_period_spend_micros + cost_micros
            spend_ratio = projected_spend / budget.spend_ceiling_micros if budget.spend_ceiling_micros > 0 else 1.0

            if spend_ratio >= 1.0:
                if budget.alert_level != SpendAlertLevel.CRITICAL_100:
                    budget.alert_level = SpendAlertLevel.CRITICAL_100
                    budget.alerts_triggered.append((datetime.datetime.now(datetime.timezone.utc), SpendAlertLevel.CRITICAL_100, projected_spend))
                
                if budget.enforcement_mode == BudgetEnforcementMode.STRICT_BLOCK:
                    raise SpendCeilingExceededError(
                        f"Tenant {tenant_id} exceeded 100% of spend ceiling "
                        f"(${budget.spend_ceiling_micros / 1_000_000:.2f}). Operation blocked for customer protection."
                    )
            elif spend_ratio >= 0.8:
                if budget.alert_level == SpendAlertLevel.NORMAL:
                    budget.alert_level = SpendAlertLevel.WARNING_80
                    budget.alerts_triggered.append((datetime.datetime.now(datetime.timezone.utc), SpendAlertLevel.WARNING_80, projected_spend))

            # Revenue account mapping
            rev_account_map = {
                MetricType.COMPUTE_MS: "sys:rev_compute",
                MetricType.STORAGE_BYTE_HOURS: "sys:rev_storage",
                MetricType.BANDWIDTH_BYTES: "sys:rev_bandwidth",
                MetricType.API_REQUESTS: "sys:rev_api",
            }
            rev_acc = rev_account_map[metric_type]
            exp_acc = f"tenant:{tenant_id}:usage_expense"

            # Check if tenant has promo credits or deposit to settle
            cred_acc = f"tenant:{tenant_id}:promo_credit"
            dep_acc = f"tenant:{tenant_id}:deposit"
            
            postings = []
            available_promo = self.accounts[cred_acc].balance_micros
            available_deposit = self.accounts[dep_acc].balance_micros

            if available_promo >= cost_micros:
                # Fully covered by promo credit: Debit promo_credit liability, Credit rev
                postings = [
                    Posting(account_id=cred_acc, entry_type=EntryType.DEBIT, amount_micros=cost_micros),
                    Posting(account_id=rev_acc, entry_type=EntryType.CREDIT, amount_micros=cost_micros),
                ]
            elif available_promo > 0:
                # Partially covered by promo, rest by deposit or A/R
                remainder = cost_micros - available_promo
                postings.append(Posting(account_id=cred_acc, entry_type=EntryType.DEBIT, amount_micros=available_promo))
                if available_deposit >= remainder:
                    postings.append(Posting(account_id=dep_acc, entry_type=EntryType.DEBIT, amount_micros=remainder))
                else:
                    from_dep = available_deposit
                    from_ar = remainder - from_dep
                    if from_dep > 0:
                        postings.append(Posting(account_id=dep_acc, entry_type=EntryType.DEBIT, amount_micros=from_dep))
                    postings.append(Posting(account_id="sys:accounts_receivable", entry_type=EntryType.DEBIT, amount_micros=from_ar))
                postings.append(Posting(account_id=rev_acc, entry_type=EntryType.CREDIT, amount_micros=cost_micros))
            elif available_deposit >= cost_micros:
                # Fully covered by prepaid deposit: Debit deposit liability, Credit rev
                postings = [
                    Posting(account_id=dep_acc, entry_type=EntryType.DEBIT, amount_micros=cost_micros),
                    Posting(account_id=rev_acc, entry_type=EntryType.CREDIT, amount_micros=cost_micros),
                ]
            else:
                # Covered partially by deposit and remainder by Accounts Receivable
                from_dep = available_deposit
                from_ar = cost_micros - from_dep
                if from_dep > 0:
                    postings.append(Posting(account_id=dep_acc, entry_type=EntryType.DEBIT, amount_micros=from_dep))
                postings.append(Posting(account_id="sys:accounts_receivable", entry_type=EntryType.DEBIT, amount_micros=from_ar))
                postings.append(Posting(account_id=rev_acc, entry_type=EntryType.CREDIT, amount_micros=cost_micros))

            tx = Transaction(
                tx_id=str(uuid.uuid4()),
                timestamp=datetime.datetime.now(datetime.timezone.utc),
                description=f"Usage: {quantity} {metric_type.value}",
                postings=postings,
                metadata={
                    "tenant_id": tenant_id,
                    "metric_type": metric_type.value,
                    "quantity": str(quantity),
                    "cost_micros": str(cost_micros),
                    **(metadata or {})
                }
            )

            committed_tx = self._commit_transaction(tx)
            budget.current_period_spend_micros += cost_micros
            self.usage_records[tenant_id].append({
                "tx_id": committed_tx.tx_id,
                "timestamp": committed_tx.timestamp.isoformat(),
                "metric_type": metric_type.value,
                "quantity": quantity,
                "cost_micros": cost_micros,
            })
            return committed_tx

    def _commit_transaction(self, tx: Transaction) -> Transaction:
        """Validates double-entry invariant and updates account balances atomically."""
        if not tx.is_balanced():
            raise UnbalancedTransactionError(
                f"Transaction {tx.tx_id} is unbalanced: "
                f"Total Debits = {tx.total_debits()} micros, Total Credits = {tx.total_credits()} micros"
            )

        for p in tx.postings:
            acc = self.accounts.get(p.account_id)
            if not acc:
                raise AccountNotFoundError(f"Account {p.account_id} not found in ledger")
            acc.apply_posting(p)

        self.transactions.append(tx)
        return tx

    def audit_global_balance(self) -> bool:
        """Audits the entire ledger to verify that sum(Debits) == sum(Credits)."""
        with self._lock:
            total_debits = sum(tx.total_debits() for tx in self.transactions)
            total_credits = sum(tx.total_credits() for tx in self.transactions)
            return total_debits == total_credits

    def get_tenant_financial_summary(self, tenant_id: str) -> Dict:
        """Returns customer-facing transparent financial breakdown."""
        with self._lock:
            budget = self.budgets.get(tenant_id)
            if not budget:
                raise AccountNotFoundError(f"Tenant {tenant_id} not found")

            dep_acc = self.accounts.get(f"tenant:{tenant_id}:deposit")
            cred_acc = self.accounts.get(f"tenant:{tenant_id}:promo_credit")

            return {
                "tenant_id": tenant_id,
                "spend_ceiling_usd": budget.spend_ceiling_micros / 1_000_000,
                "current_spend_usd": budget.current_period_spend_micros / 1_000_000,
                "spend_percentage": budget.percentage_used,
                "alert_level": budget.alert_level.value,
                "prepaid_deposit_balance_usd": (dep_acc.balance_micros if dep_acc else 0) / 1_000_000,
                "promotional_credit_balance_usd": (cred_acc.balance_micros if cred_acc else 0) / 1_000_000,
                "total_usage_events": len(self.usage_records.get(tenant_id, [])),
            }
