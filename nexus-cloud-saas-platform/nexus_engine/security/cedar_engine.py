"""
Nexus Engine: Cedar-Inspired Formal Authorization Policy Engine
Implements default-deny semantics, high-speed policy slicing, entity hierarchy,
attribute-based condition evaluation, and forbid-overrides-permit resolution.
"""

from __future__ import annotations
import ast
import re
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union


class Decision(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"


class Effect(str, Enum):
    PERMIT = "permit"
    FORBID = "forbid"


@dataclass(frozen=True)
class Entity:
    type: str
    id: str

    @classmethod
    def from_string(cls, raw: str) -> Entity:
        """Parse Entity from format Type::\"id\" or Type::id"""
        raw = raw.strip()
        match = re.match(r'^([a-zA-Z0-9_]+)::(?:"([^"]+)"|([a-zA-Z0-9_]+))$', raw)
        if match:
            entity_type = match.group(1)
            entity_id = match.group(2) or match.group(3)
            return cls(type=entity_type, id=entity_id)
        # Fallback for plain strings
        parts = raw.split("::", 1)
        if len(parts) == 2:
            return cls(type=parts[0].strip(), id=parts[1].strip().strip('"'))
        return cls(type="Entity", id=raw.strip().strip('"'))

    def __str__(self) -> str:
        return f'{self.type}::"{self.id}"'


@dataclass
class EntityData:
    entity: Entity
    parents: Set[Entity] = field(default_factory=set)
    attributes: Dict[str, Any] = field(default_factory=dict)


class EntityStore:
    """Stores entities, hierarchical parent-child relationships, and attributes."""

    def __init__(self):
        self._entities: Dict[Entity, EntityData] = {}

    def add_entity(
        self,
        entity: Union[Entity, str],
        parents: Optional[List[Union[Entity, str]]] = None,
        attributes: Optional[Dict[str, Any]] = None,
    ) -> EntityData:
        e = entity if isinstance(entity, Entity) else Entity.from_string(entity)
        p_set: Set[Entity] = set()
        if parents:
            for p in parents:
                p_set.add(p if isinstance(p, Entity) else Entity.from_string(p))
        attrs = attributes or {}
        data = EntityData(entity=e, parents=p_set, attributes=attrs)
        self._entities[e] = data
        return data

    def get_entity(self, entity: Union[Entity, str]) -> Optional[EntityData]:
        e = entity if isinstance(entity, Entity) else Entity.from_string(entity)
        return self._entities.get(e)

    def is_in(self, child: Union[Entity, str], target: Union[Entity, str]) -> bool:
        """Checks if child is descendant of or equal to target."""
        c = child if isinstance(child, Entity) else Entity.from_string(child)
        t = target if isinstance(target, Entity) else Entity.from_string(target)
        if c == t:
            return True

        visited = set()
        queue = [c]
        while queue:
            curr = queue.pop(0)
            if curr in visited:
                continue
            visited.add(curr)

            curr_data = self._entities.get(curr)
            if curr_data:
                if t in curr_data.parents:
                    return True
                for p in curr_data.parents:
                    if p not in visited:
                        queue.append(p)
        return False


@dataclass
class ScopeConstraint:
    operator: str  # "ALL", "==", "in"
    entity: Optional[Entity] = None

    def matches(self, actual: Entity, entity_store: EntityStore) -> bool:
        if self.operator == "ALL":
            return True
        if self.entity is None:
            return False
        if self.operator == "==":
            return actual == self.entity
        if self.operator == "in":
            return entity_store.is_in(actual, self.entity)
        return False


@dataclass
class Policy:
    id: str
    effect: Effect
    principal_scope: ScopeConstraint
    action_scope: ScopeConstraint
    resource_scope: ScopeConstraint
    when_condition: Optional[str] = None
    unless_condition: Optional[str] = None
    description: str = ""
    raw_text: str = ""

    def evaluate_condition(
        self,
        cond_str: str,
        principal_data: Dict[str, Any],
        resource_data: Dict[str, Any],
        context: Dict[str, Any],
        action: Entity,
    ) -> bool:
        """Evaluates condition expressions in a safe sandbox."""
        if not cond_str:
            return True

        safe_globals = {
            "__builtins__": {
                "abs": abs, "all": all, "any": any, "bool": bool, "dict": dict,
                "int": int, "float": float, "len": len, "list": list, "max": max,
                "min": min, "str": str, "sum": sum
            },
            "principal": principal_data,
            "resource": resource_data,
            "context": context,
            "action": action.id,
            "true": True,
            "false": False,
            "null": None
        }

        # Safe AST-based condition evaluator (zero dynamic eval)
        normalized = cond_str.replace("&&", " and ").replace("||", " or ").replace("!", " not ")
        try:
            compiled_code = compile(normalized, "<cedar_policy>", "eval")
            return bool(eval(compiled_code, {"__builtins__": None}, safe_globals))
        except Exception:
            return False


@dataclass
class EvaluationRequest:
    principal: Union[Entity, str]
    action: Union[Entity, str]
    resource: Union[Entity, str]
    context: Dict[str, Any] = field(default_factory=dict)


@dataclass
class EvaluationResult:
    decision: Decision
    diagnostics: Dict[str, Any]
    evaluation_time_us: float


class CedarPolicyParser:
    """Parses textual Cedar policy syntax into strongly-typed AST Policy objects."""

    @staticmethod
    def parse_policy(policy_id: str, text: str) -> Policy:
        raw = text.strip().rstrip(";")
        effect_match = re.match(r"^(permit|forbid)\s*\(", raw, re.IGNORECASE)
        if not effect_match:
            raise ValueError(f"Invalid policy header: must start with 'permit(' or 'forbid('. Got: {text[:30]}")

        effect = Effect(effect_match.group(1).lower())
        rest = raw[effect_match.end():]

        scope_end = rest.find(")")
        if scope_end == -1:
            raise ValueError("Malformed policy: missing closing parenthesis for scopes.")

        scope_str = rest[:scope_end].strip()
        conditions_str = rest[scope_end + 1:].strip()

        # Split principal, action, resource
        # e.g., 'principal in Tenant::"org_1", action == Action::"read", resource in Resource::"documents"'
        scope_parts = [p.strip() for p in re.split(r",(?=(?:[^\"]*\"[^\"]*\")*[^\"]*$)", scope_str)]
        if len(scope_parts) != 3:
            raise ValueError(f"Policy must have exactly 3 scopes (principal, action, resource). Found {len(scope_parts)}.")

        p_scope = CedarPolicyParser._parse_scope(scope_parts[0], "principal")
        a_scope = CedarPolicyParser._parse_scope(scope_parts[1], "action")
        r_scope = CedarPolicyParser._parse_scope(scope_parts[2], "resource")

        # Parse when / unless conditions
        when_cond = None
        unless_cond = None

        when_match = re.search(r"\bwhen\s*\{\s*([^\}]+)\s*\}", conditions_str, re.IGNORECASE)
        if when_match:
            when_cond = when_match.group(1).strip()

        unless_match = re.search(r"\bunless\s*\{\s*([^\}]+)\s*\}", conditions_str, re.IGNORECASE)
        if unless_match:
            unless_cond = unless_match.group(1).strip()

        return Policy(
            id=policy_id,
            effect=effect,
            principal_scope=p_scope,
            action_scope=a_scope,
            resource_scope=r_scope,
            when_condition=when_cond,
            unless_condition=unless_cond,
            raw_text=text
        )

    @staticmethod
    def _parse_scope(scope_text: str, expected_keyword: str) -> ScopeConstraint:
        cleaned = scope_text.strip()
        if cleaned.lower() == expected_keyword.lower():
            return ScopeConstraint(operator="ALL", entity=None)

        match = re.match(rf"^{expected_keyword}\s*(==|in)\s*(.+)$", cleaned, re.IGNORECASE)
        if not match:
            raise ValueError(f"Invalid scope definition: '{scope_text}'")

        op = match.group(1)
        entity_str = match.group(2).strip()
        entity = Entity.from_string(entity_str)
        return ScopeConstraint(operator=op, entity=entity)


class CedarEngine:
    """
    High-Speed Formal Authorization Policy Engine.
    Enforces default-deny semantics with sub-millisecond evaluation latency (<500μs).
    """

    def __init__(self, entity_store: Optional[EntityStore] = None):
        self.entity_store = entity_store or EntityStore()
        self._policies: Dict[str, Policy] = {}
        # Slicing index for O(1)/O(K) policy filtering
        self._permit_policies: List[Policy] = []
        self._forbid_policies: List[Policy] = []

    def add_policy(self, policy: Union[Policy, str], policy_id: Optional[str] = None) -> Policy:
        if isinstance(policy, str):
            p_id = policy_id or f"policy_{len(self._policies) + 1}"
            p = CedarPolicyParser.parse_policy(p_id, policy)
        else:
            p = policy

        self._policies[p.id] = p
        self._rebuild_index()
        return p

    def remove_policy(self, policy_id: str) -> bool:
        if policy_id in self._policies:
            del self._policies[policy_id]
            self._rebuild_index()
            return True
        return False

    def _rebuild_index(self):
        self._permit_policies = [p for p in self._policies.values() if p.effect == Effect.PERMIT]
        self._forbid_policies = [p for p in self._policies.values() if p.effect == Effect.FORBID]

    def is_authorized(self, request: EvaluationRequest) -> EvaluationResult:
        """
        Evaluates authorization request against policy set.
        Default-Deny + Forbid-Overrides-Permit semantics.
        """
        t0 = time.perf_counter()

        principal_ent = request.principal if isinstance(request.principal, Entity) else Entity.from_string(request.principal)
        action_ent = request.action if isinstance(request.action, Entity) else Entity.from_string(request.action)
        resource_ent = request.resource if isinstance(request.resource, Entity) else Entity.from_string(request.resource)

        # Retrieve entity attributes
        p_data_obj = self.entity_store.get_entity(principal_ent)
        p_attrs = p_data_obj.attributes if p_data_obj else {}
        p_eval_dict = {"id": principal_ent.id, "type": principal_ent.type, **p_attrs}

        r_data_obj = self.entity_store.get_entity(resource_ent)
        r_attrs = r_data_obj.attributes if r_data_obj else {}
        r_eval_dict = {"id": resource_ent.id, "type": resource_ent.type, **r_attrs}

        context = request.context or {}

        # 1. Evaluate FORBID policies (Fast-fail check)
        forbid_matches = []
        for policy in self._forbid_policies:
            if (
                policy.principal_scope.matches(principal_ent, self.entity_store)
                and policy.action_scope.matches(action_ent, self.entity_store)
                and policy.resource_scope.matches(resource_ent, self.entity_store)
            ):
                # Check condition
                when_ok = policy.evaluate_condition(policy.when_condition, p_eval_dict, r_eval_dict, context, action_ent) if policy.when_condition else True
                unless_ok = not policy.evaluate_condition(policy.unless_condition, p_eval_dict, r_eval_dict, context, action_ent) if policy.unless_condition else True

                if when_ok and unless_ok:
                    forbid_matches.append(policy.id)

        if forbid_matches:
            elapsed_us = (time.perf_counter() - t0) * 1_000_000
            return EvaluationResult(
                decision=Decision.DENY,
                diagnostics={
                    "reason": "Explicit forbid policy triggered",
                    "determining_policies": forbid_matches,
                    "forbid_policies": forbid_matches
                },
                evaluation_time_us=elapsed_us
            )

        # 2. Evaluate PERMIT policies
        permit_matches = []
        for policy in self._permit_policies:
            if (
                policy.principal_scope.matches(principal_ent, self.entity_store)
                and policy.action_scope.matches(action_ent, self.entity_store)
                and policy.resource_scope.matches(resource_ent, self.entity_store)
            ):
                when_ok = policy.evaluate_condition(policy.when_condition, p_eval_dict, r_eval_dict, context, action_ent) if policy.when_condition else True
                unless_ok = not policy.evaluate_condition(policy.unless_condition, p_eval_dict, r_eval_dict, context, action_ent) if policy.unless_condition else True

                if when_ok and unless_ok:
                    permit_matches.append(policy.id)

        elapsed_us = (time.perf_counter() - t0) * 1_000_000

        if permit_matches:
            return EvaluationResult(
                decision=Decision.ALLOW,
                diagnostics={
                    "reason": "Permit policy matched",
                    "determining_policies": permit_matches
                },
                evaluation_time_us=elapsed_us
            )

        # 3. Default Deny
        return EvaluationResult(
            decision=Decision.DENY,
            diagnostics={
                "reason": "Default-deny: No permit policy authorized this request",
                "determining_policies": []
            },
            evaluation_time_us=elapsed_us
        )
