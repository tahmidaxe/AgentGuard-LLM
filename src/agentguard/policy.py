"""Strict operator policy loading and static graph compilation."""

from __future__ import annotations

import math
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Mapping

import yaml

from .domain import (
    CHANNEL_KINDS, Action, Edge, Invalid, Node, NodeKind, Rates, canonical, digest,
    identifier, probability,
)


class UniqueLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        mapping = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in mapping:
                raise Invalid("mapping keys must be unique strings")
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping

    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise Invalid("YAML aliases are disabled in policies")
        return super().compose_node(parent, index)


def object_fields(value, required: set, optional: set, name: str) -> dict:
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        raise Invalid(f"{name} must be an object")
    missing = required - value.keys()
    extra = value.keys() - required - optional
    if missing or extra:
        raise Invalid(f"{name}: missing={sorted(missing)}, unknown={sorted(extra)}")
    return value


def sequence(value, field: str) -> list:
    if not isinstance(value, list):
        raise Invalid(f"{field} must be a list")
    return value


def identifiers(value, field: str) -> tuple[str, ...]:
    names = tuple(identifier(item, field) for item in sequence(value, field))
    if len(set(names)) != len(names):
        raise Invalid(f"duplicate {field}")
    return names


def number(value, field: str, *, positive=False) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise Invalid(f"{field} must be numeric")
    try:
        value = float(value)
    except OverflowError as exc:
        raise Invalid(f"{field} must be finite") from exc
    if not math.isfinite(value) or value < 0 or (positive and value == 0):
        raise Invalid(f"invalid {field}")
    return value


def boolean(value, field: str) -> bool:
    if type(value) is not bool:
        raise Invalid(f"{field} must be true or false")
    return value


def bounded_int(value, field: str, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise Invalid(f"{field} must be an integer in [{low}, {high}]")
    return value


@dataclass(frozen=True)
class Rule:
    codec: str
    operations: Mapping[str, frozenset[str]]
    max_sensitivity: int
    on_sensitive: Action
    on_taint: Action
    redact_fields: tuple[str, ...]
    redact_to: int | None
    reviewer: str | None
    review_grants: frozenset[str]
    review_to: int | None
    always_review: bool
    checkpoint: bool
    memory_operations: Mapping[str, str]


@dataclass(frozen=True)
class FlowBound:
    name: str
    edges: tuple[str, ...]
    latency_ms: float


@dataclass(frozen=True)
class DetectorSettings:
    fast: Rates
    judge: Rates
    threshold: float
    band_low: float
    band_high: float
    max_text_chars: int


@dataclass(frozen=True)
class Policy:
    nodes: Mapping[str, Node]
    edges: Mapping[str, Edge]
    rules: Mapping[str, Rule]
    levels: tuple[str, ...]
    seed_weights: Mapping[str, float]
    flows: tuple[FlowBound, ...]
    budget: float
    freeze_after: int
    max_message_bytes: int
    max_messages_per_flow: int
    max_pending_reviews: int
    detector: DetectorSettings
    fingerprint: str
    managed_memories: frozenset[str] = frozenset()

    @property
    def mandatory(self) -> frozenset[str]:
        return frozenset(edge.name for edge in self.edges.values() if edge.mandatory)

    @property
    def identities(self) -> dict[str, str]:
        return {node.identity: node.name for node in self.nodes.values()}


def load_policy(path: str | Path) -> Policy:
    try:
        source = Path(path).read_bytes()
        if len(source) > 4_000_000:
            raise Invalid("policy exceeds size limit")
        return compile_policy(yaml.load(source, Loader=UniqueLoader))
    except (yaml.YAMLError, RecursionError) as exc:
        raise Invalid("policy contains malformed or deeply nested YAML") from exc


def compile_policy(data: dict) -> Policy:
    root = object_fields(data, {
        "version", "sensitivity", "capabilities", "nodes", "edges", "seeds", "budget", "detector",
    }, {"flows", "limits"}, "policy")
    if type(root["version"]) is not int or root["version"] != 1:
        raise Invalid("unsupported policy version")
    levels = identifiers(root["sensitivity"], "sensitivity level")
    if not levels:
        raise Invalid("at least one sensitivity level is required")
    capabilities = frozenset(identifiers(root["capabilities"], "capability"))

    def sensitivity(value) -> int:
        if value not in levels:
            raise Invalid(f"unknown sensitivity level {value!r}")
        return levels.index(value)

    def grants(value) -> frozenset[str]:
        selected = frozenset(identifiers(value, "capability grant"))
        if not selected <= capabilities:
            raise Invalid(f"unknown capability grants: {sorted(selected - capabilities)}")
        return selected

    nodes = {}
    seen_identities = set()
    for node_id, spec in object_fields(root["nodes"], set(), _keys(root["nodes"]), "nodes").items():
        identifier(node_id, "node name")
        spec = object_fields(spec, {"type", "identity"}, {
            "grants", "sensitivity", "clearance", "prior", "origin", "sink_weight",
        }, f"node {node_id}")
        try:
            kind = NodeKind(spec["type"])
        except ValueError as exc:
            raise Invalid(f"unknown type on node {node_id}") from exc
        identity = spec["identity"]
        if (not isinstance(identity, str) or not identity.startswith("spiffe://")
                or len(identity) > 255 or not identity.isascii()
                or any(character.isspace() for character in identity)
                or identity in seen_identities):
            raise Invalid(f"invalid or duplicate URI identity on node {node_id}")
        seen_identities.add(identity)
        can_start = kind in {NodeKind.INGRESS, NodeKind.HUMAN}
        origin = boolean(spec.get("origin", can_start), f"{node_id}.origin")
        assigned = grants(spec.get("grants", []))
        if (origin and not can_start) or (kind is NodeKind.INGRESS and assigned):
            raise Invalid(f"invalid origin privileges on node {node_id}")
        source_level = sensitivity(spec.get("sensitivity", levels[0]))
        clearance = sensitivity(spec["clearance"]) if "clearance" in spec else source_level
        nodes[node_id] = Node(
            node_id, kind, identity, assigned,
            source_level,
            probability(spec.get("prior", 0.01), f"{node_id}.prior"), origin,
            number(spec.get("sink_weight", 0), f"{node_id}.sink_weight"),
            clearance,
        )
    if not nodes:
        raise Invalid("policy must define nodes")
    number(sum(node.sink_weight for node in nodes.values()), "total sink weight")

    edges, rules = {}, {}
    for edge_id, spec in object_fields(root["edges"], set(), _keys(root["edges"]), "edges").items():
        identifier(edge_id, "edge name")
        spec = object_fields(spec, {
            "source", "target", "p", "q", "cost", "latency_ms", "codec", "operations",
        }, {
            "mandatory", "max_sensitivity", "on_sensitive", "redact_fields", "redact_to",
            "reviewer", "review_grants", "review_to", "always_review", "checkpoint",
            "on_taint", "memory_operations",
        }, f"edge {edge_id}")
        source = nodes.get(identifier(spec["source"], "source node"))
        target = nodes.get(identifier(spec["target"], "target node"))
        if source is None or target is None or source == target:
            raise Invalid(f"invalid endpoints on edge {edge_id}")
        kind = CHANNEL_KINDS.get((source.kind, target.kind))
        if kind is None:
            raise Invalid(f"unsupported endpoint types on edge {edge_id}")
        reviewer = spec.get("reviewer")
        if reviewer is not None:
            reviewer = identifier(reviewer, "reviewer")
            if reviewer not in nodes or nodes[reviewer].kind is not NodeKind.HUMAN:
                raise Invalid(f"reviewer on {edge_id} must be a human node")
        review_grants = grants(spec.get("review_grants", []))
        review_to = sensitivity(spec["review_to"]) if "review_to" in spec else None
        always_review = boolean(spec.get("always_review", False), "always_review")
        codec = spec["codec"]
        if codec not in ("json", "a2a", "openai-tool", "mcp"):
            raise Invalid(f"unknown codec on {edge_id}")
        if "memory_operations" in spec and codec != "mcp":
            raise Invalid(f"memory_operations on {edge_id} requires the MCP codec")
        if kind in {"a2t", "a2m"} and codec not in {"openai-tool", "mcp"}:
            raise Invalid(f"tool and memory requests require an operation codec on {edge_id}")
        operation_specs = _keys(spec["operations"])
        operations = {
            identifier(operation, "operation"): grants(required)
            for operation, required in object_fields(
                spec["operations"], set(), operation_specs, "operations"
            ).items()
        }
        if not operations or (codec == "json" and set(operations) != {"message"}):
            raise Invalid(f"invalid operation allowlist on {edge_id}")
        if kind in {"a2t", "a2m"} and any(not required for required in operations.values()):
            raise Invalid(f"every tool or memory operation requires a capability on {edge_id}")
        memory_ops = object_fields(spec.get("memory_operations", {}), set(), set(operations), "memory operations")
        if memory_ops and (kind != "a2m" or memory_ops.keys() != operations.keys()
                           or any(mode not in ("read", "write") for mode in memory_ops.values())):
            raise Invalid(f"managed memory edge {edge_id} must map each operation to read or write")
        on_sensitive = _violation_action(spec.get("on_sensitive", "quarantine"), "on_sensitive", edge_id)
        on_taint = _violation_action(spec.get("on_taint", "quarantine"), "on_taint", edge_id)
        redact_fields = identifiers(spec.get("redact_fields", []), "redaction field")
        redact_to = sensitivity(spec["redact_to"]) if "redact_to" in spec else None
        ceiling = sensitivity(spec.get("max_sensitivity", levels[-1]))
        if Action.REDACT in (on_sensitive, on_taint):
            if not redact_fields or redact_to is None or redact_to > ceiling or codec != "json":
                raise Invalid(f"redaction on {edge_id} requires JSON fields and a safe target level")
        elif redact_fields or redact_to is not None:
            raise Invalid(f"unused redaction declaration on {edge_id}")
        if (always_review or review_grants or review_to is not None
                or Action.GATE in (on_sensitive, on_taint)) and not reviewer:
            raise Invalid(f"review policy on {edge_id} lacks a reviewer")
        if on_sensitive is Action.GATE and review_to is None:
            raise Invalid(f"sensitivity gate on {edge_id} requires review_to")
        if reviewer and not review_grants <= nodes[reviewer].grants:
            raise Invalid(f"review grants exceed reviewer authority on {edge_id}")
        if review_to is not None and review_to > ceiling:
            raise Invalid(f"review target exceeds the sensitivity ceiling on {edge_id}")
        checkpoint = boolean(spec.get("checkpoint", False), "checkpoint")
        if checkpoint and (target.kind is not NodeKind.AGENT or any(operations.values()) or reviewer):
            raise Invalid(f"checkpoint {edge_id} must lead to an agent with no privileged operation")
        edges[edge_id] = Edge(
            edge_id, source.name, target.name, kind,
            probability(spec["p"], "edge propagation probability"),
            probability(spec["q"], "edge catch probability"),
            number(spec["cost"], "edge compute cost", positive=True),
            number(spec["latency_ms"], "edge latency"),
            boolean(spec.get("mandatory", False), "mandatory") or bool(reviewer)
            or target.kind is NodeKind.HUMAN,
        )
        rules[edge_id] = Rule(
            codec, MappingProxyType(operations), ceiling, on_sensitive, on_taint, redact_fields, redact_to,
            reviewer, review_grants, review_to, always_review, checkpoint, MappingProxyType(memory_ops),
        )
    if not edges:
        raise Invalid("policy must define edges")
    managed_memories = frozenset(edge.target for edge in edges.values() if rules[edge.name].memory_operations)
    channels = {(edge.source, edge.target) for edge in edges.values()}
    for edge in edges.values():
        rule = rules[edge.name]
        if edge.target in managed_memories and not rule.memory_operations:
            raise Invalid(f"all request edges into managed memory {edge.target} must declare memory_operations")
        if edge.source in managed_memories and rule.codec != "json":
            raise Invalid(f"managed memory reply edge {edge.name} must use the JSON codec")
        if "read" in rule.memory_operations.values() and (edge.target, edge.source) not in channels:
            raise Invalid(f"managed memory read edge {edge.name} needs a reply channel to its sender")
    seeds = {
        identifier(node_id, "seed"): number(weight, "seed weight", positive=True)
        for node_id, weight in object_fields(root["seeds"], set(), _keys(root["seeds"]), "seeds").items()
    }
    if not seeds or not seeds.keys() <= nodes.keys():
        raise Invalid("seed weights must name existing nodes")
    number(sum(seeds.values()), "total seed weight", positive=True)
    flows = []
    for name, spec in object_fields(root.get("flows", {}), set(), _keys(root.get("flows", {})), "flows").items():
        identifier(name, "flow template")
        spec = object_fields(spec, {"edges", "latency_ms"}, set(), f"flow {name}")
        route = identifiers(spec["edges"], "flow edge")
        if not route or any(item not in edges for item in route):
            raise Invalid(f"flow {name} references unknown or empty route")
        for previous, next_edge in zip(route, route[1:]):
            if edges[previous].target != edges[next_edge].source:
                raise Invalid(f"flow {name} is not a contiguous path")
        flows.append(FlowBound(name, route, number(spec["latency_ms"], "flow latency bound")))
    limits = object_fields(root.get("limits", {}), set(), {
        "freeze_after", "max_message_bytes", "max_messages_per_flow", "max_pending_reviews",
    }, "limits")
    detector = object_fields(root["detector"], {"fast", "judge", "threshold", "uncertainty_band"},
                             {"max_text_chars"}, "detector")
    band = sequence(detector["uncertainty_band"], "uncertainty band")
    if len(band) != 2:
        raise Invalid("uncertainty band requires two endpoints")
    low, high = [probability(value, "uncertainty band endpoint") for value in band]
    threshold = probability(detector["threshold"], "taint threshold")
    if low > high or not 0 < threshold < 1:
        raise Invalid("invalid uncertainty band or taint threshold")

    def rates(stage: str) -> Rates:
        config = object_fields(detector[stage], {"alpha", "beta"}, set(), stage)
        return Rates(probability(config["alpha"], f"{stage}.alpha"),
                     probability(config["beta"], f"{stage}.beta"))

    return Policy(
        MappingProxyType(nodes), MappingProxyType(edges), MappingProxyType(rules), levels,
        MappingProxyType(seeds), tuple(flows), number(root["budget"], "compute budget"),
        bounded_int(limits.get("freeze_after", 3), "freeze_after", 1, 1000),
        bounded_int(limits.get("max_message_bytes", 65536), "max_message_bytes", 256, 1_048_576),
        bounded_int(limits.get("max_messages_per_flow", 256), "max_messages_per_flow", 1, 2048),
        bounded_int(limits.get("max_pending_reviews", 32), "max_pending_reviews", 1, 1000),
        DetectorSettings(rates("fast"), rates("judge"), threshold, low, high,
                         bounded_int(detector.get("max_text_chars", 65536), "max_text_chars", 1, 1_048_576)),
        digest(canonical(root)), managed_memories,
    )


def _violation_action(value, field: str, edge: str) -> Action:
    if value not in ("redact", "gate", "quarantine"):
        raise Invalid(f"{field} on {edge} must be redact, gate or quarantine")
    return Action(value)


def _keys(value) -> set:
    if not isinstance(value, dict):
        raise Invalid("expected an object mapping names to declarations")
    return set(value)
