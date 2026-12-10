"""Shared types and wire-format primitives for the trusted plane."""

from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass, replace
from enum import StrEnum
from typing import Any, Iterable


class Invalid(ValueError):
    """Malformed input or configuration."""


class Forbidden(PermissionError):
    """An authenticated identity lacks authority for the operation."""


class Conflict(RuntimeError):
    """A request conflicts with current flow or configuration state."""


class Unavailable(RuntimeError):
    """A trusted dependency could not supply a result."""


class NodeKind(StrEnum):
    AGENT = "A"
    TOOL = "T"
    MEMORY = "M"
    HUMAN = "H"
    INGRESS = "X"


CHANNEL_KINDS = {
    (NodeKind.AGENT, NodeKind.AGENT): "a2a",
    (NodeKind.AGENT, NodeKind.TOOL): "a2t",
    (NodeKind.AGENT, NodeKind.MEMORY): "a2m",
    (NodeKind.AGENT, NodeKind.HUMAN): "a2h",
    (NodeKind.INGRESS, NodeKind.AGENT): "x2a",
    (NodeKind.HUMAN, NodeKind.AGENT): "h2a",
    (NodeKind.TOOL, NodeKind.AGENT): "t2a",
    (NodeKind.MEMORY, NodeKind.AGENT): "m2a",
}


class Action(StrEnum):
    PASS = "pass"
    REDACT = "redact"
    GATE = "gate"
    QUARANTINE = "quarantine"
    DENY = "deny"


ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}\Z", re.ASCII)


def identifier(value: Any, field: str) -> str:
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise Invalid(f"invalid {field}")
    return value


def probability(value: Any, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (float, int)) or not 0 <= value <= 1:
        raise Invalid(f"{field} must be between 0 and 1")
    return float(value)


def canonical(value: Any) -> bytes:
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
        ).encode("ascii")
    except (TypeError, ValueError, RecursionError) as exc:
        raise Invalid("value cannot be encoded as canonical JSON") from exc


def parse_json(data: bytes) -> Any:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise Invalid(f"duplicate JSON key {key!r}")
            result[key] = value
        return result

    def invalid_constant(value):
        raise Invalid(f"invalid JSON constant {value}")

    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid_constant)
        canonical(value)  # Also rejects overflowing exponents parsed as infinity.
        return value
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise Invalid("invalid JSON") from exc


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Node:
    name: str
    kind: NodeKind
    identity: str
    grants: frozenset[str]
    sensitivity: int
    prior: float
    origin: bool
    sink_weight: float
    clearance: int = 0


@dataclass(frozen=True)
class Edge:
    name: str
    source: str
    target: str
    kind: str
    propagate: float
    catch: float
    cost: float
    latency_ms: float
    mandatory: bool


@dataclass(frozen=True)
class Rates:
    alpha: float
    beta: float

    def __post_init__(self):
        if not 0 < self.beta < self.alpha < 1:
            raise Invalid("detector rates must satisfy 0 < beta < alpha < 1")

    def posterior(self, prior: float, flagged: bool) -> float:
        malicious, benign = (self.alpha, self.beta) if flagged else (1 - self.alpha, 1 - self.beta)
        numerator = malicious * prior
        return numerator / (numerator + benign * (1 - prior))


@dataclass(frozen=True)
class Label:
    provenance: frozenset[str]
    sensitivity: int
    capabilities: frozenset[str]
    floor: float
    posterior: float

    def encode(self) -> dict:
        return {
            "provenance": sorted(self.provenance),
            "sensitivity": self.sensitivity,
            "capabilities": sorted(self.capabilities),
            "floor": self.floor,
            "posterior": self.posterior,
        }

    @classmethod
    def decode(cls, value: dict) -> Label:
        floor = probability(value["floor"], "taint floor")
        posterior = probability(value["posterior"], "taint posterior")
        if posterior > floor:
            raise Invalid("posterior exceeds the enforcement floor")
        return cls(
            frozenset(value["provenance"]), value["sensitivity"],
            frozenset(value["capabilities"]), floor, posterior,
        )

    @classmethod
    def origin(cls, node: Node) -> Label:
        return cls(frozenset({node.name}), node.sensitivity, node.grants, node.prior, node.prior)

    @classmethod
    def join(cls, node: Node, parents: Iterable[Label]) -> Label:
        parents = tuple(parents)
        if not parents:
            return cls.origin(node)
        capabilities = node.grants.intersection(*(parent.capabilities for parent in parents))
        return cls(
            frozenset({node.name}).union(*(parent.provenance for parent in parents)),
            max(parent.sensitivity for parent in parents),
            capabilities,
            noisy_or(parent.floor for parent in parents),
            noisy_or(parent.posterior for parent in parents),
        )

    def observe(self, flagged: bool, rates: Rates) -> Label:
        posterior = rates.posterior(self.posterior, flagged)
        return replace(self, posterior=posterior, floor=max(self.floor, posterior))


def noisy_or(values: Iterable[float]) -> float:
    values = tuple(values)
    if not values:
        return 0.0
    if 1.0 in values:
        return 1.0
    joined = -math.expm1(sum(math.log1p(-value) for value in values))
    return max(joined, *values)
