"""Full-information slot learning and evidence-based placement telemetry."""

from __future__ import annotations

import math
import random
from dataclasses import dataclass
from typing import Mapping

from .domain import Conflict, Invalid, Rates, probability
from .placement import Coverage, Feasibility, lazy_greedy


class EdgeBeliefs:
    def __init__(self, initial: Mapping[str, float], rate: float = 0.2):
        self.priors = {key: probability(value, "edge belief") for key, value in initial.items()}
        self.values = self.priors.copy()
        self.rate = probability(rate, "belief update rate")
        if not self.rate:
            raise Invalid("belief update rate must be positive")

    def update(self, edge: str, flagged: bool, rates: Rates) -> None:
        if edge not in self.values:
            raise Invalid("telemetry references an unknown edge")
        # Transfer the detector likelihood to the operator's propagation prior.
        estimate = rates.posterior(self.priors[edge], flagged)
        previous = self.values[edge]
        self.values[edge] = previous + self.rate * (estimate - previous)


def normalized_drift(current: Mapping[str, float], baseline: Mapping[str, float]) -> float:
    if current.keys() != baseline.keys():
        raise Invalid("beliefs must describe the same edge set")
    difference = sum(abs(current[key] - baseline[key]) for key in baseline)
    total = sum(baseline.values())
    if total == 0:
        return math.inf if difference else 0.0
    return difference / total


@dataclass(frozen=True)
class Round:
    sequence: int
    edges: tuple[str, ...]
    cost: float


class OnlinePlacement:
    """Commits choices before a round's reward is supplied to the learner."""

    def __init__(self, constraints: Feasibility, slots: int, eta: float, delta: float, seed: int):
        if not 1 <= slots <= len(constraints.policy.edges):
            raise Invalid("online slot count must fit the graph")
        if not math.isfinite(eta) or eta <= 0 or not math.isfinite(delta) or delta < 0:
            raise Invalid("invalid online learning parameters")
        self.constraints = constraints
        self.candidates = sorted(constraints.policy.edges.keys() - constraints.policy.mandatory)
        self.weights = [dict.fromkeys(self.candidates, 0.0) for _ in range(slots)]
        self.eta, self.delta = eta, delta
        self.rng = random.Random(seed)
        self.baseline = {name: edge.propagate for name, edge in constraints.policy.edges.items()}
        self.pending = None
        self.counter = 0
        self.warm: tuple[str, ...] = ()

    def warm_start(self, objective: Coverage, beliefs: Mapping[str, float], *, reset_weights=True) -> None:
        if self.pending is not None:
            raise Conflict("cannot reset while a placement round is open")
        normalized_drift(beliefs, self.baseline)
        result = lazy_greedy(self.constraints, objective)
        self.baseline = dict(beliefs)
        self.warm = result.selection_order
        if reset_weights:
            for weights in self.weights:
                weights.update(dict.fromkeys(self.candidates, 0.0))

    def choose(self) -> Round:
        if self.pending is not None:
            raise Conflict("observe the committed round before choosing again")
        ledger = self.constraints.start(self.constraints.policy.mandatory)
        chosen = []
        for index, weights in enumerate(self.weights):
            viable = [edge for edge in self.candidates if ledger.fits(edge)]
            if not viable:
                break
            if index < len(self.warm) and self.warm[index] in viable:
                edge = self.warm[index]
            else:
                maximum = max(weights[edge] for edge in viable)
                mass = [math.exp(weights[edge] - maximum) for edge in viable]
                edge = self.rng.choices(viable, weights=mass)[0]
            ledger.add(edge)
            chosen.append(edge)
        self.warm = ()
        self.counter += 1
        decision = Round(self.counter, tuple(sorted(ledger.selected)), ledger.cost)
        self.pending = (decision, tuple(chosen))
        return decision

    def observe(self, decision: Round, objective: Coverage, beliefs: Mapping[str, float], *, periodic=False) -> dict:
        if self.pending is None or self.pending[0] != decision:
            raise Conflict("reward does not match an open placement round")
        chosen = self.pending[1]
        drift = normalized_drift(beliefs, self.baseline)
        current = objective.values(self.constraints.policy.mandatory)
        normalizer = objective.max_reward or 1
        for index, weights in enumerate(self.weights):
            for edge in self.candidates:
                weights[edge] += self.eta * objective.gain(current, edge) / normalizer
            largest = max(weights.values(), default=0.0)
            for edge in weights:
                weights[edge] -= largest
            if index < len(chosen):
                objective.extend(current, chosen[index])
        self.pending = None
        reset = drift > self.delta
        trigger = "drift" if reset else "periodic" if periodic else None
        if trigger:
            self.warm_start(objective, beliefs, reset_weights=reset)
        return {"round": decision.sequence, "reward": objective.reward(decision.edges),
                "drift": drift if math.isfinite(drift) else None, "reset": reset,
                "resolve_trigger": trigger}
