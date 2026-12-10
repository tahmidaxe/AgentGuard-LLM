"""Paper objective, shared Monte Carlo samples, and feasible placement solvers."""

from __future__ import annotations

import heapq
import math
import random
from collections import defaultdict, deque
from dataclasses import dataclass, replace
from typing import Iterable, Mapping

from .domain import Invalid, probability
from .policy import Policy, number


@dataclass(frozen=True)
class Sample:
    source: str
    sink_hops: tuple[tuple[str, int], ...]
    catch_hops: tuple[tuple[str, int], ...]


class Cascade:
    """Independent live and catch coins, evaluated on the unimpeded graph."""

    def __init__(self, policy: Policy):
        self.policy = policy
        self.edges = tuple(sorted(policy.edges))
        outgoing = defaultdict(list)
        for key in self.edges:
            outgoing[policy.edges[key].source].append(policy.edges[key])
        self.outgoing = dict(outgoing)

    def samples(
        self, count: int, seed: int, beliefs: Mapping[str, float] | None = None,
    ) -> Iterable[Sample]:
        if type(count) is not int or count < 1:
            raise Invalid("sample count must be positive")
        probabilities = {name: self.policy.edges[name].propagate for name in self.edges}
        if beliefs is not None:
            if not beliefs.keys() <= probabilities.keys():
                raise Invalid("beliefs reference an unknown edge")
            probabilities.update({name: probability(value, "edge belief") for name, value in beliefs.items()})
        rng = random.Random(seed)
        seed_nodes = sorted(self.policy.seed_weights)
        weights = [self.policy.seed_weights[node] for node in seed_nodes]
        for _ in range(count):
            start = rng.choices(seed_nodes, weights=weights)[0]
            live = {key for key in self.edges if rng.random() < probabilities[key]}
            catches = {key for key in self.edges if rng.random() < self.policy.edges[key].catch}
            hops = {start: 0}
            queue = deque([start])
            while queue:
                node = queue.popleft()
                for edge in self.outgoing.get(node, ()):
                    if edge.name in live and edge.target not in hops:
                        hops[edge.target] = hops[node] + 1
                        queue.append(edge.target)
            # Each reached sender crosses its live channels once, even when a recipient was reached sooner.
            catch_hops = tuple(
                (key, hops[self.policy.edges[key].source] + 1) for key in self.edges
                if key in live and key in catches
                and self.policy.edges[key].source in hops
            )
            sink_hops = tuple(
                (node, hop) for node, hop in hops.items() if self.policy.nodes[node].sink_weight
            )
            yield Sample(start, sink_hops, catch_hops)


class Coverage:
    """One sparse avoided-damage column per edge on a shared sample bank."""

    def __init__(self, policy: Policy, bank: Iterable[Sample]):
        columns = {name: [] for name in policy.edges}
        weights = {name: node.sink_weight for name, node in policy.nodes.items()}
        baseline, size = 0.0, 0
        for size, sample in enumerate(bank, start=1):
            baseline += sum(weights[node] for node, _ in sample.sink_hops)
            for edge, catch_hop in sample.catch_hops:
                # The objective charges every same-hop arrival, including at the catching edge.
                saved = sum(weights[node] for node, hop in sample.sink_hops if hop > catch_hop)
                if saved:
                    columns[edge].append((size - 1, saved))
        if not size:
            raise Invalid("coverage requires at least one sample")
        self.columns = columns
        self.size = size
        self.baseline = baseline / size
        self.max_reward = sum(weights.values())

    def empty(self) -> list[float]:
        return [0.0] * self.size

    def extend(self, covered: list[float], edge: str) -> None:
        for sample, amount in self.columns[edge]:
            if amount > covered[sample]:
                covered[sample] = amount

    def values(self, selected: Iterable[str]) -> list[float]:
        covered = self.empty()
        for edge in selected:
            self.extend(covered, edge)
        return covered

    def gain(self, covered: list[float], edge: str) -> float:
        return sum(max(amount - covered[sample], 0) for sample, amount in self.columns[edge]) / self.size

    def reward(self, selected: Iterable[str]) -> float:
        return sum(self.values(selected)) / self.size


class Feasibility:
    tolerance = 1e-9

    def __init__(self, policy: Policy):
        self.policy = policy
        self.memberships = {name: [] for name in policy.edges}
        self.bounds = {flow.name: flow.latency_ms for flow in policy.flows}
        for flow in policy.flows:
            for edge in flow.edges:
                self.memberships[edge].append(flow.name)
        self.start(policy.mandatory)

    def start(self, selected: Iterable[str] = ()) -> Ledger:
        ledger = Ledger(self, set(), 0.0, dict.fromkeys(self.bounds, 0.0))
        for name in sorted(set(selected)):
            if name not in self.policy.edges or not ledger.fits(name):
                raise Invalid(f"infeasible placement at edge {name}")
            ledger.add(name)
        return ledger

    def validate(self, selected: Iterable[str]) -> Ledger:
        ledger = self.start(selected)
        if not self.policy.mandatory <= ledger.selected:
            raise Invalid("placement omits mandatory inspection")
        return ledger


@dataclass
class Ledger:
    constraints: Feasibility
    selected: set[str]
    cost: float
    delay: dict[str, float]

    def fits(self, name: str) -> bool:
        edge = self.constraints.policy.edges[name]
        slack = self.constraints.tolerance
        return (
            name not in self.selected
            and self.cost + edge.cost <= self.constraints.policy.budget + slack
            and all(
                self.delay[flow] + edge.latency_ms <= self.constraints.bounds[flow] + slack
                for flow in self.constraints.memberships[name]
            )
        )

    def add(self, name: str) -> None:
        edge = self.constraints.policy.edges[name]
        self.selected.add(name)
        self.cost += edge.cost
        for flow in self.constraints.memberships[name]:
            self.delay[flow] += edge.latency_ms

    def copy(self) -> Ledger:
        return Ledger(self.constraints, self.selected.copy(), self.cost, self.delay.copy())


@dataclass(frozen=True)
class Result:
    edges: tuple[str, ...]
    cost: float
    delays_ms: dict[str, float]
    avoided_damage: float
    expected_damage: float
    method: str
    marginal_evaluations: int
    selection_order: tuple[str, ...] = ()


def _result(ledger: Ledger, objective: Coverage, method: str, evaluations: int) -> Result:
    edges = tuple(sorted(ledger.selected))
    reward = objective.reward(edges)
    return Result(edges, ledger.cost, ledger.delay.copy(), reward,
                  max(0.0, objective.baseline - reward), method, evaluations)


def lazy_greedy(constraints: Feasibility, objective: Coverage) -> Result:
    """Evaluate benefit/cost and raw-benefit CELF passes on the same draws."""
    passes = []
    total_evaluations = 0
    for method in ("gain_per_cost", "gain"):
        ledger = constraints.start(constraints.policy.mandatory)
        current = objective.values(ledger.selected)
        selected_order = []
        heap = []
        epoch = 0

        def entry(name: str) -> tuple[float, str, int]:
            nonlocal total_evaluations
            gain = objective.gain(current, name)
            total_evaluations += 1
            if method == "gain_per_cost":
                gain /= constraints.policy.edges[name].cost
            return -gain, name, epoch

        for name in constraints.policy.edges:
            if ledger.fits(name):
                heap.append(entry(name))
        heapq.heapify(heap)
        while heap:
            score, name, evaluated_epoch = heapq.heappop(heap)
            if score >= 0:
                break
            if not ledger.fits(name):
                continue
            if evaluated_epoch != epoch:
                heapq.heappush(heap, entry(name))
                continue
            ledger.add(name)
            selected_order.append(name)
            objective.extend(current, name)
            epoch += 1
        passes.append(replace(_result(ledger, objective, method, 0), selection_order=tuple(selected_order)))
    best = min(passes, key=lambda item: (-item.avoided_damage, item.cost, item.edges))
    return replace(best, marginal_evaluations=total_evaluations)


def exact(constraints: Feasibility, objective: Coverage, limit: int = 18) -> Result:
    """Enumerate the feasible subsets of a small problem under the same objective."""
    initial = constraints.start(constraints.policy.mandatory)
    candidates = sorted(
        name for name in constraints.policy.edges if initial.fits(name) and objective.columns[name]
    )
    if len(candidates) > limit:
        raise Invalid(f"exact search exceeds the {limit}-candidate limit")
    best = initial
    covered = objective.values(initial.selected)
    best_sum = sum(covered)
    evaluated = 0

    def visit(position: int, ledger: Ledger, saved: list[float]) -> None:
        nonlocal best, best_sum, evaluated
        evaluated += 1
        reward = sum(saved)
        if (-reward, ledger.cost, sorted(ledger.selected)) < (
            -best_sum, best.cost, sorted(best.selected)
        ):
            best, best_sum = ledger, reward
        for index in range(position, len(candidates)):
            edge = candidates[index]
            if ledger.fits(edge) and objective.gain(saved, edge) > 0:
                extension = ledger.copy()
                extension.add(edge)
                improved = saved.copy()
                objective.extend(improved, edge)
                visit(index + 1, extension, improved)

    visit(0, initial, covered)
    return _result(best, objective, "exact", evaluated)


def ranked(constraints: Feasibility, objective: Coverage, order: Iterable[str], method: str) -> Result:
    ledger = constraints.start(constraints.policy.mandatory)
    for name in order:
        if ledger.fits(name):
            ledger.add(name)
    return _result(ledger, objective, method, 0)


def betweenness(policy: Policy) -> dict[str, float]:
    """Directed edge betweenness using Brandes' unweighted recurrence."""
    scores = dict.fromkeys(policy.edges, 0.0)
    adjacency = Cascade(policy).outgoing
    for source in policy.nodes:
        queue = deque([source])
        stack, parents = [], defaultdict(list)
        depth, paths = {source: 0}, defaultdict(float, {source: 1})
        while queue:
            node = queue.popleft()
            stack.append(node)
            for edge in adjacency.get(node, ()):
                target = edge.target
                if target not in depth:
                    depth[target] = depth[node] + 1
                    queue.append(target)
                if depth[target] == depth[node] + 1:
                    paths[target] += paths[node]
                    parents[target].append(edge)
        dependent = defaultdict(float)
        for target in reversed(stack):
            for edge in parents[target]:
                contribution = paths[edge.source] * (1 + dependent[target]) / paths[target]
                dependent[edge.source] += contribution
                scores[edge.name] += contribution
    return scores


def required_sample_count(weights: float, edges: int, slots: int, epsilon: float, rho: float) -> int:
    weight = number(weights, "sink weight total")
    error = number(epsilon, "absolute error", positive=True)
    if not 0 < rho < 1 or edges < 1 or slots < 0:
        raise Invalid("invalid confidence bound parameters")
    return math.ceil(weight**2 * (slots * math.log1p(edges) + math.log(2 / rho)) / (2 * error**2))
