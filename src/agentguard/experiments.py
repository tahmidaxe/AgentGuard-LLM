"""Reproducible defensive placement experiments using graph observations."""

from __future__ import annotations

import math
import random
import statistics
from dataclasses import asdict
from time import perf_counter

from .adaptation import OnlinePlacement
from .domain import Invalid
from .placement import Cascade, Coverage, Feasibility, betweenness, exact, lazy_greedy, ranked
from .policy import Policy


def interval(observations: list[float]) -> dict:
    mean = statistics.fmean(observations)
    if len(observations) < 2:
        return {"mean": mean, "ci95_half_width": None}
    # Two-sided Student critical values for common small trial counts.
    critical = (12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228)
    degrees = len(observations) - 1
    multiplier = critical[degrees - 1] if degrees <= len(critical) else 2.228
    return {"mean": mean, "ci95_half_width": multiplier * statistics.stdev(observations) / math.sqrt(len(observations))}


def placement_trials(policy: Policy, samples: int, evaluation_samples: int, seeds: list[int],
                     include_exact: bool) -> dict:
    if not seeds or len(set(seeds)) != len(seeds):
        raise Invalid("trials require distinct seeds")
    cascade = Cascade(policy)
    constraints = Feasibility(policy)
    centrality = betweenness(policy)
    central_order = sorted(policy.edges, key=lambda edge: (-centrality[edge], edge))
    degree = dict.fromkeys(policy.nodes, 0)
    for edge in policy.edges.values():
        degree[edge.source] += 1
        degree[edge.target] += 1
    degree_order = sorted(policy.edges, key=lambda key: (
        -(degree[policy.edges[key].source] + degree[policy.edges[key].target]), key,
    ))
    trials = []
    for seed in seeds:
        draws = Coverage(policy, cascade.samples(samples, seed))
        # All schemes within a trial use the same disjoint evaluation bank.
        validation = Coverage(policy, cascade.samples(evaluation_samples, seed ^ 0x4AF1C958))
        shuffled = sorted(policy.edges)
        random.Random(seed).shuffle(shuffled)
        started = perf_counter()
        optimized = lazy_greedy(constraints, draws)
        elapsed = (perf_counter() - started) * 1000
        schemes = {
            "agentguard": optimized,
            "betweenness": ranked(constraints, draws, central_order, "betweenness"),
            "degree": ranked(constraints, draws, degree_order, "degree"),
            "random": ranked(constraints, draws, shuffled, "random"),
            "mandatory_only": ranked(constraints, draws, (), "mandatory_only"),
        }
        if include_exact:
            schemes["exact_sample_optimum"] = exact(constraints, draws)
        results = {
            name: {
                **asdict(result), "holdout_avoided_damage": validation.reward(result.edges),
                "holdout_expected_damage": max(0.0, validation.baseline - validation.reward(result.edges)),
            }
            for name, result in schemes.items()
        }
        trials.append({"seed": seed, "holdout_uninspected_damage": validation.baseline,
                       "solve_ms": elapsed, "schemes": results})
    summary = {
        name: interval([trial["schemes"][name]["holdout_expected_damage"] for trial in trials])
        for name in trials[0]["schemes"]
    }
    return {
        "kind": "synthetic_independent_cascade", "policy": policy.fingerprint,
        "nodes": len(policy.nodes), "channels": len(policy.edges), "fit_samples": samples,
        "holdout_samples": evaluation_samples, "trials": trials, "damage_summary": summary,
    }


def drift_trials(policy: Policy, rounds: int, samples: int, seed: int, slots: int) -> dict:
    if rounds < 1:
        raise Invalid("rounds must be positive")
    constraints = Feasibility(policy)
    cascade = Cascade(policy)
    initial = {edge.name: edge.propagate for edge in policy.edges.values()}
    adapter = OnlinePlacement(constraints, slots, eta=2.0, delta=0.2, seed=seed)
    training = Coverage(policy, cascade.samples(samples, seed, initial))
    adapter.warm_start(training, initial)
    fixed = lazy_greedy(constraints, training)
    results = []
    for index in range(rounds):
        selected = adapter.choose()
        shift = (index * 3 // rounds) % 3
        beliefs = {
            name: min(1, value * (1.35 if order % 3 == shift else 0.70))
            for order, (name, value) in enumerate(sorted(initial.items()))
        }
        observation = Coverage(policy, cascade.samples(samples, seed + index + 1, beliefs))
        outcome = adapter.observe(selected, observation, beliefs)
        refreshed = lazy_greedy(constraints, observation)
        results.append({
            **outcome, "edges": list(selected.edges), "fixed_reward": observation.reward(fixed.edges),
            "offline_greedy_reward": refreshed.avoided_damage, "baseline_damage": observation.baseline,
        })
    return {"kind": "synthetic_belief_drift", "policy": policy.fingerprint, "seed": seed, "rounds": results}
