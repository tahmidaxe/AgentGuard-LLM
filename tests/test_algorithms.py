import itertools
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from agentguard.adaptation import EdgeBeliefs, OnlinePlacement, normalized_drift
from agentguard.domain import Conflict, Invalid, Label, Rates, parse_json
from agentguard.experiments import drift_trials, placement_trials
from agentguard.placement import Cascade, Coverage, Feasibility, Sample, exact, lazy_greedy
from agentguard.policy import compile_policy, load_policy
from agentguard.scenarios import synthetic_topology

ROOT = Path(__file__).resolve().parents[1]


class Algorithms(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy = load_policy(ROOT / "config" / "walkthrough.yaml")

    def test_monotone_taint_and_provenance(self):
        parents = (
            Label(frozenset({"external"}), 2, frozenset({"fixture.read"}), .3, .2),
            Label(frozenset({"triage"}), 0, frozenset(), .5, .1),
        )
        label = Label.join(self.policy.nodes["planner"], parents)
        self.assertEqual(label.provenance, {"external", "planner", "triage"})
        self.assertEqual(label.sensitivity, 2)
        self.assertFalse(label.capabilities)
        self.assertAlmostEqual(label.floor, .65)
        self.assertAlmostEqual(label.posterior, .28)
        negative = label.observe(False, Rates(.94, .03))
        self.assertLess(negative.posterior, label.posterior)
        self.assertEqual(negative.floor, label.floor)
        positive = label.observe(True, Rates(.94, .03))
        self.assertGreater(positive.floor, label.floor)

    def test_integer_bounds_and_duplicate_keys(self):
        for blob in (b'{"x":1,"x":2}', b'{"x":NaN}', b'{"x":1e999}'):
            with self.subTest(blob=blob), self.assertRaises(Invalid):
                parse_json(blob)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.yml"
            path.write_text("version: 1\nversion: 1\n", encoding="utf-8")
            with self.assertRaises(Invalid):
                load_policy(path)

    def test_synthetic_topology_and_feasible_mandatory(self):
        policy = compile_policy(synthetic_topology())
        self.assertEqual((len(policy.nodes), len(policy.edges), len(policy.flows)), (46, 112, 6))
        self.assertEqual(sorted(sum(node.kind == kind for node in policy.nodes.values())
                                for kind in "ATM HX".replace(" ", "")), [2, 3, 6, 11, 24])
        self.assertIn("entry00", policy.mandatory)
        self.assertLessEqual(Feasibility(policy).validate(policy.mandatory).cost, policy.budget)
        with self.assertRaises(Invalid):
            Feasibility(replace(policy, budget=0))

    def test_realization_ties_favor_damage(self):
        sample = Sample("external", (("fixture", 2), ("archive", 3)),
                        (("entry", 1), ("handoff", 2), ("lookup", 3)))
        objective = Coverage(self.policy, [sample])
        self.assertEqual(objective.baseline, 7)
        self.assertEqual(objective.reward(["entry"]), 7)
        self.assertEqual(objective.reward(["handoff"]), 2)
        self.assertEqual(objective.reward(["lookup"]), 0)
        self.assertEqual(objective.reward(["entry", "handoff"]), 7)
        self.assertEqual(objective.gain(objective.values(["entry"]), "handoff"), 0)

    def test_cascade_reproducible_and_probabilities(self):
        cascade = Cascade(self.policy)
        samples = list(cascade.samples(100, 716))
        self.assertEqual(samples, list(cascade.samples(100, 716)))
        disabled = dict.fromkeys(self.policy.edges, 0)
        objective = Coverage(self.policy, cascade.samples(100, 716, disabled))
        self.assertEqual(objective.baseline, 0)

    def test_exact_solver_matches_feasible_enumeration(self):
        constraints = Feasibility(self.policy)
        objective = Coverage(self.policy, Cascade(self.policy).samples(200, 18))
        scores = []
        for count in range(len(self.policy.edges) + 1):
            for combination in itertools.combinations(self.policy.edges, count):
                try:
                    constraints.validate(combination)
                except Invalid:
                    continue
                scores.append(objective.reward(combination))
        optimum = exact(constraints, objective)
        self.assertEqual(optimum.avoided_damage, max(scores))
        chosen = lazy_greedy(constraints, objective)
        constraints.validate(chosen.edges)
        self.assertLessEqual(chosen.avoided_damage, optimum.avoided_damage)

    def test_latency_filter_and_mandatory_pin(self):
        constraints = Feasibility(self.policy)
        with self.assertRaises(Invalid):
            constraints.validate(["entry"])
        with self.assertRaises(Invalid):
            constraints.validate(["lookup", "entry", "file"])

    def test_slot_learning_round_order_and_reset(self):
        constraints = Feasibility(self.policy)
        initial = {name: edge.propagate for name, edge in self.policy.edges.items()}
        learner = OnlinePlacement(constraints, 4, 1.0, 0.2, 4)
        objective = Coverage(self.policy, Cascade(self.policy).samples(300, 9))
        learner.warm_start(objective, initial)
        round_one = learner.choose()
        constraints.validate(round_one.edges)
        with self.assertRaises(Conflict):
            learner.choose()
        with self.assertRaises(Conflict):
            learner.observe(replace(round_one, sequence=20), objective, initial)
        reset = learner.observe(round_one, objective, dict.fromkeys(initial, 0))
        self.assertTrue(reset["reset"])
        self.assertGreater(reset["drift"], 0)
        constraints.validate(learner.choose().edges)

    def test_posteriors_feed_edge_beliefs(self):
        beliefs = EdgeBeliefs({"test": .8}, .25)
        beliefs.update("test", 0)
        self.assertAlmostEqual(beliefs.values["test"], .6)
        self.assertEqual(normalized_drift({"edge": 0}, {"edge": 0}), 0)
        self.assertEqual(normalized_drift({"edge": .8}, {"edge": 0}), float("inf"))

    def test_trial_output_keeps_holdout_and_drift_distinct(self):
        trials = placement_trials(self.policy, 20, 80, [11, 19], True)
        self.assertEqual(trials["kind"], "synthetic_independent_cascade")
        self.assertEqual(trials["holdout_samples"], 80)
        self.assertIn("exact_sample_optimum", trials["damage_summary"])
        drift = drift_trials(self.policy, 5, 40, 10, 3)
        self.assertEqual(drift["kind"], "synthetic_belief_drift")
        self.assertEqual(len(drift["rounds"]), 5)


if __name__ == "__main__":
    unittest.main()
