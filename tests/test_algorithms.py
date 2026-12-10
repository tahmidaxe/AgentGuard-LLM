import itertools
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from agentguard.adaptation import EdgeBeliefs, OnlinePlacement, normalized_drift
from agentguard.domain import Conflict, Edge, Invalid, Label, Rates, parse_json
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

    def test_derived_sensitivity_comes_from_inputs(self):
        node = replace(self.policy.nodes["planner"], sensitivity=2, clearance=2)
        parent = Label(frozenset({"external"}), 1, frozenset(), .1, .1)
        self.assertEqual(Label.join(node, [parent]).sensitivity, 1)
        self.assertEqual(Label.origin(node).sensitivity, 2)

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

    def test_live_crossing_to_previously_reached_recipient_can_catch(self):
        edges = {name: replace(edge, propagate=float(name != "lookup"), catch=0)
                 for name, edge in self.policy.edges.items()}
        edges["return"] = Edge("return", "planner", "triage", "a2a", 1, 1, 1, 1, False)
        edges["finish"] = Edge("finish", "archive", "fixture", "a2t", 1, 0, 1, 1, False)
        policy = replace(self.policy, edges=edges)
        sample = next(iter(Cascade(policy).samples(1, 6)))
        self.assertEqual(dict(sample.sink_hops), {"archive": 3, "fixture": 4})
        self.assertEqual(sample.catch_hops, (("return", 3),))
        self.assertEqual(Coverage(policy, [sample]).reward(["return"]), 5)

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

    def test_warm_start_uses_the_winning_greedy_order(self):
        constraints = Feasibility(self.policy)
        bank = [Sample("external", (("fixture", 4),), (("handoff", 1),))] * 3
        bank.append(Sample("external", (("archive", 4),), (("file", 1),)))
        objective = Coverage(self.policy, bank)
        result = lazy_greedy(constraints, objective)
        self.assertEqual(result.edges, ("file", "handoff", "lookup"))
        self.assertEqual(result.selection_order, ("handoff", "file"))
        beliefs = {name: edge.propagate for name, edge in self.policy.edges.items()}
        learner = OnlinePlacement(constraints, 1, 1.0, 0.2, 4)
        learner.warm_start(objective, beliefs)
        self.assertEqual(learner.choose().edges, ("handoff", "lookup"))

    def test_periodic_solve_uses_greedy_order_and_retains_weights(self):
        constraints = Feasibility(self.policy)
        beliefs = {name: edge.propagate for name, edge in self.policy.edges.items()}
        learner = OnlinePlacement(constraints, 1, 1.0, 0.2, 4)
        old = Coverage(self.policy, [Sample("external", (("archive", 4),), (("file", 1),))])
        new = Coverage(self.policy, [Sample("external", (("fixture", 4),), (("handoff", 1),))])
        learner.warm_start(old, beliefs)
        selected = learner.choose()
        self.assertEqual(selected.edges, ("file", "lookup"))
        outcome = learner.observe(selected, new, beliefs, periodic=True)
        self.assertEqual(outcome["resolve_trigger"], "periodic")
        self.assertFalse(outcome["reset"])
        self.assertGreater(learner.weights[0]["handoff"], learner.weights[0]["file"])
        self.assertEqual(learner.choose().edges, ("handoff", "lookup"))

    def test_detector_likelihood_is_anchored_to_the_edge_prior(self):
        beliefs = EdgeBeliefs({"test": .8}, .25)
        rates = Rates(.8, .2)
        beliefs.update("test", False, rates)
        self.assertAlmostEqual(beliefs.values["test"], .725)
        beliefs.update("test", False, rates)
        self.assertAlmostEqual(beliefs.values["test"], .66875)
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
