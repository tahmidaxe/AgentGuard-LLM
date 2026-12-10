import ssl
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Thread
from urllib import request

from agentguard.crypto import Signer, create_development_pki
from agentguard.detection import Detector, FixtureScores, RemoteScores
from agentguard.domain import Conflict, Forbidden, Invalid, Unavailable, canonical
from agentguard.mediator import Mediator
from agentguard.network import GatewayClient, client_tls, detector_server, gateway_server, server_tls
from agentguard.policy import load_policy
from agentguard.store import State, verify_audit

ROOT = Path(__file__).resolve().parents[1]


class Mediation(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.policy = load_policy(ROOT / "config" / "walkthrough.yaml")
        self.pki = Path(self.directory.name) / "pki"
        create_development_pki(self.pki, self.policy, ["localhost"], ["127.0.0.1"])
        self.state = State(Path(self.directory.name) / "test.db", self.policy, Signer.load(self.pki / "audit.key"))
        self.scores = FixtureScores()
        self.mediator = Mediator(self.state, Detector(self.policy.detector, self.scores, .5, .5))

    def entry(self):
        flow = self.mediator.open_flow("external", "job")["flow"]
        item = self.mediator.emit("external", flow, "entry", "initial", {"text": "Fixture A-17"})
        return flow, item

    def path(self):
        flow, entry = self.entry()
        self.mediator.receive("triage", entry["message"])
        handoff = self.mediator.emit("triage", flow, "handoff", "handoff", {
            "kind": "message", "messageId": "A-17", "parts": [{"kind": "text", "text": "Catalog review"}],
        })
        self.mediator.receive("planner", handoff["message"])
        return flow, entry

    def lookup(self, flow):
        return self.mediator.emit("planner", flow, "lookup", "lookup", {
            "type": "function", "function": {"name": "lookup", "arguments": '{"asset":"A-17"}'},
        })

    def test_provenance_and_review_are_causal_and_body_bound(self):
        flow, entry = self.path()
        gated = self.lookup(flow)
        self.assertEqual(gated["status"], "gated")
        self.assertEqual(set(gated), {"flow", "message", "status"})
        with self.assertRaises(Forbidden):
            self.mediator.receive("fixture", gated["message"])
        with self.assertRaises(Forbidden):
            self.mediator.inspect_review("planner", gated["message"])
        preview = self.mediator.inspect_review("reviewer", gated["message"])
        with self.assertRaises(Conflict):
            self.mediator.review("reviewer", gated["message"], "wrong", True)
        approved = self.mediator.review("reviewer", gated["message"], preview["body_hash"], True)
        self.assertEqual(approved["status"], "queued")
        self.assertEqual(approved, self.mediator.review("reviewer", gated["message"], preview["body_hash"], True))
        self.assertEqual(self.mediator.receive("fixture", approved["message"])["operation"], "lookup")
        records = list(self.state.export())
        self.assertEqual(verify_audit(records, Signer.load_public(self.pki / "audit.pub"))["records"], len(records))
        completed = next(event["event"]["fields"] for event in records
                         if event["event"]["kind"] == "review_completed")
        self.assertCountEqual(completed["label"]["provenance"], ["external", "triage", "planner"])
        self.assertEqual(completed["label"]["capabilities"], ["fixture.read"])
        self.assertEqual(completed["label"]["floor"], .3)
        self.assertLess(completed["label"]["posterior"], .3)

    def test_unconsumed_or_other_flow_context_is_unavailable(self):
        flow, entry = self.entry()
        with self.assertRaises(Forbidden):
            self.mediator.receive("planner", entry["message"])
        with self.assertRaises(Forbidden):
            self.mediator.emit("triage", flow, "handoff", "send", {
                "kind": "message", "messageId": "test", "parts": [{"kind": "text", "text": "Benign note"}],
            })
        with self.assertRaises(Forbidden):
            self.mediator.open_flow("planner", "independent")

    def test_gate_rejection_is_idempotent(self):
        flow, _ = self.path()
        held = self.lookup(flow)
        preview = self.mediator.inspect_review("reviewer", held["message"])
        decision = self.mediator.review("reviewer", held["message"], preview["body_hash"], False)
        self.assertEqual(decision["status"], "rejected")
        self.assertEqual(decision, self.mediator.review("reviewer", held["message"], preview["body_hash"], False))
        with self.assertRaises(Forbidden):
            self.mediator.receive("fixture", held["message"])

    def test_quarantine_blocks_pending_branches_and_replay_preserves_label(self):
        flow, entry = self.path()
        sibling = self.mediator.emit("planner", flow, "file", "archive", {"notice": "Fixture update"})
        self.scores.scores["judge"] = .99
        blocked = self.lookup(flow)
        self.assertEqual(blocked["status"], "blocked")
        with self.assertRaises(Conflict):
            self.mediator.receive("archive", sibling["message"])
        with self.assertRaises(Forbidden):
            self.mediator.replay("planner", entry["message"], "review")
        replay = self.mediator.replay("reviewer", entry["message"], "review")
        self.assertNotEqual(replay["flow"], flow)
        self.assertEqual(replay, self.mediator.replay("reviewer", entry["message"], "review"))
        self.assertEqual(self.mediator.receive("triage", replay["message"])["body"]["text"], "Fixture A-17")
        events = [line["event"] for line in self.state.export()]
        replay_frame = next(event["fields"]["frame"] for event in events if event["kind"] == "checkpoint_replayed")
        self.assertEqual(replay_frame["parents"], [entry["message"]])
        self.assertEqual(replay_frame["label"]["floor"], .3)

    def test_fixed_redaction_projection(self):
        flow = self.mediator.open_flow("reviewer", "sensitive")["flow"]
        initial = self.mediator.emit("reviewer", flow, "trusted", "initial", {"text": "A restricted fixture note"})
        self.mediator.receive("planner", initial["message"])
        message = self.mediator.emit("planner", flow, "file", "archive", {"notice": "restricted", "extra": "fixture"})
        self.assertEqual(self.mediator.receive("archive", message["message"])["body"], {"notice": "[redacted]"})

    def test_concurrent_idempotency_records_one_message(self):
        flow = self.mediator.open_flow("external", "job")["flow"]

        def emit(_):
            return self.mediator.emit("external", flow, "entry", "request", {"text": "Fixture data"})

        with ThreadPoolExecutor(max_workers=12) as pool:
            results = list(pool.map(emit, range(24)))
        self.assertEqual(len({item["message"] for item in results}), 1)
        with self.assertRaises(Conflict):
            self.mediator.emit("external", flow, "entry", "request", {"text": "Other fixture data"})
        entries = [item for item in self.state.export() if item["event"]["kind"] == "message_decision"]
        self.assertEqual(len(entries), 1)

    def test_placement_cas_and_state_binding(self):
        rev = self.state.replace_placement(0, ["lookup", "entry"], "fixture test")
        self.assertEqual(rev, 1)
        with self.assertRaises(Conflict):
            self.state.replace_placement(0, ["lookup"], "stale")
        self.assertEqual(self.state.placement(), (1, frozenset({"lookup", "entry"})))
        with self.assertRaises(Conflict):
            State(self.state.path, self.policy, Signer.load(self.pki / "gateway.key"))

    def test_audit_and_frames_detect_edits(self):
        _, entry = self.entry()
        records = list(self.state.export())
        records[-1]["event"]["fields"]["target"] = "archive"
        with self.assertRaises(Invalid):
            verify_audit(records, Signer.load_public(self.pki / "audit.pub"))
        with self.state.transaction() as connection:
            connection.execute("UPDATE messages SET body=? WHERE id=?",
                               (canonical({"text": "edited fixture"}), entry["message"]))
        with self.assertRaises(Invalid):
            self.mediator.receive("triage", entry["message"])

    def test_quarantine_escalates_and_thaw_requires_human(self):
        self.state.replace_placement(0, ["lookup", "entry"], "freeze fixture")
        self.scores.scores["fast"] = .99
        for index in range(self.policy.freeze_after):
            flow = self.mediator.open_flow("external", f"job{index}")["flow"]
            item = self.mediator.emit("external", flow, "entry", "body", {"text": "Fixture"})
            self.assertEqual(item["status"], "blocked")
        with self.assertRaises(Forbidden):
            self.mediator.open_flow("external", "new-job")
        with self.assertRaises(Forbidden):
            self.mediator.thaw("triage", "external")
        self.mediator.thaw("reviewer", "external")
        self.assertEqual(self.mediator.open_flow("external", "new-job")["status"], "active")

    def _tls(self, name, mode):
        context = mode(self.pki / "ca.crt", self.pki / f"{name}.crt", self.pki / f"{name}.key")
        context.verify_flags |= ssl.VERIFY_X509_STRICT
        return context

    def _running(self, server):
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def stop():
            server.shutdown()
            thread.join(timeout=5)
            server.server_close()

        self.addCleanup(stop)
        return f"https://127.0.0.1:{server.server_port}"

    def test_two_mutually_authenticated_services_and_signed_private_labels(self):
        endpoint = self._running(detector_server(
            self.scores, ("127.0.0.1", 0), self._tls("detector", server_tls),
            "spiffe://agentguard.local/detector-client",
        ))
        impostor = RemoteScores(endpoint, self._tls("node-external", client_tls), 3)
        with self.assertRaises(Unavailable):
            impostor.score("fast", "Fixture")
        remote = RemoteScores(endpoint, self._tls("detector-client", client_tls), 3)
        self.assertEqual(remote.score("fast", "Fixture"), .1)
        with self.assertRaises(Unavailable):
            remote.require_cuda_backend()
        mediator = Mediator(self.state, Detector(self.policy.detector, remote, .5, .5))
        gateway = self._running(gateway_server(mediator, ("127.0.0.1", 0), self._tls("gateway", server_tls)))
        context = ssl.create_default_context(cafile=str(self.pki / "ca.crt"))
        unsafe_client = request.Request(gateway + "/v1/health", b"{}", {"Content-Type": "application/json"})
        with self.assertRaises(OSError):
            request.urlopen(unsafe_client, context=context, timeout=3)
        external = GatewayClient(gateway, self._tls("node-external", client_tls))
        triage = GatewayClient(gateway, self._tls("node-triage", client_tls))
        flow = external.open("real-tls")
        item = external.send(flow, "entry", "body", {"text": "Fixture"})
        self.assertEqual(triage.receive(item["message"])["body"], {"text": "Fixture"})
        with self.assertRaises(Invalid):
            external.call("/v1/messages/send", {"edge": "entry", "request": "alt", "flow": flow,
                                                "body": {}, "label": {"floor": 0}})
        with self.assertRaises(Forbidden):
            external.receive(item["message"])
        self.assertFalse(triage.call("/v1/messages/inbox", {})["items"])

    def test_detector_outage_leaves_request_safe_to_retry(self):
        class ToggledScores(FixtureScores):
            online = False

            def score(self, stage, text):
                if not self.online:
                    raise Unavailable("fixture detector offline")
                return super().score(stage, text)

        self.state.replace_placement(0, ["entry", "lookup"], "detector outage fixture")
        scores = ToggledScores()
        mediator = Mediator(self.state, Detector(self.policy.detector, scores, .5, .5))
        flow = mediator.open_flow("external", "fixture")["flow"]
        with self.assertRaises(Unavailable):
            mediator.emit("external", flow, "entry", "status", {"text": "Fixture"})
        self.assertEqual(mediator.inbox("triage", 8), [])
        scores.online = True
        item = mediator.emit("external", flow, "entry", "status", {"text": "Fixture"})
        self.assertEqual(item["status"], "queued")

    def test_fast_stage_and_mandatory_judge_use_their_own_rates(self):
        detector = Detector(self.policy.detector, FixtureScores({"fast": .05, "judge": .95}), .5, .5)
        text = canonical({"text": "Fixture"})
        fast = detector.inspect(text, mandatory=False)
        judge = detector.inspect(text, mandatory=True)
        self.assertEqual(fast.rates, self.policy.detector.fast)
        self.assertFalse(fast.flagged)
        self.assertEqual(judge.rates, self.policy.detector.judge)
        self.assertTrue(judge.flagged)


if __name__ == "__main__":
    unittest.main()
