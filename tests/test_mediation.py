import ssl
import tempfile
import unittest
from argparse import Namespace
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event, Thread
from unittest.mock import patch
from urllib import request

import yaml

from agentguard import cli
from agentguard.crypto import Signer, create_development_pki
from agentguard.detection import Detector, FixtureScores, RemoteScores
from agentguard.domain import Conflict, Forbidden, Invalid, Unavailable, canonical
from agentguard.mediator import Mediator
from agentguard.network import GatewayClient, client_tls, detector_server, gateway_server, server_tls
from agentguard.policy import compile_policy, load_policy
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

    def _use_policy(self, raw):
        self.policy = compile_policy(raw)
        self.pki = Path(self.directory.name) / "variant-pki"
        create_development_pki(self.pki, self.policy, ["localhost"], ["127.0.0.1"])
        self.state = State(Path(self.directory.name) / "variant.db", self.policy, Signer.load(self.pki / "audit.key"))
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

    def test_sensitivity_gate_requires_a_review_target_and_uses_separate_clearance(self):
        raw = yaml.safe_load((ROOT / "config" / "walkthrough.yaml").read_text())
        raw["nodes"]["external"]["sensitivity"] = "restricted"
        raw["nodes"]["reviewer"].update(sensitivity="public", clearance="restricted")
        rule = raw["edges"]["file"]
        rule.pop("redact_fields")
        rule.pop("redact_to")
        rule.update(on_sensitive="gate", on_taint="quarantine", reviewer="reviewer")
        with self.assertRaisesRegex(Invalid, "requires review_to"):
            compile_policy(raw)
        rule["review_to"] = "public"
        self._use_policy(raw)
        flow, _ = self.path()
        held = self.mediator.emit("planner", flow, "file", "review", {"text": "Approved catalog entry"})
        self.assertEqual(held["status"], "gated")
        preview = self.mediator.inspect_review("reviewer", held["message"])
        self.mediator.review("reviewer", held["message"], preview["body_hash"], True)
        self.assertEqual(self.mediator.receive("archive", held["message"])["body"], preview["body"])
        reviewed = [row["event"]["fields"] for row in self.state.export()
                    if row["event"]["kind"] == "review_completed"][0]
        self.assertEqual(reviewed["review"]["prior_sensitivity"], 2)
        self.assertEqual(reviewed["label"]["sensitivity"], 0)

    def test_taint_gate_preserves_enforcement_floor_after_approval(self):
        raw = yaml.safe_load((ROOT / "config" / "walkthrough.yaml").read_text())
        raw["edges"]["entry"].update(on_taint="gate", reviewer="reviewer", checkpoint=False)
        self._use_policy(raw)
        self.scores.scores["judge"] = .99
        flow, held = self.entry()
        self.assertEqual(held["status"], "gated")
        preview = self.mediator.inspect_review("reviewer", held["message"])
        self.mediator.review("reviewer", held["message"], preview["body_hash"], True)
        self.mediator.receive("triage", held["message"])
        blocked = self.mediator.emit("triage", flow, "handoff", "outward", {
            "kind": "message", "messageId": "reviewed-note", "parts": [{"kind": "text", "text": "Catalog entry"}],
        })
        self.assertEqual(blocked["status"], "blocked")
        _, observations = self.state.inspection_evidence_since(0)
        self.assertEqual(observations, [("entry", True, self.policy.detector.judge)])

    def test_configured_redactor_can_handle_high_taint(self):
        raw = yaml.safe_load((ROOT / "config" / "walkthrough.yaml").read_text())
        raw["edges"]["entry"].update(
            mandatory=True, on_taint="redact", redact_fields=["notice"], redact_to="public",
        )
        self._use_policy(raw)
        self.scores.scores["judge"] = .99
        _, notification = self.entry()
        self.assertEqual(notification["status"], "queued")
        self.assertEqual(self.mediator.receive("triage", notification["message"])["body"],
                         {"notice": "[redacted]"})
        frame = next(row["event"]["fields"] for row in self.state.export()
                     if row["event"]["kind"] == "message_decision")
        self.assertEqual(frame["action"], "redact")
        self.assertGreaterEqual(frame["label"]["floor"], self.policy.detector.threshold)

    def test_managed_memory_requires_the_mcp_codec(self):
        raw = yaml.safe_load((ROOT / "config" / "walkthrough.yaml").read_text())
        raw["capabilities"].append("memory.write")
        raw["nodes"]["planner"]["grants"].append("memory.write")
        raw["nodes"]["memory"] = {"type": "M", "identity": "spiffe://agentguard.local/memory"}
        edge = {
            "source": "planner", "target": "memory", "codec": "openai-tool",
            "p": .5, "q": .9, "cost": 2, "latency_ms": 1, "operations": {"put": ["memory.write"]},
        }
        raw["edges"]["memory_request"] = edge
        self.assertNotIn("memory", compile_policy(raw).managed_memories)
        for mapping in ({}, {"put": "write"}):
            with self.subTest(mapping=mapping), self.assertRaisesRegex(
                Invalid, "memory_operations on memory_request requires the MCP codec",
            ):
                edge["memory_operations"] = mapping
                compile_policy(raw)
        edge["codec"] = "mcp"
        self.assertIn("memory", compile_policy(raw).managed_memories)

    def _use_memory_policy(self, *, max_pending_reviews=None, **result_options):
        raw = yaml.safe_load((ROOT / "config" / "walkthrough.yaml").read_text())
        if max_pending_reviews is not None:
            raw["limits"]["max_pending_reviews"] = max_pending_reviews
        raw["capabilities"].extend(["fixture.write", "fixture.extra"])
        raw["nodes"]["reviewer"]["grants"].append("fixture.write")
        raw["nodes"]["reviewer"]["prior"] = .22
        raw["nodes"]["planner"]["grants"].extend(["fixture.write", "fixture.extra"])
        raw["nodes"]["operator"] = {
            "type": "H", "identity": "spiffe://agentguard.local/operator",
            "grants": ["fixture.read", "fixture.extra"],
        }
        raw["nodes"]["memory"] = {
            "type": "M", "identity": "spiffe://agentguard.local/memory",
            "grants": ["fixture.read", "fixture.extra"],
        }
        base_edge = {"p": .5, "q": .9, "cost": 2, "latency_ms": 1}
        raw["edges"]["operator_input"] = {
            **base_edge, "source": "operator", "target": "planner", "codec": "json", "operations": {"message": []},
        }
        raw["edges"]["memory_request"] = {
            **base_edge, "source": "planner", "target": "memory", "codec": "mcp",
            "operations": {"put": ["fixture.write"], "get": ["fixture.read"]},
            "memory_operations": {"put": "write", "get": "read"},
        }
        raw["edges"]["memory_result"] = {
            **base_edge, "source": "memory", "target": "planner", "codec": "json", "operations": {"message": []},
            **result_options,
        }
        self._use_policy(raw)

    def test_memory_reply_inherits_the_pinned_write_across_flows(self):
        self._use_memory_policy()
        url = self._running(gateway_server(self.mediator, ("127.0.0.1", 0), self._tls("gateway", server_tls)))
        writer, reader, agent, memory = (
            GatewayClient(url, self._tls(f"node-{name}", client_tls))
            for name in ("reviewer", "operator", "planner", "memory")
        )

        def mcp(name, arguments):
            return {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": name, "arguments": arguments}}

        def write(request_id, value):
            flow = writer.open(request_id)
            seed = writer.send(flow, "trusted", "start", {"text": "Catalog update"})
            agent.receive(seed["message"])
            note = agent.send(flow, "memory_request", "write", mcp("put", {"key": "catalog", "value": value}))
            memory.receive(note["message"])
            writer.call("/v1/flows/close", {"flow": flow})
            return note["message"]

        first_write = write("initial-write", {"generation": 1})
        read_flow = reader.open("reader-flow")
        seed = reader.send(read_flow, "operator_input", "start", {"text": "Catalog request"})
        agent.receive(seed["message"])
        lookup = agent.send(read_flow, "memory_request", "lookup", mcp("get", {"key": "catalog"}))
        with self.assertRaises(Forbidden):
            memory.memory_reply(lookup["message"], "memory_result", "reply")
        memory.receive(lookup["message"])
        self.assertNotEqual(write("replacement-write", {"generation": 2}), first_write)
        memory.receive(lookup["message"])
        with self.assertRaises(Forbidden):
            memory.send(read_flow, "memory_result", "ordinary-message", {"value": {"generation": 2}})
        result = memory.memory_reply(lookup["message"], "memory_result", "reply")
        self.assertEqual(result, memory.memory_reply(lookup["message"], "memory_result", "reply"))
        self.assertEqual(agent.receive(result["message"])["body"],
                         {"key": "catalog", "found": True, "value": {"generation": 1}})
        evidence = next(row["event"]["fields"] for row in self.state.export()
                        if row["event"]["kind"] == "message_decision"
                        and row["event"]["fields"]["id"] == result["message"])
        self.assertEqual(evidence["memory_read"], lookup["message"])
        self.assertCountEqual(evidence["parents"], [lookup["message"], first_write])
        self.assertEqual(evidence["label"]["sensitivity"], 2)
        self.assertEqual(evidence["label"]["capabilities"], ["fixture.read"])
        self.assertCountEqual(evidence["label"]["provenance"], ["reviewer", "operator", "planner", "memory"])
        self.assertAlmostEqual(evidence["label"]["floor"], .2278)

    @staticmethod
    def _catalog_command(name, arguments):
        return {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": name, "arguments": arguments}}

    def _write_catalog(self, request, generation):
        flow = self.mediator.open_flow("reviewer", request)["flow"]
        seed = self.mediator.emit("reviewer", flow, "trusted", "start", {"text": "Catalog update"})
        self.mediator.receive("planner", seed["message"])
        note = self.mediator.emit("planner", flow, "memory_request", "write",
                                  self._catalog_command("put", {"key": "catalog", "value": generation}))
        self.mediator.receive("memory", note["message"])
        return flow

    def _read_catalog(self, request):
        flow = self.mediator.open_flow("operator", request)["flow"]
        seed = self.mediator.emit("operator", flow, "operator_input", "start", {"text": "Catalog request"})
        self.mediator.receive("planner", seed["message"])
        lookup = self.mediator.emit("planner", flow, "memory_request", "read",
                                    self._catalog_command("get", {"key": "catalog"}))
        self.mediator.receive("memory", lookup["message"])
        return lookup["message"]

    def _reply_with_catalog(self, read, request="reply"):
        return self.mediator.memory_reply("memory", read, "memory_result", request)

    def _revoke_catalog_writer(self, flow):
        self.scores.scores["judge"] = .99
        self.assertEqual(self.lookup(flow)["status"], "blocked")
        self.scores.scores["judge"] = .1

    def test_catalog_drops_revoked_versions_and_blocks_pending_replies(self):
        self._use_memory_policy()
        writer = self._write_catalog("revoked-writer", 1)
        read = self._read_catalog("pinned-read")
        reply = self._reply_with_catalog(read)
        self.assertEqual(self.mediator.inbox("planner", 1), [
            {"message": reply["message"], "flow": reply["flow"]},
        ])

        self._revoke_catalog_writer(writer)
        self.assertFalse(self.mediator.inbox("planner", 8))
        with self.assertRaisesRegex(Conflict, "stored memory version was revoked"):
            self._reply_with_catalog(read)
        with self.assertRaisesRegex(Conflict, "stored memory version was revoked"):
            self.mediator.receive("planner", reply["message"])

        missed = self._reply_with_catalog(self._read_catalog("read-after-revocation"))
        self.assertEqual(self.mediator.receive("planner", missed["message"])["body"],
                         {"key": "catalog", "found": False})
        replacement = self._write_catalog("replacement-writer", 2)
        self.mediator.close_flow("reviewer", replacement)
        fresh = self._reply_with_catalog(self._read_catalog("read-after-replacement"))
        self.assertEqual(self.mediator.inbox("planner", 1), [
            {"message": fresh["message"], "flow": fresh["flow"]},
        ])
        self.assertEqual(self.mediator.receive("planner", fresh["message"])["body"],
                         {"key": "catalog", "found": True, "value": 2})
        with self.assertRaisesRegex(Conflict, "stored memory version was revoked"):
            self._reply_with_catalog(read, "retry-after-replacement")

    def test_revocation_during_memory_reply_inspection_prevents_commit(self):
        self._use_memory_policy(mandatory=True)
        writer = self._write_catalog("in-flight-writer", 1)
        read = self._read_catalog("in-flight-read")
        replacement = self._write_catalog("healthy-replacement", 2)
        self.mediator.close_flow("reviewer", replacement)
        started, proceed = Event(), Event()
        inspect = self.mediator.detector.inspect

        def inspect_with_barrier(payload, mandatory):
            if payload == canonical({"key": "catalog", "found": True, "value": 1}):
                started.set()
                if not proceed.wait(timeout=5):
                    raise AssertionError("catalog inspection did not resume")
            return inspect(payload, mandatory)

        with (patch.object(self.mediator.detector, "inspect", side_effect=inspect_with_barrier),
              ThreadPoolExecutor(max_workers=1) as pool):
            pending = pool.submit(self._reply_with_catalog, read)
            try:
                self.assertTrue(started.wait(timeout=5))
                self._revoke_catalog_writer(writer)
            finally:
                proceed.set()
            with self.assertRaisesRegex(Conflict, "stored memory version was revoked"):
                pending.result(timeout=5)
        self.assertFalse(self.mediator.inbox("planner", 8))
        fresh = self._reply_with_catalog(self._read_catalog("read-after-interruption"))
        self.assertEqual(self.mediator.receive("planner", fresh["message"])["body"]["value"], 2)

    def test_revoked_memory_reply_cannot_be_reviewed_and_frees_review_capacity(self):
        self._use_memory_policy(max_pending_reviews=1, reviewer="reviewer", always_review=True)
        writer = self._write_catalog("gated-writer", 1)
        reply = self._reply_with_catalog(self._read_catalog("gated-read"))
        self.assertEqual(self.mediator.list_reviews("reviewer", 1), [reply])
        preview = self.mediator.inspect_review("reviewer", reply["message"])

        self._revoke_catalog_writer(writer)
        self.assertFalse(self.mediator.list_reviews("reviewer", 1))
        with self.assertRaisesRegex(Conflict, "stored memory version was revoked"):
            self.mediator.inspect_review("reviewer", reply["message"])
        with self.assertRaisesRegex(Conflict, "stored memory version was revoked"):
            self.mediator.review("reviewer", reply["message"], preview["body_hash"], True)

        fresh = self._reply_with_catalog(self._read_catalog("safe-gated-read"))
        self.assertEqual(self.mediator.list_reviews("reviewer", 1), [fresh])
        self.assertEqual(self.mediator.inspect_review("reviewer", fresh["message"])["body"],
                         {"key": "catalog", "found": False})

    def test_replayed_memory_reply_cannot_return_a_revoked_write(self):
        self._use_memory_policy(checkpoint=True)
        writer = self._write_catalog("checkpoint-writer", 1)
        reply = self._reply_with_catalog(self._read_catalog("checkpoint-read"))
        self.mediator.receive("planner", reply["message"])
        self._revoke_catalog_writer(reply["flow"])
        replay = self.mediator.replay("reviewer", reply["message"], "reviewed-replay")

        self._revoke_catalog_writer(writer)
        with self.assertRaisesRegex(Conflict, "stored memory version was revoked"):
            self.mediator.receive("planner", replay["message"])
        with self.assertRaisesRegex(Conflict, "stored memory version was revoked"):
            self.mediator.replay("reviewer", reply["message"], "another-replay")
        self.assertFalse(self.mediator.inbox("planner", 1))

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

    def test_controller_wakes_for_full_solve_before_the_round_interval(self):
        args = Namespace(rounds=2, interval=60, resolve_interval=30, state=self.state.path,
                         signing_key=self.pki / "audit.key", slots=2, eta=1, delta=.2, ema=.2, samples=10, seed=17)
        clock = 0.0
        sleeps = []

        def wait(seconds):
            nonlocal clock
            sleeps.append(seconds)
            clock += seconds

        with (patch.object(cli.time, "monotonic", side_effect=lambda: clock),
              patch.object(cli.time, "sleep", side_effect=wait), patch.object(cli, "emit_json") as output):
            cli._adapt(args, self.policy)
        self.assertEqual(sleeps, [30, 30])
        self.assertEqual([call.args[0]["resolve_trigger"] for call in output.call_args_list], ["periodic", "periodic"])
        self.assertEqual(self.state.placement()[0], 2)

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
