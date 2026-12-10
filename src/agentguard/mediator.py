"""AgentGuard's trusted message, containment, and review entry points."""

from __future__ import annotations

from dataclasses import replace
from uuid import uuid4

from .codecs import Payload, decode, redact
from .detection import Detector, Evidence
from .domain import Action, Conflict, Forbidden, Invalid, Label, Unavailable, canonical, digest, identifier, parse_json
from .store import State


_READABLE_MEMORY_REPLY = """
NOT EXISTS (
    SELECT 1 FROM memory_reads r
    JOIN messages w ON w.id=r.write_message
    JOIN flows wf ON wf.id=w.flow
    WHERE r.request_message=agentguard_memory_read(m.frame)
      AND wf.status='revoked'
)
"""


class Mediator:
    def __init__(self, state: State, detector: Detector):
        self.state, self.detector = state, detector
        self.policy = state.policy

    def _node(self, actor: str):
        if actor not in self.policy.nodes:
            raise Forbidden("unrecognized workload")
        return self.policy.nodes[actor]

    def _flow(self, connection, flow: str, *, active=True):
        row = connection.execute("SELECT * FROM flows WHERE id=?", (flow,)).fetchone()
        if row is None:
            raise Forbidden("flow unavailable")
        if active and row["status"] != "active":
            raise Conflict("flow is no longer active")
        return row

    def _available(self, connection, actor: str):
        self._node(actor)
        if connection.execute("SELECT frozen FROM nodes WHERE id=?", (actor,)).fetchone()["frozen"]:
            raise Forbidden("workload is frozen")

    def open_flow(self, actor: str, request: str) -> dict:
        identifier(request, "request id")
        if not self._node(actor).origin:
            raise Forbidden("workload cannot originate flows")
        with self.state.transaction() as connection:
            self._available(connection, actor)
            row = connection.execute(
                "SELECT id, status, replay_of FROM flows WHERE owner=? AND request=?", (actor, request)
            ).fetchone()
            if row is not None:
                if row["replay_of"] is not None:
                    raise Conflict("request already identifies a replay")
                return {"flow": row["id"], "status": row["status"]}
            flow = uuid4().hex
            connection.execute("INSERT INTO flows VALUES (?, ?, ?, 'active', NULL)", (flow, actor, request))
            self.state.append(connection, "flow_opened", {"flow": flow, "owner": actor})
        return {"flow": flow, "status": "active"}

    def close_flow(self, actor: str, flow: str) -> dict:
        identifier(flow, "flow id")
        with self.state.transaction() as connection:
            row = self._flow(connection, flow, active=False)
            if row["owner"] != actor:
                raise Forbidden("only the flow owner can close it")
            if row["status"] == "active":
                connection.execute("UPDATE flows SET status='closed' WHERE id=?", (flow,))
                self.state.append(connection, "flow_closed", {"flow": flow, "owner": actor})
                return {"flow": flow, "status": "closed"}
            return {"flow": flow, "status": row["status"]}

    def _load_parents(self, connection, flow: str, actor: str) -> list[dict]:
        return [
            self.state.read_frame(row)
            for row in connection.execute(
                "SELECT * FROM messages WHERE flow=? AND recipient=? AND delivered=1 ORDER BY rowid",
                (flow, actor),
            )
        ]

    def _emit_checks(self, connection, actor, flow, request, request_hash):
        self._available(connection, actor)
        existing = connection.execute(
            "SELECT * FROM messages WHERE flow=? AND sender=? AND request=?", (flow, actor, request)
        ).fetchone()
        if existing:
            previous = self.state.read_frame(existing)
            if previous["request_hash"] != request_hash:
                raise Conflict("request id was already used for a different message")
            return self._receipt(previous), []
        info = self._flow(connection, flow)
        parents = self._load_parents(connection, flow, actor)
        if not parents and info["owner"] != actor:
            raise Forbidden("workload has no delivered context for the flow")
        if not parents and (not self._node(actor).origin or info["replay_of"]):
            raise Forbidden("missing causal inputs")
        return None, parents

    def emit(self, actor: str, flow: str, edge_name: str, request: str, body: dict) -> dict:
        edge = self._channel(actor, edge_name)
        if actor in self.policy.managed_memories:
            raise Forbidden("managed memory replies must reference a delivered read")
        return self._emit(flow, edge, request, body)

    def _channel(self, actor, edge_name):
        self._node(actor)
        identifier(edge_name, "edge name")
        edge = self.policy.edges.get(edge_name)
        if edge is None or edge.source != actor:
            raise Forbidden("workload is not the configured channel sender")
        return edge

    def _emit(self, flow, edge, request, body, *, read_message=None, stored_parent=None):
        actor, edge_name = edge.source, edge.name
        node = self._node(actor)
        identifier(flow, "flow id")
        identifier(request, "request id")
        rule = self.policy.rules[edge_name]
        payload = decode(rule, body, self.policy.max_message_bytes)
        request_fields = [edge_name, digest(payload.encoded)]
        if read_message is not None:
            request_fields.append(read_message)
        request_hash = digest(canonical(request_fields))
        evidence = None
        for _ in range(3):
            with self.state.transaction(write=False) as connection:
                self._memory_version(connection, read_message)
                receipt, _ = self._emit_checks(connection, actor, flow, request, request_hash)
                if receipt:
                    return receipt
                _, inspected = self.state.placement(connection)
            if edge_name in inspected and evidence is None:
                evidence = self.detector.inspect(payload.encoded, edge.mandatory)
            with self.state.transaction() as connection:
                # Inspection can run while another transaction revokes the writer.
                self._memory_version(connection, read_message)
                receipt, parents = self._emit_checks(connection, actor, flow, request, request_hash)
                if receipt:
                    return receipt
                revision, current = self.state.placement(connection)
                if edge_name in current and evidence is None:
                    continue
                applied = evidence if edge_name in current else None
                count = connection.execute("SELECT COUNT(*) FROM messages WHERE flow=?", (flow,)).fetchone()[0]
                if count >= self.policy.max_messages_per_flow:
                    raise Conflict("flow message limit reached")
                if stored_parent is not None and all(parent["id"] != stored_parent["id"] for parent in parents):
                    parents.append(stored_parent)
                label = Label.join(node, (Label.decode(parent["label"]) for parent in parents))
                if applied:
                    label = label.observe(applied.flagged, applied.rates)
                return self._commit_message(
                    connection, flow, request, request_hash, edge, payload, parents, label, revision, applied,
                    read_message=read_message,
                )
        raise Unavailable("placement changed while the message was inspected")

    def _commit_message(self, connection, flow, request, request_hash, edge,
                        payload: Payload, parents, label: Label, revision, evidence: Evidence | None,
                        *, read_message=None):
        rule = self.policy.rules[edge.name]
        body = payload.encoded
        missing = payload.required - label.capabilities
        required_actions = {}
        if label.floor >= self.policy.detector.threshold:
            required_actions[rule.on_taint] = "taint_threshold"
        if missing:
            remediable = rule.reviewer is not None and missing <= rule.review_grants
            action = Action.GATE if remediable else Action.QUARANTINE
            required_actions.setdefault(action, "missing_capability")
        if label.sensitivity > rule.max_sensitivity:
            required_actions.setdefault(rule.on_sensitive, "sensitivity_ceiling")
        if rule.always_review:
            required_actions.setdefault(Action.GATE, "review_required")
        actions = (Action.QUARANTINE, Action.GATE, Action.REDACT)
        action = next((required for required in actions if required in required_actions), Action.PASS)
        reason = required_actions.get(action, "allowed")
        if action is not Action.QUARANTINE and Action.REDACT in required_actions:
            body = redact(rule)
            label = replace(label, sensitivity=min(label.sensitivity, rule.redact_to))
        reviewer = rule.reviewer if action is Action.GATE else None
        if reviewer:
            pending = connection.execute(
                "SELECT COUNT(*) FROM messages m JOIN flows f ON f.id=m.flow "
                "WHERE m.reviewer=? AND m.status='gated' AND f.status='active' "
                f"AND {_READABLE_MEMORY_REPLY}", (reviewer,),
            ).fetchone()[0]
            if pending >= self.policy.max_pending_reviews:
                raise Unavailable("review queue is full")
        status = "gated" if action is Action.GATE else "queued"
        if action is Action.QUARANTINE:
            status = "blocked"
        frame = {
            "id": uuid4().hex, "flow": flow, "policy": self.policy.fingerprint,
            "edge": edge.name, "source": edge.source, "target": edge.target,
            "parents": [parent["id"] for parent in parents], "label": label.encode(),
            "operation": payload.operation, "required": sorted(payload.required),
            "body_hash": digest(body), "request_hash": request_hash, "status": status,
            "action": action.value, "reason": reason, "revision": revision, "reviewer": reviewer,
            "detector": evidence.encode() if evidence else None,
        }
        if read_message is not None:
            frame["memory_read"] = read_message
        self._insert(connection, frame, request, body if status != "blocked" else None)
        self.state.append(connection, "message_decision", frame)
        if status == "blocked":
            self._quarantine(connection, frame)
        return self._receipt(frame)

    def _insert(self, connection, frame: dict, request: str, body: bytes | None):
        encoded, signature = self.state.seal_frame(frame)
        connection.execute(
            "INSERT INTO messages(id, flow, sender, recipient, request, request_hash, status,"
            " reviewer, body, frame, signature) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (frame["id"], frame["flow"], frame["source"], frame["target"], request,
             frame["request_hash"], frame["status"], frame["reviewer"], body, encoded, signature),
        )

    def _quarantine(self, connection, frame):
        connection.execute("UPDATE flows SET status='revoked' WHERE id=?", (frame["flow"],))
        node = connection.execute(
            "UPDATE nodes SET flags=flags+1, frozen=CASE WHEN flags+1>=? THEN 1 ELSE frozen END "
            "WHERE id=? RETURNING flags, frozen", (self.policy.freeze_after, frame["source"]),
        ).fetchone()
        self.state.append(connection, "flow_revoked", {
            "flow": frame["flow"], "message": frame["id"], "emitter": frame["source"],
            "reason": frame["reason"], "flags": node["flags"], "node_frozen": bool(node["frozen"]),
        })

    @staticmethod
    def _receipt(frame: dict) -> dict:
        # Labels, reviewer identity, and detector evidence stay in the trusted plane.
        return {"message": frame["id"], "flow": frame["flow"], "status": frame["status"]}

    def inbox(self, actor: str, limit: int) -> list[dict]:
        with self.state.transaction(write=False) as connection:
            self._available(connection, actor)
            return [
                {"message": row["id"], "flow": row["flow"]}
                for row in connection.execute(
                    "SELECT m.id, m.flow FROM messages m JOIN flows f ON f.id=m.flow "
                    "WHERE m.recipient=? AND m.status='queued' AND m.delivered=0 AND f.status='active' "
                    f"AND {_READABLE_MEMORY_REPLY} "
                    "ORDER BY m.rowid LIMIT ?", (actor, limit),
                )
            ]

    def receive(self, actor: str, message: str) -> dict:
        identifier(message, "message id")
        with self.state.transaction() as connection:
            self._available(connection, actor)
            row = connection.execute(
                "SELECT * FROM messages WHERE id=? AND recipient=? AND status='queued'", (message, actor)
            ).fetchone()
            if row is None:
                raise Forbidden("message unavailable to this workload")
            self._flow(connection, row["flow"])
            frame = self.state.read_frame(row)
            self._memory_version(connection, frame.get("memory_read"))
            if not row["delivered"]:
                if self.policy.rules[frame["edge"]].memory_operations:
                    self._consume_memory(connection, frame, row["body"])
                connection.execute("UPDATE messages SET delivered=1 WHERE id=?", (message,))
                self.state.append(connection, "message_delivered", {
                    "flow": frame["flow"], "message": message, "recipient": actor,
                })
            return {"message": message, "flow": frame["flow"], "edge": frame["edge"],
                    "operation": frame["operation"], "body": parse_json(row["body"])}

    def _memory_command(self, frame, body):
        rule = self.policy.rules[frame["edge"]]
        command = decode(rule, parse_json(body), self.policy.max_message_bytes).memory
        if command is None:
            raise Invalid("message does not contain a managed memory operation")
        return command

    def _consume_memory(self, connection, frame, body):
        command = self._memory_command(frame, body)
        store, message = frame["target"], frame["id"]
        if command.mode == "write":
            connection.execute(
                "INSERT INTO memory_items VALUES(?, ?, ?) ON CONFLICT(node, item_key) "
                "DO UPDATE SET write_message=excluded.write_message", (store, command.key, message),
            )
            self.state.append(connection, "memory_written", {"store": store, "version": message})
        else:
            row = connection.execute(
                "SELECT i.write_message FROM memory_items i JOIN messages w ON w.id=i.write_message "
                "JOIN flows f ON f.id=w.flow WHERE i.node=? AND i.item_key=? AND f.status<>'revoked'",
                (store, command.key),
            ).fetchone()
            version = row["write_message"] if row else None
            connection.execute("INSERT INTO memory_reads VALUES(?, ?)", (message, version))
            self.state.append(connection, "memory_read_bound", {
                "store": store, "request": message, "version": version,
            })

    def _memory_version(self, connection, read_message):
        if read_message is None:
            return None
        row = connection.execute(
            "SELECT r.write_message, f.status FROM memory_reads r "
            "LEFT JOIN messages w ON w.id=r.write_message LEFT JOIN flows f ON f.id=w.flow "
            "WHERE r.request_message=?", (read_message,),
        ).fetchone()
        if row is None:
            raise Invalid("memory reply is missing its read binding")
        if row["status"] == "revoked":
            raise Conflict("stored memory version was revoked")
        return row["write_message"]

    def memory_reply(self, actor: str, message: str, edge_name: str, request: str) -> dict:
        identifier(message, "read message id")
        edge = self._channel(actor, edge_name)
        if actor not in self.policy.managed_memories:
            raise Forbidden("workload is not a managed memory store")
        with self.state.transaction(write=False) as connection:
            read_row = connection.execute(
                "SELECT m.* FROM memory_reads r JOIN messages m ON m.id=r.request_message "
                "WHERE m.id=? AND m.recipient=? AND m.delivered=1", (message, actor),
            ).fetchone()
            if read_row is None:
                raise Forbidden("managed memory read unavailable")
            read = self.state.read_frame(read_row)
            if read["source"] != edge.target:
                raise Forbidden("memory result must return to the requesting workload")
            read_command = self._memory_command(read, read_row["body"])
            if read_command.mode != "read":
                raise Invalid("memory reply requires a read operation")
            version = self._memory_version(connection, message)
            stored = None
            body = {"key": read_command.key, "found": version is not None}
            if version is not None:
                row = connection.execute("SELECT * FROM messages WHERE id=? AND delivered=1", (version,)).fetchone()
                if row is None:
                    raise Invalid("stored memory version is unavailable")
                stored = self.state.read_frame(row)
                write = self._memory_command(stored, row["body"])
                if stored["target"] != actor or write.mode != "write" or write.key != read_command.key:
                    raise Invalid("stored memory version does not match the read")
                body["value"] = write.value
        return self._emit(read["flow"], edge, request, body, read_message=message, stored_parent=stored)

    def list_reviews(self, actor: str, limit: int) -> list[dict]:
        with self.state.transaction(write=False) as connection:
            self._available(connection, actor)
            return [
                self._receipt(self.state.read_frame(row))
                for row in connection.execute(
                    "SELECT m.* FROM messages m JOIN flows f ON f.id=m.flow "
                    "WHERE m.reviewer=? AND m.status='gated' AND f.status='active' "
                    f"AND {_READABLE_MEMORY_REPLY} "
                    "ORDER BY m.rowid LIMIT ?", (actor, limit),
                )
            ]

    def _review_record(self, connection, actor, message, *, pending=True):
        self._available(connection, actor)
        row = connection.execute("SELECT * FROM messages WHERE id=? AND reviewer=?", (message, actor)).fetchone()
        if row is None:
            raise Forbidden("review unavailable to this workload")
        frame = self.state.read_frame(row)
        if pending and row["status"] != "gated":
            raise Conflict("review is no longer pending")
        label = Label.decode(frame["label"])
        original_level = frame.get("review", {}).get("prior_sensitivity", label.sensitivity)
        if original_level > self._node(actor).clearance:
            raise Forbidden("reviewer clearance is below the message sensitivity")
        self._memory_version(connection, frame.get("memory_read"))
        return row, frame, label

    def inspect_review(self, actor: str, message: str) -> dict:
        identifier(message, "message id")
        with self.state.transaction(write=False) as connection:
            row, frame, _ = self._review_record(connection, actor, message)
            self._flow(connection, row["flow"])
            return {**self._receipt(frame), "body": parse_json(row["body"]),
                    "body_hash": frame["body_hash"], "operation": frame["operation"]}

    def review(self, actor: str, message: str, body_hash: str, approve: bool) -> dict:
        identifier(message, "message id")
        if type(approve) is not bool:
            raise Invalid("review approval must be a boolean")
        with self.state.transaction() as connection:
            row, frame, label = self._review_record(connection, actor, message, pending=False)
            if frame["body_hash"] != body_hash:
                raise Conflict("review digest does not match the held body")
            if row["status"] != "gated":
                if frame.get("review", {}).get("approved") is approve:
                    return self._receipt(frame)
                raise Conflict("review is no longer pending")
            self._flow(connection, row["flow"])
            rule = self.policy.rules[frame["edge"]]
            required = frozenset(frame["required"])
            if approve:
                grants = required - label.capabilities
                if not grants <= rule.review_grants:
                    raise Forbidden("review cannot grant the requested capability")
                level = label.sensitivity
                if level > rule.max_sensitivity:
                    if rule.review_to is None:
                        raise Forbidden("the edge has no sensitivity declassification rule")
                    level = rule.review_to
                amended = replace(label, capabilities=label.capabilities | grants, sensitivity=level)
                frame["label"] = amended.encode()
            frame["review"] = {"actor": actor, "approved": approve, "prior_sensitivity": label.sensitivity}
            frame["status"] = "queued" if approve else "rejected"
            frame["action"] = Action.PASS.value if approve else Action.DENY.value
            encoded, signature = self.state.seal_frame(frame)
            connection.execute(
                "UPDATE messages SET status=?, body=?, frame=?, signature=? WHERE id=?",
                (frame["status"], row["body"] if approve else None, encoded, signature, message),
            )
            self.state.append(connection, "review_completed", frame)
            return self._receipt(frame)

    def replay(self, actor: str, checkpoint: str, request: str) -> dict:
        identifier(checkpoint, "checkpoint id")
        identifier(request, "request id")
        reviewer = self._node(actor)
        if "flow.replay" not in reviewer.grants or reviewer.kind.value != "H":
            raise Forbidden("checkpoint replay requires a human reviewer with replay authority")
        with self.state.transaction() as connection:
            self._available(connection, actor)
            row = connection.execute("SELECT * FROM messages WHERE id=? AND delivered=1", (checkpoint,)).fetchone()
            if row is None:
                raise Forbidden("checkpoint unavailable")
            source = self.state.read_frame(row)
            label = Label.decode(source["label"])
            rule = self.policy.rules[source["edge"]]
            if not rule.checkpoint or label.sensitivity > reviewer.clearance:
                raise Forbidden("checkpoint is outside the reviewer's replay policy")
            if self._flow(connection, source["flow"], active=False)["status"] != "revoked":
                raise Conflict("only a revoked flow can be replayed")
            self._memory_version(connection, source.get("memory_read"))
            prior = connection.execute(
                "SELECT id FROM flows WHERE owner=? AND request=?", (actor, request)
            ).fetchone()
            if prior:
                record = connection.execute("SELECT * FROM messages WHERE flow=? ORDER BY rowid LIMIT 1",
                                            (prior["id"],)).fetchone()
                if record and self.state.read_frame(record).get("checkpoint") == checkpoint:
                    return self._receipt(self.state.read_frame(record))
                raise Conflict("request id already identifies a different flow")
            self._available(connection, source["target"])
            flow = uuid4().hex
            connection.execute("INSERT INTO flows VALUES (?, ?, ?, 'active', ?)",
                               (flow, actor, request, source["flow"]))
            frame = {
                **source, "id": uuid4().hex, "flow": flow, "parents": [checkpoint],
                "checkpoint": checkpoint, "reason": "checkpoint_replay", "detector": None,
                "request_hash": digest(canonical([checkpoint, request])),
            }
            self._insert(connection, frame, request, row["body"])
            self.state.append(connection, "checkpoint_replayed", {"reviewer": actor, "frame": frame})
            return self._receipt(frame)

    def thaw(self, actor: str, node_name: str) -> dict:
        reviewer = self._node(actor)
        self._node(node_name)
        if reviewer.kind.value != "H" or "node.thaw" not in reviewer.grants:
            raise Forbidden("thaw requires an authorized human reviewer")
        with self.state.transaction() as connection:
            self._available(connection, actor)
            connection.execute("UPDATE nodes SET frozen=0, flags=0 WHERE id=?", (node_name,))
            self.state.append(connection, "node_thawed", {"reviewer": actor, "node": node_name})
        return {"node": node_name, "frozen": False}
