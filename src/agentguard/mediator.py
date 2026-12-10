"""AgentGuard's trusted message, containment, and review entry points."""

from __future__ import annotations

from dataclasses import replace
from uuid import uuid4

from .codecs import Payload, decode, redact
from .detection import Detector, Evidence
from .domain import Action, Conflict, Forbidden, Invalid, Label, Unavailable, canonical, digest, identifier, parse_json
from .store import State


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
        node = self._node(actor)
        identifier(flow, "flow id")
        identifier(edge_name, "edge name")
        identifier(request, "request id")
        edge = self.policy.edges.get(edge_name)
        if edge is None or edge.source != actor:
            raise Forbidden("workload is not the configured channel sender")
        rule = self.policy.rules[edge_name]
        payload = decode(rule, body, self.policy.max_message_bytes)
        request_hash = digest(canonical([edge_name, digest(payload.encoded)]))
        evidence = None
        for _ in range(3):
            with self.state.transaction(write=False) as connection:
                receipt, _ = self._emit_checks(connection, actor, flow, request, request_hash)
                if receipt:
                    return receipt
                _, inspected = self.state.placement(connection)
            if edge_name in inspected and evidence is None:
                evidence = self.detector.inspect(payload.encoded, edge.mandatory)
            with self.state.transaction() as connection:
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
                label = Label.join(node, (Label.decode(parent["label"]) for parent in parents))
                if applied:
                    label = label.observe(applied.flagged, applied.rates)
                return self._commit_message(
                    connection, flow, request, request_hash, edge, payload, parents, label, revision, applied
                )
        raise Unavailable("placement changed while the message was inspected")

    def _commit_message(self, connection, flow, request, request_hash, edge,
                        payload: Payload, parents, label: Label, revision, evidence: Evidence | None):
        rule = self.policy.rules[edge.name]
        body = payload.encoded
        missing = payload.required - label.capabilities
        reason = "allowed"
        if label.floor >= self.policy.detector.threshold:
            action, reason = Action.QUARANTINE, "taint_threshold"
        elif missing and (not rule.reviewer or not missing <= rule.review_grants):
            action, reason = Action.QUARANTINE, "missing_capability"
        elif label.sensitivity > rule.max_sensitivity:
            action, reason = rule.on_sensitive, "sensitivity_ceiling"
            if action is Action.REDACT:
                body = redact(rule)
                label = replace(label, sensitivity=rule.redact_to)
                if missing or rule.always_review:
                    action, reason = Action.GATE, "review_required_after_redaction"
        elif rule.always_review or missing:
            action, reason = Action.GATE, "review_required"
        else:
            action = Action.PASS
        reviewer = rule.reviewer if action is Action.GATE else None
        if reviewer:
            pending = connection.execute(
                "SELECT COUNT(*) FROM messages m JOIN flows f ON f.id=m.flow "
                "WHERE m.reviewer=? AND m.status='gated' AND f.status='active'", (reviewer,),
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
            if not row["delivered"]:
                connection.execute("UPDATE messages SET delivered=1 WHERE id=?", (message,))
                self.state.append(connection, "message_delivered", {
                    "flow": frame["flow"], "message": message, "recipient": actor,
                })
            return {"message": message, "flow": frame["flow"], "edge": frame["edge"],
                    "operation": frame["operation"], "body": parse_json(row["body"])}

    def list_reviews(self, actor: str, limit: int) -> list[dict]:
        with self.state.transaction(write=False) as connection:
            self._available(connection, actor)
            return [
                self._receipt(self.state.read_frame(row))
                for row in connection.execute(
                    "SELECT m.* FROM messages m JOIN flows f ON f.id=m.flow "
                    "WHERE m.reviewer=? AND m.status='gated' AND f.status='active' "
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
        if original_level > self._node(actor).sensitivity:
            raise Forbidden("reviewer clearance is below the message sensitivity")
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
            if not rule.checkpoint or label.sensitivity > reviewer.sensitivity:
                raise Forbidden("checkpoint is outside the reviewer's replay policy")
            if self._flow(connection, source["flow"], active=False)["status"] != "revoked":
                raise Conflict("only a revoked flow can be replayed")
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
