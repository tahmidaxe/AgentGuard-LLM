"""Transactional mediation state and a signed, exportable provenance chain."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from .crypto import Signer
from .domain import Conflict, Invalid, Rates, canonical, digest, parse_json
from .placement import Feasibility
from .policy import Policy

GENESIS = "0" * 64
AUDIT_CONTEXT = "agentguard/audit/v1"
FRAME_CONTEXT = "agentguard/message/v1"
SCHEMA = """
CREATE TABLE IF NOT EXISTS metadata (
    name TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS placement (
    revision INTEGER PRIMARY KEY,
    edges BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS flows (
    id TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    request TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked', 'closed')),
    replay_of TEXT REFERENCES flows(id),
    UNIQUE(owner, request)
);
CREATE TABLE IF NOT EXISTS nodes (
    id TEXT PRIMARY KEY,
    flags INTEGER NOT NULL DEFAULT 0,
    frozen INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY,
    flow TEXT NOT NULL REFERENCES flows(id),
    sender TEXT NOT NULL,
    recipient TEXT NOT NULL,
    request TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('queued', 'gated', 'blocked', 'rejected')),
    reviewer TEXT,
    delivered INTEGER NOT NULL DEFAULT 0,
    body BLOB,
    frame BLOB NOT NULL,
    signature TEXT NOT NULL,
    UNIQUE(flow, sender, request)
);
CREATE INDEX IF NOT EXISTS inbox ON messages(recipient, status, delivered, flow);
CREATE INDEX IF NOT EXISTS lineage ON messages(flow, recipient, delivered);
CREATE INDEX IF NOT EXISTS reviews ON messages(reviewer, status);
CREATE TABLE IF NOT EXISTS memory_items (
    node TEXT NOT NULL REFERENCES nodes(id),
    item_key TEXT NOT NULL,
    write_message TEXT NOT NULL REFERENCES messages(id),
    PRIMARY KEY(node, item_key)
);
CREATE TABLE IF NOT EXISTS memory_reads (
    request_message TEXT PRIMARY KEY REFERENCES messages(id),
    write_message TEXT REFERENCES messages(id)
);
CREATE TABLE IF NOT EXISTS audit (
    sequence INTEGER PRIMARY KEY,
    previous TEXT NOT NULL,
    entry BLOB NOT NULL,
    hash TEXT NOT NULL UNIQUE,
    signature TEXT NOT NULL
);
"""


def timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _memory_read_id(frame: bytes) -> str | None:
    # Frames are canonical JSON. Avoid parsing ordinary messages in queue scans.
    if b'"memory_read":' in frame:
        return parse_json(frame).get("memory_read")
    return None


class State:
    def __init__(self, path: str | Path, policy: Policy, signer: Signer):
        self.path = Path(path)
        self.policy = policy
        self.signer = signer
        self.constraints = Feasibility(policy)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connection() as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.executescript(SCHEMA)
        with self.transaction() as connection:
            expected = {"schema": "1", "policy": policy.fingerprint, "key_id": signer.key_id}
            current = dict(connection.execute("SELECT name, value FROM metadata"))
            if current:
                if current != expected:
                    raise Conflict("state belongs to a different schema, policy, or signing key")
            else:
                connection.executemany("INSERT INTO metadata VALUES(?, ?)", expected.items())
                connection.executemany("INSERT INTO nodes(id) VALUES(?)", [(name,) for name in policy.nodes])
                connection.execute("INSERT INTO placement VALUES(0, ?)", (canonical(sorted(policy.mandatory)),))
                self.append(connection, "state_initialized", {**expected, "edges": sorted(policy.mandatory)})

    @contextmanager
    def connection(self):
        connection = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        try:
            connection.row_factory = sqlite3.Row
            connection.create_function("agentguard_memory_read", 1, _memory_read_id, deterministic=True)
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("PRAGMA synchronous=FULL")
            yield connection
        finally:
            connection.close()

    @contextmanager
    def transaction(self, *, write=True):
        with self.connection() as connection:
            connection.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            try:
                yield connection
                connection.commit()
            except BaseException:
                connection.rollback()
                raise

    def append(self, connection, kind: str, fields: dict) -> dict:
        last = connection.execute("SELECT sequence, hash FROM audit ORDER BY sequence DESC LIMIT 1").fetchone()
        sequence, previous = (last["sequence"] + 1, last["hash"]) if last else (1, GENESIS)
        event = {"time": timestamp(), "kind": kind, "fields": fields, "policy": self.policy.fingerprint}
        record = {"sequence": sequence, "previous": previous, "event": event}
        entry_hash = digest(canonical(record))
        signature = self.signer.sign(AUDIT_CONTEXT, {**record, "hash": entry_hash})
        connection.execute("INSERT INTO audit VALUES(?, ?, ?, ?, ?)",
                           (sequence, previous, canonical(event), entry_hash, signature))
        return {**record, "hash": entry_hash, "signature": signature}

    def placement(self, connection=None) -> tuple[int, frozenset[str]]:
        if connection is None:
            with self.transaction(write=False) as snapshot:
                return self.placement(snapshot)
        row = connection.execute("SELECT revision, edges FROM placement ORDER BY revision DESC LIMIT 1").fetchone()
        return row["revision"], frozenset(parse_json(row["edges"]))

    def replace_placement(self, expected_revision: int, edges: Iterable[str], reason: str) -> int:
        ledger = self.constraints.validate(edges)
        with self.transaction() as connection:
            revision, _ = self.placement(connection)
            if revision != expected_revision:
                raise Conflict("placement was updated by another controller")
            revision += 1
            choices = sorted(ledger.selected)
            connection.execute("INSERT INTO placement VALUES(?, ?)", (revision, canonical(choices)))
            self.append(connection, "placement_committed", {
                "revision": revision, "edges": choices, "reason": reason,
                "cost": ledger.cost, "delays_ms": ledger.delay,
            })
            return revision

    def export(self, *, after: int = 0) -> Iterable[dict]:
        with self.transaction(write=False) as connection:
            for row in connection.execute("SELECT * FROM audit WHERE sequence > ? ORDER BY sequence", (after,)):
                yield {
                    "sequence": row["sequence"], "previous": row["previous"],
                    "event": parse_json(row["entry"]), "hash": row["hash"], "signature": row["signature"],
                }

    def inspection_evidence_since(self, sequence: int) -> tuple[int, list[tuple[str, bool, Rates]]]:
        observations = []
        for row in self.export(after=sequence):
            sequence = row["sequence"]
            event = row["event"]
            if event["kind"] == "message_decision":
                details = event["fields"]
                if evidence := details.get("detector"):
                    observations.append((
                        details["edge"], evidence["flagged"], Rates(evidence["alpha"], evidence["beta"]),
                    ))
        return sequence, observations

    def seal_frame(self, value: dict) -> tuple[bytes, str]:
        return canonical(value), self.signer.sign(FRAME_CONTEXT, value)

    def read_frame(self, row) -> dict:
        frame = parse_json(row["frame"])
        self.signer.verify(FRAME_CONTEXT, frame, row["signature"])
        if (frame["id"] != row["id"] or frame["flow"] != row["flow"]
                or frame["source"] != row["sender"] or frame["target"] != row["recipient"]
                or frame["status"] != row["status"] or frame["reviewer"] != row["reviewer"]
                or frame["request_hash"] != row["request_hash"]
                or frame["policy"] != self.policy.fingerprint
                or (row["body"] is not None and digest(row["body"]) != frame["body_hash"])):
            raise Invalid("stored message does not match its signed context")
        if row["status"] in {"queued", "gated"} and row["body"] is None:
            raise Invalid("deliverable message is missing its signed body")
        return frame


def verify_audit(records: Iterable[dict], signer: Signer) -> dict:
    sequence, previous, policy = 0, GENESIS, None
    for record in records:
        expected_fields = {"sequence", "previous", "event", "hash", "signature"}
        if not isinstance(record, dict) or record.keys() != expected_fields:
            raise Invalid("invalid audit record shape")
        if type(record["sequence"]) is not int or record["sequence"] != sequence + 1:
            raise Invalid("audit sequence gap")
        if record["previous"] != previous:
            raise Invalid("audit hash-chain gap")
        content = {name: record[name] for name in ("sequence", "previous", "event")}
        if digest(canonical(content)) != record["hash"]:
            raise Invalid("audit record hash mismatch")
        signer.verify(AUDIT_CONTEXT, {**content, "hash": record["hash"]}, record["signature"])
        event = record["event"]
        if not isinstance(event, dict) or not isinstance(event.get("policy"), str):
            raise Invalid("audit event lacks a policy fingerprint")
        if policy is not None and policy != event["policy"]:
            raise Invalid("audit records use different policies")
        policy = event["policy"]
        sequence = record["sequence"]
        previous = record["hash"]
    if not sequence:
        raise Invalid("audit export is empty")
    return {"records": sequence, "head": previous, "policy": policy, "key_id": signer.key_id}
