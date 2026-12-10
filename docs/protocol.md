# Protocol and design

| Manuscript component | Implementation |
| --- | --- |
| In-path mediation | Infer causal parents from messages made available to the emitter in the current flow. Sign the outgoing label with its body hash and policy fingerprint. |
| Provenance and sensitivity | Union the causal provenance with the emitter. Join confidentiality levels upward. |
| Capabilities | Intersect input capabilities with the emitter’s static grant. Parse each operation using the edge’s codec and allowlist. |
| Semantic taint | Join both tracks using noisy-OR. Update the posterior with selected detector likelihoods. Preserve the floor when the posterior falls. |
| Containment | Commit the blocked decision and flow revocation together. Refuse later delivery on every branch. Escalate repeated flags to a node freeze. |
| Human review and recovery | Bind decisions to the exact held body and policy-scoped reviewer. Apply bounded declassification and allow a reviewer to fork a revoked flow from an eligible checkpoint. |
| Offline placement | Use both lazy-greedy passes on shared realizations and enforce compute, per-flow delay, and mandatory edges. |
| Online placement | Commit a versioned decision, update edge beliefs from evidence, and learn multiplicative weights over feasible slots. Warm-start from a fresh solve when drift exceeds the bound. |

## Trust and consistency

The gateway maps one authenticated URI SAN to a node in policy. Workload requests cannot supply sender, capability, taint, or parent fields. Only configured ingress or human origins may open flows. Other workloads gain authority to emit after a delivery to their authenticated identity. For each emission, the gateway joins every input message made available to the emitter in the flow. This conservative choice can give correlated inputs more weight than precise application-level causal attribution.

Isolate model context, tool state, and memory by flow. Shared mutable state can create causal relationships outside the gateway. Cluster or host network policy must make the gateway the sole inter-workload path. A privileged tool adapter must validate arguments and authorize execution only after it receives a message on its configured channel. A tool should deduplicate effects by message ID.

The database and signing key are trusted. Signed message contexts bind the body hash, envelope metadata, and labels. Exported audit records omit plaintext bodies but contain deployment metadata. The durable mailboxes and review queue store payloads. Apply storage encryption and retention according to deployment policy. Store verified audit heads independently and supply a pinned head using `audit-verify --expected-head` when checking for truncation.

A delivery commits before the gateway sends its HTTPS response. Revocation stops later delivery transactions. A response already released can still arrive. Retrying the same receive is idempotent while the flow is active. SQLite WAL and compare-and-swap placement revisions let the controller and gateway share consistent local state.

## Workload API

All routes accept HTTPS POST with mutual TLS, one configured URI SAN per client certificate, and one JSON request body with Content-Length. Labels stay in the trusted plane.

| Route | Request | Result |
| --- | --- | --- |
| /v1/health | {} | Readiness and backend inspection mode |
| /v1/flows/open | {"request":"run-017"} | New or existing flow ID and status |
| /v1/flows/close | {"flow":"<id>"} | Status after the owner closes an active flow |
| /v1/messages/send | {"flow":"<id>","edge":"entry","request":"hop-0","body":{"text":"Fixture status"}} | Message ID, flow ID, and disposition |
| /v1/messages/inbox | {"limit":32} | Recipient’s pending message IDs |
| /v1/messages/receive | {"message":"<id>"} | Body, operation, edge, and flow ID |
| /v1/reviews/list | {"limit":32} | Pending items assigned to the reviewer |
| /v1/reviews/inspect | {"message":"<id>"} | Held body and exact digest, subject to reviewer clearance |
| /v1/reviews/decide | {"message":"<id>","body_hash":"<sha256>","approve":true} | Queued or rejected disposition |
| /v1/flows/replay | {"checkpoint":"<id>","request":"replay-1"} | New flow and checkpoint message |
| /v1/nodes/thaw | {"node":"external"} | Updated freeze state |

The JSON codec has the fixed message operation. A2A-style messages support text parts. The OpenAI-style codec accepts one function call with a JSON object encoded in its arguments. The MCP codec supports JSON-RPC tools/call with a named operation and object arguments. These are application envelopes carried by the gateway. A client that speaks full A2A, MCP, or gRPC transport needs a transport adapter around the gateway API.

Request IDs are scoped by sender and flow. Reusing an ID with a different edge or body returns HTTP 409. A detector timeout leaves the message uncommitted so the request can be retried. Review queues, per-flow message counters, and HTTP concurrency have operator limits.

The built-in redactor replaces a body with fixed placeholders. A reviewer can authorize the exact held body under the edge’s grant and sensitivity limits. Review and replay preserve the taint floor. Replay is restricted to configured unprivileged checkpoints delivered to agents. A new flow ID links back to the revoked flow.

## Placement semantics

The simulator draws independent propagation and catch coins per edge. Each realization uses breadth-first propagation and records catching live crossings. Under the paper’s placement objective, a sink reached at the same hop as a catch still incurs damage. The live gateway checks the message before making it available to the recipient.

The auditor can reconstruct placement revisions from the signed chain. The objective stores one sparse avoided-damage column per edge and uses maximum coverage on each shared realization. Latency feasibility applies to the configured task paths. We derive the approximation and regret results under the budget-only and cardinality assumptions stated in our paper. The live controller uses posterior-derived beliefs as a prioritization heuristic.

The GPU workload reports its host inventory alongside benign utility, throughput, and latency. Retain the generated topology, placement revision, model snapshot revisions, and signed audit head with each run.
