# Protocol and design

| Manuscript component | Implementation |
| --- | --- |
| In-path mediation | Infer causal parents from the emitter’s delivered inputs and the stored version used for a memory result. Sign the outgoing label with its body hash and policy fingerprint. |
| Provenance and sensitivity | Union the causal provenance with the emitter. Join the confidentiality levels of the inputs. |
| Capabilities | Intersect input capabilities with the emitter’s static grant. Parse each operation using the edge’s codec and allowlist. |
| Semantic taint | Join both tracks using noisy-OR. Update the posterior with selected detector likelihoods. Preserve the floor when the posterior falls. |
| Containment | Commit the blocked decision and flow revocation together. Refuse later delivery on every branch. Escalate repeated flags to a node freeze. |
| Human review and recovery | Bind decisions to the exact held body and policy-scoped reviewer. Apply bounded declassification and allow a reviewer to fork a revoked flow from an eligible checkpoint. |
| Offline placement | Use both lazy-greedy passes on shared realizations and enforce compute, per-flow delay, and mandatory edges. |
| Online placement | Commit a versioned decision, update edge beliefs from evidence, and learn multiplicative weights over feasible slots. Warm-start in greedy selection order after periodic or drift-triggered solves. |

## Trust and consistency

The gateway maps one authenticated URI SAN to a node in policy. Workload requests cannot supply sender, capability, taint, or parent fields. Only configured ingress or human origins may open flows. Other workloads gain authority to emit after a delivery to their authenticated identity. For each emission, the gateway joins the inputs made available to the emitter in that flow. A managed memory result also joins the signed write record for the version being returned. This conservative choice can give correlated inputs more weight than precise application-level causal attribution.

Isolate model context and untracked local state by flow. Use managed memory for items shared across flows. Cluster or host network policy must make the gateway the sole inter-workload path. A privileged tool adapter must validate arguments and authorize execution only after it receives a message on its configured channel. A tool should deduplicate effects by message ID.

The database and signing key are trusted. Signed message contexts bind the body hash, envelope metadata, and labels. Exported audit records omit plaintext bodies but contain deployment metadata. The durable mailboxes and review queue store payloads. Apply storage encryption and retention according to deployment policy. Store verified audit heads independently and supply a pinned head using `audit-verify --expected-head` when checking for truncation.

A delivery commits before the gateway sends its HTTPS response. Revocation stops later delivery transactions. A response already released can still arrive. A receive retry returns the same result while the recipient flow is active and any referenced memory version remains available. SQLite WAL and compare-and-swap placement revisions let the controller and gateway share consistent local state.

## Managed memory

Every request edge into a managed memory node must use `codec: mcp` and declare `memory_operations`. The mapping associates each allowed operation with `write` or `read`, such as `put: write` and `get: read`. The normal operation capability check applies to both. A write accepts `key` and a JSON `value`. A read accepts `key`. Each read edge requires a JSON reply channel from the memory node to the requesting agent.

When the memory node receives an admitted write, the gateway atomically updates the key to refer to the signed, delivered write record. The record preserves the body, provenance, sensitivity, capabilities, and both taint tracks after the writing flow closes. When the memory node receives a read, the gateway binds the read to the version available at delivery. A retry keeps that binding even after another flow overwrites the key.

Revocation makes the writing flow’s stored versions unavailable. A new read returns a miss if the current version came from a revoked flow. For a read already bound to that version, the gateway refuses to create, deliver, or release the reply for review. A new write can replace the unavailable version.

The memory node calls `/v1/memory/reply` with the delivered read message ID, the reply edge, and a request ID. The gateway constructs the reply from the bound record and sends it through the normal mediation path. The reply includes `key`, `found`, and, on a hit, `value`. Its parents include the signed write record, and its label joins the write label with the current flow’s inputs. Only the original requester can receive the reply over the configured return channel.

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
| /v1/memory/reply | {"message":"<read-id>","edge":"<return-edge>","request":"<id>"} | Mediated reply disposition |
| /v1/reviews/list | {"limit":32} | Pending items assigned to the reviewer |
| /v1/reviews/inspect | {"message":"<id>"} | Held body and exact digest, subject to reviewer clearance |
| /v1/reviews/decide | {"message":"<id>","body_hash":"<sha256>","approve":true} | Queued or rejected disposition |
| /v1/flows/replay | {"checkpoint":"<id>","request":"replay-1"} | New flow and checkpoint message |
| /v1/nodes/thaw | {"node":"external"} | Updated freeze state |

The JSON codec has the fixed message operation. A2A-style messages support text parts. The OpenAI-style codec accepts one function call with a JSON object encoded in its arguments. The MCP codec supports JSON-RPC tools/call with a named operation and object arguments. These are application envelopes carried by the gateway. A client that speaks full A2A, MCP, or gRPC transport needs a transport adapter around the gateway API.

Request IDs are scoped by sender and flow. Reusing an ID with a different edge or body returns HTTP 409. A detector timeout leaves the message uncommitted so the request can be retried. Review queues, per-flow message counters, and HTTP concurrency have operator limits.

An edge can set `on_taint` and `on_sensitive` to `redact`, `gate`, or `quarantine`. Quarantine is the default for each violation. The mediator enforces every applicable constraint. The built-in redactor emits a fixed body with the configured field names. A reviewer can authorize the exact held body under the edge’s grant and sensitivity limits. A sensitivity gate requires `review_to`. A human node’s `clearance` controls review and replay access, while its `sensitivity` labels messages originating there. Policies that omit `clearance` use the node’s configured sensitivity as its clearance.

Review, redaction, and replay preserve the taint floor. Approval applies to the held message and the next hop evaluates its own policy. Replay is restricted to configured unprivileged checkpoints delivered to agents. A new flow ID links back to the revoked flow.

## Placement semantics

The simulator draws independent propagation and catch coins per edge. Each reached sender crosses its live channels once, at the hop after it was reached. Catching crossings include deliveries to a recipient already reached by another path. Breadth-first propagation records the first arrival at each sink. Under the paper’s placement objective, a sink reached at the same hop as a catch still incurs damage. The live gateway checks the message before making it available to the recipient.

The auditor can reconstruct placement revisions from the signed chain. The objective stores one sparse avoided-damage column per edge and uses maximum coverage on each shared realization. Latency feasibility applies to the configured task paths. We derive the approximation and regret results under the budget-only and cardinality assumptions stated in our paper.

The controller updates risk using recorded detector outcomes. It applies the detector likelihood ratio to the configured propagation prior for that edge and smooths the resulting estimate. This gives the controller a placement heuristic on the propagation scale and leaves enforcement tied to message taint. `--interval` controls learning rounds and `--resolve-interval` controls periodic full solves. The defaults are five and 30 seconds. Drift can trigger an earlier solve and reset the learner. Periodic solves warm-start the next round in the winning greedy pass’s selection order and retain the learned weights.

The GPU workload reports its host inventory alongside benign utility, throughput, and latency. Retain the generated topology, placement revision, model snapshot revisions, and signed audit head with each run.
