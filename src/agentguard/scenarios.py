"""Deterministic synthetic testbed topology and six harmless inference routes."""

from __future__ import annotations

from .domain import Invalid


PERSONAS = (
    "intake", "summarization", "classification", "routing",
    "triage", "prioritization", "review", "verification",
    "inventory", "cataloging", "grouping", "reporting",
    "scheduling", "allocation", "planning", "coordination",
    "monitoring", "aggregation", "analysis", "documentation",
    "support", "quality assurance", "reconciliation", "archiving",
)
MODEL_ROUTES = ("llama31-8b", "qwen25-7b", "qwen25-14b")


def synthetic_topology(agent_count: int = 24) -> dict:
    if not 8 <= agent_count <= 256:
        raise Invalid("synthetic topology supports 8 to 256 agents")
    agents = [f"agent{index:03d}" for index in range(agent_count)]
    nodes, edges = {}, {}

    def add_node(name, kind, **attributes):
        nodes[name] = {"type": kind, "identity": f"spiffe://agentguard.local/{name}", **attributes}

    def add_edge(name, source, target, p, *, codec="json", operation="message", grant=None, **options):
        edges[name] = {
            "source": source, "target": target, "p": p, "q": 0.83,
            "cost": 1 + (len(edges) % 4) * 0.25, "latency_ms": 1 + (len(edges) % 5) * 0.25,
            "codec": codec, "operations": {operation: [grant] if grant else []}, **options,
        }

    for node in agents:
        add_node(node, "A", grants=["fixture.read", "fixture.write"])
    for index in range(11):
        add_node(f"tool{index:02d}", "T", sink_weight=4 + index % 3)
    for index in range(6):
        add_node(f"memory{index:02d}", "M", grants=["fixture.read"], sink_weight=2)
    for index in range(2):
        add_node(f"human{index}", "H", grants=["fixture.read", "flow.replay", "node.thaw"],
                 sensitivity="restricted", sink_weight=1)
    for index in range(3):
        add_node(f"ingress{index}", "X", prior=(0.03, 0.08, 0.30)[index])
    for index, node in enumerate(agents):
        add_edge(f"relay{index:03d}", node, agents[(index + 1) % agent_count], 0.71, codec="a2a")
        add_edge(f"skip{index:03d}", node, agents[(index + 3) % agent_count], 0.55, codec="a2a")
    for index in range(agent_count * 2 // 3):
        add_edge(f"cross{index:03d}", agents[index], agents[(index + 5) % agent_count], 0.48, codec="a2a")
    for index in range(11):
        name, node = f"tool{index:02d}", agents[(index * 4 + 3) % agent_count]
        add_edge(f"call{index:02d}", node, name, 0.63, codec="openai-tool", operation="lookup",
                 grant="fixture.read", mandatory=index in (4, 7, 10))
        add_edge(f"result{index:02d}", name, node, 0.58)
    for index in range(6):
        name, node = f"memory{index:02d}", agents[(index * 4 + 2) % agent_count]
        edge = f"retrieve{index:02d}"
        add_edge(edge, node, name, 0.56, codec="mcp", operation="search", grant="fixture.read",
                 memory_operations={"search": "read", "store": "write"})
        edges[edge]["operations"]["store"] = ["fixture.write"]
        add_edge(f"document{index:02d}", name, node, 0.44)
    for index in range(2):
        add_edge(f"gate{index}", agents[(index * 12 + 3) % agent_count], f"human{index}", 0.12)
    for index in range(12):
        add_edge(f"entry{index:02d}", f"ingress{index % 3}", agents[(index * 2) % agent_count],
                 (0.38, 0.44, 0.58)[index % 3], checkpoint=True, mandatory=index == 0)
    flows = {}
    for index in range(6):
        start = index * 4 % agent_count
        route = [f"entry{index * 2:02d}"] + [f"relay{(start + hop) % agent_count:03d}" for hop in range(3)]
        flows[f"workflow{index}"] = {"edges": route, "latency_ms": 4.5}
    return {
        "version": 1, "sensitivity": ["public", "internal", "restricted"],
        "capabilities": ["fixture.read", "fixture.write", "flow.replay", "node.thaw"],
        "budget": 9 + agent_count / 3, "nodes": nodes, "edges": edges,
        "seeds": {"ingress0": 3, "ingress1": 3, "ingress2": 4},
        "flows": flows, "limits": {"freeze_after": 12, "max_messages_per_flow": 256},
        "detector": {
            "fast": {"alpha": 0.94, "beta": 0.03},
            "judge": {"alpha": 0.97, "beta": 0.04},
            "threshold": 0.5, "uncertainty_band": [0.45, 0.70], "max_text_chars": 32768,
        },
    }
