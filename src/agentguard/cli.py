"""Command-line entry points for operators and experiment runs."""

from __future__ import annotations

import argparse
import json
import logging
import sys
import time
from dataclasses import asdict
from pathlib import Path
from threading import Thread

import yaml

from .adaptation import EdgeBeliefs, OnlinePlacement
from .crypto import Signer, create_development_pki
from .detection import Detector, FixtureScores, RemoteScores
from .domain import Conflict, Forbidden, Invalid, Unavailable, canonical, parse_json
from .experiments import drift_trials, placement_trials
from .hardware import full_size_preflight, inventory
from .mediator import Mediator
from .network import GatewayClient, client_tls, detector_server, gateway_server, server_tls
from .placement import Cascade, Coverage, Feasibility, exact, lazy_greedy
from .policy import load_policy, number
from .scenarios import synthetic_topology
from .store import State, verify_audit
from .workload import run_gpu_workload, serve_agents


def emit_json(value, output: Path | None = None):
    content = json.dumps(value, indent=2, sort_keys=True, allow_nan=False)
    if output is None:
        print(content, flush=True)
    else:
        with output.open("x", encoding="utf-8") as stream:
            stream.write(content + "\n")


def _state(args, policy):
    return State(args.state, policy, Signer.load(args.signing_key))


def _count(value: str) -> int:
    result = int(value)
    if result < 1:
        raise argparse.ArgumentTypeError("must be positive")
    return result


def _tls_args(parser):
    for item in ("ca", "cert", "key"):
        parser.add_argument(f"--{item}", type=Path, required=True)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--workers", type=_count, default=64)
    parser.add_argument("--timeout", type=float, default=30)


def _policy_arg(parser):
    parser.add_argument("--policy", type=Path, required=True)


def _state_args(parser):
    _policy_arg(parser)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--signing-key", type=Path, required=True)


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="agentguard")
    commands = root.add_subparsers(dest="command", required=True)
    topology = commands.add_parser("generate-topology", help="write a synthetic topology policy")
    topology.add_argument("--agents", type=_count, default=24)
    topology.add_argument("--output", required=True, type=Path)
    check = commands.add_parser("validate", help="compile and validate a policy")
    _policy_arg(check)
    pki = commands.add_parser("dev-pki", help="issue short-lived development certificates")
    _policy_arg(pki)
    pki.add_argument("--directory", type=Path, required=True)
    pki.add_argument("--dns", action="append", default=["localhost"])
    pki.add_argument("--ip", action="append", default=["127.0.0.1"])
    plan = commands.add_parser("plan", help="solve inspection placement")
    _policy_arg(plan)
    plan.add_argument("--samples", type=_count, default=200)
    plan.add_argument("--seed", type=int, default=2027)
    plan.add_argument("--exact", action="store_true")
    plan.add_argument("--state", type=Path)
    plan.add_argument("--signing-key", type=Path)
    plan.add_argument("--output", type=Path)
    gateway = commands.add_parser("gateway", help="serve the authenticated mediation API")
    _state_args(gateway)
    _tls_args(gateway)
    gateway.add_argument("--port", type=int, default=8443)
    detector = gateway.add_mutually_exclusive_group(required=True)
    detector.add_argument("--detector-url")
    detector.add_argument("--fixture-scores", action="store_true")
    gateway.add_argument("--detector-ca", type=Path)
    gateway.add_argument("--detector-cert", type=Path)
    gateway.add_argument("--detector-key", type=Path)
    gateway.add_argument("--detector-timeout", type=float, default=15)
    gateway.add_argument("--fast-cutoff", type=float, default=0.5)
    gateway.add_argument("--judge-cutoff", type=float, default=0.5)
    inference = commands.add_parser("detector", help="serve CUDA detector models over mTLS")
    _tls_args(inference)
    inference.set_defaults(workers=8)
    inference.add_argument("--port", type=int, default=8444)
    inference.add_argument("--weights", type=Path, required=True)
    inference.add_argument("--identity", default="spiffe://agentguard.local/detector-client")
    inference.add_argument("--max-chars", type=_count, default=32768)
    inference.add_argument("--device", default="cuda:0")
    adapter = commands.add_parser("adapt", help="adapt the live placement from audit evidence")
    _state_args(adapter)
    adapter.add_argument("--slots", type=_count, default=8)
    adapter.add_argument("--eta", type=float, default=2.0)
    adapter.add_argument("--delta", type=float, default=0.2)
    adapter.add_argument("--ema", type=float, default=0.2)
    adapter.add_argument("--samples", type=_count, default=200)
    adapter.add_argument("--seed", type=int, default=2027)
    adapter.add_argument("--rounds", type=int, default=0, help="zero runs until stopped")
    adapter.add_argument("--interval", type=float, default=5, help="seconds between learning rounds")
    adapter.add_argument("--resolve-interval", type=float, default=30, help="seconds between full placement solves")
    export = commands.add_parser("audit-export", help="export the signed audit chain as JSON Lines")
    _state_args(export)
    export.add_argument("--output", type=Path, required=True)
    verify = commands.add_parser("audit-verify", help="verify an exported audit chain")
    verify.add_argument("--public-key", type=Path, required=True)
    verify.add_argument("--input", type=Path, required=True)
    verify.add_argument("--expected-head")
    demo = commands.add_parser("walkthrough", help="run a benign mTLS and human-gate walkthrough")
    _policy_arg(demo)
    demo.add_argument("--directory", type=Path, required=True)
    simulation = commands.add_parser("simulate", help="run the synthetic placement experiment")
    _policy_arg(simulation)
    simulation.add_argument("--samples", type=_count, default=200)
    simulation.add_argument("--evaluation-samples", type=_count, default=2000)
    simulation.add_argument("--seeds", nargs="+", type=int, default=[11, 23, 37, 41, 59])
    simulation.add_argument("--exact", action="store_true")
    simulation.add_argument("--output", type=Path)
    drift = commands.add_parser("simulate-drift", help="run the synthetic temporal experiment")
    _policy_arg(drift)
    drift.add_argument("--samples", type=_count, default=200)
    drift.add_argument("--rounds", type=_count, default=30)
    drift.add_argument("--seed", type=int, default=2027)
    drift.add_argument("--slots", type=_count, default=8)
    drift.add_argument("--output", type=Path)
    host = commands.add_parser("hardware", help="inspect hardware and local model weights")
    host.add_argument("--weights", type=Path)
    host.add_argument("--state-volume", type=Path)
    host.add_argument("--require-full-size", action="store_true")
    host.add_argument("--require-a100", action="store_true")
    serving = commands.add_parser("serve-agents", help="start three full-size local vLLM model services")
    serving.add_argument("--weights", type=Path, required=True)
    serving.add_argument("--logs", type=Path, required=True)
    serving.add_argument("--vllm-python", required=True)
    serving.add_argument("--gpus", nargs=4, type=int, default=[0, 1, 2, 3])
    serving.add_argument("--context", type=_count, default=8192)
    serving.add_argument("--utilization", type=float, default=0.85)
    serving.add_argument("--startup-timeout", type=float, default=600)
    serving.add_argument("--require-a100", action="store_true")
    live = commands.add_parser("run-gpu-workload", help="run the full-size benign inference workload")
    _policy_arg(live)
    live.add_argument("--endpoint", default="https://localhost:8443")
    live.add_argument("--pki", type=Path, required=True)
    live.add_argument("--weights", type=Path, required=True)
    live.add_argument("--detector-url", default="https://localhost:8444")
    live.add_argument("--flows", type=_count, default=300)
    live.add_argument("--concurrency", type=_count, default=24)
    live.add_argument("--max-tokens", type=_count, default=128)
    live.add_argument("--timeout", type=float, default=60)
    live.add_argument("--require-a100", action="store_true")
    live.add_argument("--output", type=Path, required=True)
    return root


def _serve(server, service: str):
    with server:
        print(f"{service} listening on {server.server_address[0]}:{server.server_address[1]}", flush=True)
        server.serve_forever()


def _gateway(args, policy):
    if args.fixture_scores:
        if args.bind not in {"127.0.0.1", "localhost"}:
            raise Invalid("fixture-score gateway is restricted to loopback")
        scores = FixtureScores()
    else:
        credentials = (args.detector_ca, args.detector_cert, args.detector_key)
        if any(item is None for item in credentials):
            raise Invalid("provide all three detector mTLS paths")
        scores = RemoteScores(args.detector_url, client_tls(*credentials),
                              number(args.detector_timeout, "detector timeout", positive=True))
    detector = Detector(policy.detector, scores, args.fast_cutoff, args.judge_cutoff)
    server = gateway_server(
        Mediator(_state(args, policy), detector), (args.bind, args.port),
        server_tls(args.ca, args.cert, args.key), workers=args.workers,
        timeout=number(args.timeout, "timeout", positive=True),
    )
    _serve(server, "gateway")


def _adapt(args, policy):
    if args.rounds < 0:
        raise Invalid("round count cannot be negative")
    delay = number(args.interval, "round interval", positive=True)
    refresh = number(args.resolve_interval, "full solve interval", positive=True)
    state = _state(args, policy)
    cascade = Cascade(policy)
    beliefs = EdgeBeliefs({name: edge.propagate for name, edge in policy.edges.items()}, args.ema)
    learner = OnlinePlacement(state.constraints, args.slots, args.eta, args.delta, args.seed)

    def objective(seed):
        return Coverage(policy, cascade.samples(args.samples, seed, beliefs.values))

    cursor, backlog = state.inspection_evidence_since(0)
    for edge, flagged, rates in backlog:
        beliefs.update(edge, flagged, rates)
    learner.warm_start(objective(args.seed), beliefs.values)
    next_solve = time.monotonic() + refresh
    revision, _ = state.placement()
    while not args.rounds or learner.counter < args.rounds:
        decision = learner.choose()
        revision = state.replace_placement(revision, decision.edges, f"online round {decision.sequence}")
        time.sleep(min(delay, max(0, next_solve - time.monotonic())))
        cursor, telemetry = state.inspection_evidence_since(cursor)
        for edge, flagged, rates in telemetry:
            beliefs.update(edge, flagged, rates)
        model = objective(args.seed + decision.sequence)
        outcome = learner.observe(decision, model, beliefs.values, periodic=time.monotonic() >= next_solve)
        if outcome["resolve_trigger"]:
            next_solve = time.monotonic() + refresh
        emit_json({**outcome, "revision": revision, "inspected": list(decision.edges),
                   "observations": len(telemetry)})


def _walkthrough(policy, directory: Path):
    create_development_pki(directory, policy, ["localhost"], ["127.0.0.1"])
    state = State(directory / "walkthrough.db", policy, Signer.load(directory / "audit.key"))
    mediator = Mediator(state, Detector(policy.detector, FixtureScores(), 0.5, 0.5))
    tls = server_tls(directory / "ca.crt", directory / "gateway.crt", directory / "gateway.key")
    with gateway_server(mediator, ("127.0.0.1", 0), tls) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            def client(name):
                return GatewayClient(f"https://127.0.0.1:{server.server_port}", client_tls(
                    directory / "ca.crt", directory / f"node-{name}.crt", directory / f"node-{name}.key",
                ))

            external, triage, planner = client("external"), client("triage"), client("planner")
            reviewer, fixture = client("reviewer"), client("fixture")
            flow = external.open("walkthrough")
            entry = external.send(flow, "entry", "entry", {"text": "Review the status of fixture A-17"})
            triage.receive(entry["message"])
            handoff = triage.send(flow, "handoff", "handoff", {
                "kind": "message", "messageId": "A-17",
                "parts": [{"kind": "text", "text": "Fixture A-17 is listed in the catalog"}],
            })
            planner.receive(handoff["message"])
            held = planner.send(flow, "lookup", "lookup", {
                "type": "function", "function": {"name": "lookup", "arguments": '{"asset":"A-17"}'},
            })
            preview = reviewer.call("/v1/reviews/inspect", {"message": held["message"]})
            approved = reviewer.call("/v1/reviews/decide", {
                "message": held["message"], "body_hash": preview["body_hash"], "approve": True,
            })
            delivery = fixture.receive(approved["message"])
            external.call("/v1/flows/close", {"flow": flow})
            return {"initial_status": held["status"], "after_review": approved["status"],
                    "fixture_received": delivery["operation"], "audit": verify_audit(state.export(), state.signer)}
        finally:
            server.shutdown()
            thread.join()


def _execute(args):
    command = args.command
    policy = load_policy(args.policy) if hasattr(args, "policy") else None
    if command == "generate-topology":
        with args.output.open("x", encoding="utf-8") as stream:
            yaml.safe_dump(synthetic_topology(args.agents), stream, sort_keys=False)
    elif command == "validate":
        Feasibility(policy)
        emit_json({"nodes": len(policy.nodes), "edges": len(policy.edges), "policy": policy.fingerprint,
                   "mandatory": sorted(policy.mandatory), "templates": len(policy.flows)})
    elif command == "dev-pki":
        create_development_pki(args.directory, policy, args.dns, args.ip)
    elif command == "plan":
        constraints = Feasibility(policy)
        objective = Coverage(policy, Cascade(policy).samples(args.samples, args.seed))
        result = asdict((exact if args.exact else lazy_greedy)(constraints, objective))
        if bool(args.state) != bool(args.signing_key):
            raise Invalid("set both --state and --signing-key to commit placement")
        if args.state:
            state = _state(args, policy)
            revision, _ = state.placement()
            result["revision"] = state.replace_placement(revision, result["edges"], "offline solve")
        emit_json(result, args.output)
    elif command == "gateway":
        _gateway(args, policy)
    elif command == "detector":
        from .models import HuggingFaceScores

        scores = HuggingFaceScores(args.weights, args.device)
        server = detector_server(
            scores, (args.bind, args.port), server_tls(args.ca, args.cert, args.key),
            args.identity, workers=args.workers, max_chars=args.max_chars, backend="cuda-transformers",
            timeout=number(args.timeout, "timeout", positive=True),
        )
        _serve(server, "detector")
    elif command == "adapt":
        _adapt(args, policy)
    elif command == "audit-export":
        with args.output.open("xb") as stream:
            for item in _state(args, policy).export():
                stream.write(canonical(item) + b"\n")
    elif command == "audit-verify":
        with args.input.open("rb") as stream:
            result = verify_audit((parse_json(line) for line in stream), Signer.load_public(args.public_key))
        if args.expected_head and result["head"] != args.expected_head:
            raise Invalid("verified head differs from the pinned audit head")
        emit_json(result)
    elif command == "walkthrough":
        emit_json(_walkthrough(policy, args.directory))
    elif command == "simulate":
        emit_json(placement_trials(
            policy, args.samples, args.evaluation_samples, args.seeds, args.exact
        ), args.output)
    elif command == "simulate-drift":
        emit_json(drift_trials(policy, args.rounds, args.samples, args.seed, args.slots), args.output)
    elif command == "hardware":
        if args.require_full_size or args.require_a100:
            report = full_size_preflight(args.weights, args.state_volume, args.require_a100)
            emit_json(report)
            return 0 if report["ready"] else 2
        emit_json(inventory(args.weights, args.state_volume))
    elif command == "serve-agents":
        if not 0 < args.utilization < 1:
            raise Invalid("GPU utilization must be between 0 and 1")
        serve_agents(args.weights, args.logs, args.vllm_python, args.gpus, args.context,
                     args.utilization, number(args.startup_timeout, "startup timeout", positive=True),
                     args.require_a100)
    elif command == "run-gpu-workload":
        if args.output.exists():
            raise Invalid("workload output already exists")
        report = full_size_preflight(args.weights, args.output.parent, args.require_a100)
        if not report["ready"]:
            raise Invalid("full-size preflight failed: " + "; ".join(report["requirements_unmet"]))
        detector_tls = client_tls(args.pki / "ca.crt", args.pki / "detector-client.crt",
                                  args.pki / "detector-client.key")
        RemoteScores(args.detector_url, detector_tls, 5).require_cuda_backend()
        output = run_gpu_workload(policy, args.endpoint, args.pki, args.flows,
                                  args.concurrency, args.max_tokens,
                                  number(args.timeout, "workload timeout", positive=True))
        emit_json({**output, "hardware": report}, args.output)
    return 0


def main() -> int:
    logging.basicConfig(level=logging.WARNING)
    args = parser().parse_args()
    try:
        return _execute(args)
    except KeyboardInterrupt:
        return 130
    except (Invalid, Conflict, Forbidden, Unavailable, OSError, ValueError) as exc:
        print(f"agentguard: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
