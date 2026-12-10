# Contributing to AgentGuard

Install the core package from the repository root and run the checks locally.

```bash
python -m pip install -e .
python -m pip check
python -m unittest discover -s tests -v
agentguard validate --policy config/walkthrough.yaml
agentguard simulate --policy config/walkthrough.yaml --samples 40 --evaluation-samples 100 --exact
```

When changing mediation, exercise the normal client and gateway entry points. Keep TLS identities, capability checks, audit records, quarantine, and idempotency consistent. For placement changes, use shared seeded realizations and check compute, latency, and mandatory-edge constraints. For workload changes, describe the hardware, models, and policy in any accompanying performance report.

Keep private identities, signing keys, databases, model weights, and experiment data out of commits. Use inert fixtures or synthetic seeds in tests. Put deployment requirements in the [deployment guide](docs/deployment.md) and workload API changes in the [protocol notes](docs/protocol.md).
