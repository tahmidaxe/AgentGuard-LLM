# AgentGuard LLM

<p align="center">
  <a href="docs/protocol.md"><img src="https://img.shields.io/badge/Docs-Protocol-0284C7?style=for-the-badge&amp;logo=readthedocs&amp;logoColor=white" alt="Docs | Protocol" height="32"></a>
  <a href="#dependencies"><img src="https://img.shields.io/badge/Python-3.12%2B-306998?style=for-the-badge&amp;logo=python&amp;logoColor=white" alt="Python | 3.12+" height="32"></a>
  <a href="#run-the-full-size-gpu-workload"><img src="https://img.shields.io/badge/Inference-CUDA-4A7A16?style=for-the-badge&amp;logo=nvidia&amp;logoColor=white" alt="Inference | CUDA" height="32"></a>
  <a href="docs/deployment.md"><img src="https://img.shields.io/badge/Deploy-Kubernetes-4F46E5?style=for-the-badge&amp;logo=kubernetes&amp;logoColor=white" alt="Deploy | Kubernetes" height="32"></a>
</p>

<p align="center">
  <a href="https://agllm.vercel.app/">Project website</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#hardware">Hardware</a> ·
  <a href="#placement-and-adaptation-checks">Placement checks</a> ·
  <a href="#paper-and-citation">Paper &amp; citation</a>
</p>

<h3 align="center">Zero-trust communication for networked LLM agents</h3>

<p align="center">
  AgentGuard mediates communication among agents, tools, memory stores, external ingress, and human reviewers.
  It carries security labels across hops, records signed provenance, and places inspection within compute and latency budgets.
</p>

<table align="center">
  <tr>
    <td align="center">🛡️<br><strong>Mutual-TLS mediation</strong></td>
    <td align="center">🏷️<br><strong>Message labels</strong></td>
    <td align="center">🎯<br><strong>Risk-aware inspection</strong></td>
    <td align="center">🧾<br><strong>Signed provenance</strong></td>
  </tr>
</table>

The Python gateway enforces channel policies and stores signed message contexts and audit records in SQLite. The placement controller selects inspection points and adapts them as traffic changes. The Envoy/Go prototype and attack harness behind the paper’s results are outside this repository.

## Paper and citation

> **Towards a Zero-Trust Communication Plane for Networked LLM Agent Systems**
>
> Md Tahmid Rashid and Md Jawad Siddique

Our paper was accepted at IEEE INFOCOM 2027. We will link the arXiv preprint here once it is posted.

[Read the paper (PDF)](AgentGuard_LLM.pdf) · [Cite the software](CITATION.cff)

## Hardware

### Hardware we used in our experiments

We used **four NVIDIA A100 80 GB GPUs** for vLLM serving and **two NVIDIA Jetson Orin devices** in our testbed. The server GPUs provided **320 GB of aggregate GPU memory**.

<details>
<summary><strong>Full testbed and experiment configuration</strong></summary>

| Component | Configuration |
| --- | --- |
| Model serving | vLLM 0.6.3 |
| Agent models | Llama 3.1 8B, Qwen2.5 7B and 14B across 24 personas |
| Inspection models | Prompt Guard 2 86M and Llama Guard 3 8B |
| Mesh | Kubernetes 1.29, Istio 1.24 mTLS, Envoy Rust/Wasm |
| Control and stores | Go service, Python placement solver, xDS push, Qdrant 1.12, PostgreSQL 16 |
| Graph | 46 nodes and 112 directed channels |
| Workload | 300 benign flows over six templates and 1,200 attack attempts per trial across five seeds |
| Message metadata | Median signed header size of 142 bytes and mean provenance record size of 180 bytes |

</details>

### Full-size hardware requirements

> [!IMPORTANT]
> The **full-size workload** requires a Linux x86-64 server with **four 80 GB-class NVIDIA GPUs**, at least **32 logical CPUs**, and a target of **256 GiB of RAM**.

The full-size profile reserves one GPU per BF16 agent model and a fourth for the detector cascade. Model weights alone total roughly 70 GiB before CUDA runtime memory, attention caches, token batches, and concurrent generations. GPU memory is accounted for per device.

| Resource | Full-size profile |
| --- | --- |
| GPU | 4 distinct CUDA-capable NVIDIA GPUs in the 80 GB class with native BF16. A100 80 GB is the historical server GPU. |
| CPU | At least 32 available logical CPUs on Linux x86-64 |
| Host RAM | 256 GiB target. Preflight permits 240 GiB of host or cgroup capacity to allow system reservations. |
| Storage | 1 TB local NVMe recommended, with at least 250 GiB free on the state and results volume |
| Models | Five local Safetensors snapshots with their tokenizers and configs |
| Edge devices | The testbed included two Jetson Orin devices. The full-size workload runs on the GPU server. |
| Cluster option | Kubernetes with an enforcing NetworkPolicy provider, a GPU-capable worker, and a persistent block volume |

> [!TIP]
> Run `agentguard hardware --require-full-size` with the weights and state-volume paths before loading the models. The preflight checks the host, GPU count and memory, free storage, and local snapshots. [Setup and preflight commands](#1-prepare-model-weights-and-credentials)

## Dependencies

| Profile | Dependencies |
| --- | --- |
| Core, tests, placement, and gateway | CPython 3.12 or newer, pip, setuptools 69 or newer for installation, SQLite with RETURNING support, Python/OpenSSL with TLS 1.3 and Ed25519, cryptography ≥44 and <50, PyYAML ≥6.0.2 and <7. Tests use standard-library unittest. |
| CUDA detector worker | Core plus CUDA PyTorch ≥2.6 and <3, Transformers ≥4.51 and <5, Accelerate ≥1.6 and <2, and their transitive dependencies including Tokenizers and Safetensors. |
| Agent serving | An isolated Python environment with vLLM, the CUDA/PyTorch dependencies supported by that vLLM release, and the three agent snapshots. The paper used vLLM 0.6.3. Its PyTorch requirements differ from those of the detector worker. |
| GPU host | NVIDIA driver supporting the selected CUDA builds and the nvidia-smi utility. Container deployments also need a GPU-capable container runtime and a Kubernetes NVIDIA device plugin or equivalent GPU resource provider. |
| Kubernetes packaging | Docker or another OCI builder, kubectl, a NetworkPolicy-enforcing CNI, CoreDNS or an adapted DNS policy, and persistent volumes for data and models. |

The verified core environment used Python 3.12, cryptography 49.0.0, PyYAML 6.0.4, cffi 2.1.1, and pycparser 3.12. Check the model licenses and access requirements before fetching checkpoints. [vLLM 0.6.3 API server documentation](https://docs.vllm.ai/en/v0.6.3/serving/openai_compatible_server.html) · [PyTorch CUDA wheel selection](https://pytorch.org/get-started/locally/) · [Kubernetes Network Policy requirements](https://kubernetes.io/docs/concepts/services-networking/network-policies/).

## Quick start

Clone the repository and run the commands for your platform. Keep runtime state on a local disk with file locking for SQLite WAL.

```sh
git clone https://github.com/tahmidaxe/AgentGuard-LLM.git
cd AgentGuard-LLM
```

### Windows PowerShell

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
$agDemo = Join-Path $env:TEMP ("agentguard-demo-" + (New-Guid).Guid)
.\.venv\Scripts\agentguard.exe walkthrough --policy config/walkthrough.yaml --directory $agDemo
```

<details>
<summary><strong>Linux quick start</strong></summary>

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
python -m unittest discover -s tests -v
agentguard walkthrough --policy config/walkthrough.yaml --directory /tmp/agentguard-walkthrough
```

</details>

The walkthrough generates short-lived certificates and runs a benign request through ingress, triage, planning, human review, and delivery to a fixture tool. It verifies the audit chain and prints the held and approved states.

## Placement and adaptation checks

```bash
mkdir -p results
agentguard generate-topology --output results/topology.yaml
agentguard validate --policy results/topology.yaml
agentguard plan --policy results/topology.yaml --samples 200 --seed 2027
agentguard simulate --policy results/topology.yaml \
  --samples 200 --evaluation-samples 2000 --seeds 11 23 37 41 59 \
  --output results/placement.json
agentguard simulate-drift --policy results/topology.yaml --samples 200 \
  --rounds 30 --slots 8 --output results/drift.json
agentguard simulate --policy config/walkthrough.yaml --exact
```

The generated graph has the same node and channel counts as our testbed. Its edges, weights, traffic priors, and templates are deterministic synthetic inputs. The placement experiment compares two-pass lazy greedy against centrality, degree, seeded random, and mandatory-only placement. Exact enumeration is available for small graphs. Each trial uses common draws for fitting and a separate shared holdout bank for evaluation. The drift experiment compares the committed online plan with a fixed placement and a freshly solved placement under each risk regime.

The simulation reports weighted sink damage. In our paper, we report attack success, utility, and latency from our testbed. The live workload measures benign utility, raw send latency, inference latency, throughput, and end-to-end duration on the host that runs it.

## Run the full-size GPU workload

Use a four-GPU Linux machine. The examples use a locally mounted NVMe directory at `/srv/agentguard`, owned by the operating account. Set `AG_RUN` to that directory in each terminal and activate the core environment. Install the CUDA model extras in the detector environment.

### 1. Prepare model weights and credentials

Place complete local snapshots under the following directory names. Record snapshot revisions alongside your results. The detector loads local Safetensors checkpoints with model-provided executable code disabled.

| Directory under weights/ | Snapshot |
| --- | --- |
| prompt-guard | [Llama Prompt Guard 2 86M](https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M) |
| llama-guard | [Llama Guard 3 8B](https://huggingface.co/meta-llama/Llama-Guard-3-8B) |
| llama31-8b | [Llama 3.1 8B Instruct](https://huggingface.co/meta-llama/Llama-3.1-8B-Instruct) |
| qwen25-7b | [Qwen2.5 7B Instruct](https://huggingface.co/Qwen/Qwen2.5-7B-Instruct) |
| qwen25-14b | [Qwen2.5 14B Instruct](https://huggingface.co/Qwen/Qwen2.5-14B-Instruct) |

```bash
export AG_RUN=/srv/agentguard
mkdir -p "$AG_RUN"/{state,logs,results}
python -m pip install '.[models]'
agentguard hardware --weights "$AG_RUN/weights" --state-volume "$AG_RUN/state" --require-full-size
agentguard generate-topology --output "$AG_RUN/topology.yaml"
agentguard dev-pki --policy "$AG_RUN/topology.yaml" --directory "$AG_RUN/pki"
agentguard plan --policy "$AG_RUN/topology.yaml" --samples 200 \
  --state "$AG_RUN/state/provenance.db" --signing-key "$AG_RUN/pki/audit.key"
```

The development issuer is for an isolated run and issues certificates valid for seven days. Use a deployment CA for a shared environment, distributing only each workload’s certificate and private key. The launcher and preflight also accept `--require-a100` to restrict eligible GPUs to the historical server GPU class.

### 2. Start the model services

The launcher uses the Python executable passed in `--vllm-python` for three loopback-only OpenAI-compatible servers. Replace the example path with the separate vLLM environment. The example allocates GPUs 0, 1, and 2 to vLLM and reserves GPU 3 for inspection.

```bash
agentguard serve-agents --weights "$AG_RUN/weights" --logs "$AG_RUN/logs" \
  --vllm-python /opt/venvs/agentguard-vllm/bin/python --gpus 0 1 2 3 --context 8192
```

In a second terminal, start the detector on the fourth physical GPU in the allocation. On a host with remapped indexes, use the corresponding device UUID reported by `nvidia-smi -L`.

```bash
CUDA_VISIBLE_DEVICES=3 agentguard detector --weights "$AG_RUN/weights" \
  --ca "$AG_RUN/pki/ca.crt" --cert "$AG_RUN/pki/detector.crt" --key "$AG_RUN/pki/detector.key"
```

In a third terminal, start the gateway with a server certificate and a separate detector-client certificate.

```bash
agentguard gateway --policy "$AG_RUN/topology.yaml" --state "$AG_RUN/state/provenance.db" \
  --signing-key "$AG_RUN/pki/audit.key" \
  --ca "$AG_RUN/pki/ca.crt" --cert "$AG_RUN/pki/gateway.crt" --key "$AG_RUN/pki/gateway.key" \
  --detector-url https://localhost:8444 --detector-ca "$AG_RUN/pki/ca.crt" \
  --detector-cert "$AG_RUN/pki/detector-client.crt" --detector-key "$AG_RUN/pki/detector-client.key"
```

The detector uses overlapping 512-token Prompt Guard windows and calls Llama Guard on mandatory edges and uncertainty-band scores. The selected stage contributes one Bayesian observation. The supplied policy uses the detector rates we report in the paper. Calibrate the rates and thresholds for the selected stages against your own validation population. The upstream models target different classification tasks. [Prompt Guard model card](https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M) · [Llama Guard model card](https://huggingface.co/meta-llama/Llama-Guard-3-8B).

### 3. Execute the workload

```bash
agentguard run-gpu-workload --policy "$AG_RUN/topology.yaml" \
  --pki "$AG_RUN/pki" --weights "$AG_RUN/weights" \
  --flows 300 --concurrency 24 --max-tokens 128 --output "$AG_RUN/results/live-01.json"
```

The runner checks the CUDA detector, an mTLS gateway with remote inspection, and the three model APIs before opening flows. Six routes exercise 24 personas, and a pinned ingress exercises the judge. Healthy routes perform four generations each, for up to 1,200 generations across 300 flows. The utility oracle checks the final fixture status exactly. Use a distinct output path for each trial and retain the placement revision, weight digests, and policy with the hardware inventory.

### 4. Adapt and verify provenance

The live controller opens the same local database. It observes detector evidence after committing each placement revision and learns every five seconds by default. It reruns the full placement solver every 30 seconds or when drift exceeds the configured threshold. Managed memory writes preserve the stored value’s signed label across flows. [Placement and memory semantics](docs/protocol.md)

```bash
agentguard adapt --policy "$AG_RUN/topology.yaml" --state "$AG_RUN/state/provenance.db" \
  --signing-key "$AG_RUN/pki/audit.key" --slots 8 --interval 5 --resolve-interval 30 --rounds 10
agentguard audit-export --policy "$AG_RUN/topology.yaml" --state "$AG_RUN/state/provenance.db" \
  --signing-key "$AG_RUN/pki/audit.key" --output "$AG_RUN/results/audit.jsonl"
agentguard audit-verify --input "$AG_RUN/results/audit.jsonl" --public-key "$AG_RUN/pki/audit.pub"
```

## Kubernetes deployment

The [deployment guide](docs/deployment.md) covers building the container images, provisioning model storage, configuring mTLS, and applying the default-deny NetworkPolicy manifests. The manifests package the gateway and a CUDA detector. The three vLLM servers in the bare-metal workflow remain separate.

## Repository map

| Module | Responsibility |
| --- | --- |
| policy, domain, codecs | Typed graph, YAML compiler, label joins, Bayesian update, and operation parsing |
| mediator, network | mTLS identities, durable messages, cross-flow memory, reviews, quarantine, replay, and workload SDK |
| store, crypto | SQLite transactions, private Ed25519 contexts, signed provenance, and development PKI |
| placement, adaptation | Live-arc sampling, two-pass CELF, exact and ranked baselines, and online placement |
| detection, models | Detector cascade, private inference transport, and local Transformer models |
| scenarios, experiments, workload, hardware | Synthetic experiments, physical GPU workload, and hardware preflight |
| tests, config, deploy | Integration tests, walkthrough policy, and deployment manifests |
