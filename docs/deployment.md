# Kubernetes gateway and detector

The manifests deploy a single-writer gateway backed by a persistent volume and a separate GPU detector backed by the `detector-weights` PVC. Set up a CNI that enforces Kubernetes NetworkPolicy and a GPU-capable node with NVIDIA’s device plugin. Provision the detector volume with the two local model snapshots in their expected subdirectories. Make both images available to the cluster registry or its container runtime.

```bash
docker build --target gateway -t agentguard-gateway:0.1.1 .
docker build --target detector -t agentguard-detector:0.1.1 .
kubectl apply -f deploy/namespace.yaml
```

Issue server certificates with DNS SANs for gateway.agentguard.svc and detector.agentguard.svc. In an isolated development cluster, `agentguard dev-pki` accepts repeated `--dns` options for those names. Prepare the topology and credentials using the [README](../README.md).

```bash
kubectl -n agentguard create configmap agentguard-policy --from-file=topology.yaml="$AG_RUN/topology.yaml"
kubectl -n agentguard create secret generic agentguard-gateway-tls \
  --from-file="$AG_RUN/pki/ca.crt" --from-file="$AG_RUN/pki/gateway.crt" \
  --from-file="$AG_RUN/pki/gateway.key" --from-file="$AG_RUN/pki/audit.key"
kubectl -n agentguard create secret generic agentguard-detector-client \
  --from-file="$AG_RUN/pki/ca.crt" --from-file="$AG_RUN/pki/detector-client.crt" \
  --from-file="$AG_RUN/pki/detector-client.key"
kubectl -n agentguard create secret generic agentguard-detector-tls \
  --from-file="$AG_RUN/pki/ca.crt" --from-file="$AG_RUN/pki/detector.crt" \
  --from-file="$AG_RUN/pki/detector.key"
kubectl apply -f deploy/mesh.yaml -f deploy/detector.yaml
kubectl -n agentguard rollout status deployment/detector
kubectl -n agentguard rollout status deployment/gateway
kubectl -n agentguard exec deployment/gateway -- agentguard plan \
  --policy /policy/topology.yaml --state /data/provenance.db --signing-key /identity/audit.key
```

Label each authorized workload pod with `agentguard-role: workload` and mount only its individual identity. Send using the gateway Service name and still verify the server’s certificate. Ensure the CoreDNS selectors match the cluster. Verify policies from the workload namespace before giving a tool privileged access. Keep review credentials, detector-client credentials, and the signing key outside agent workloads.

The gateway PVC requires a filesystem that supports SQLite WAL and shares its database with only the one gateway replica. Register the policy and signing key when initializing the database. A different policy fingerprint or signing key calls for a planned state migration or a new database. Adjust image names, storage class, GPU scheduling, and operational certificate enrollment to suit the cluster.
