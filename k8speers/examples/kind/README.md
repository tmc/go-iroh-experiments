# k8speers on kind

A seed StatefulSet (pod `peers-0`), a headless Service, and a Deployment of
four workers. Every pod should end up listing all five.

Run from the `k8speers` module root:

```sh
kind create cluster --name k8speers
docker build -f examples/kind/Dockerfile -t k8speers:dev .
kind load docker-image k8speers:dev --name k8speers

# The seed's key: written to a local file, loaded as a Secret, never committed.
go run ./cmd/k8speers keygen -out /tmp/k8speers-seed.key   # prints the seed ID
kubectl create namespace k8speers
kubectl -n k8speers create secret generic k8speers-seed-key --from-file=key=/tmp/k8speers-seed.key
kubectl -n k8speers create configmap k8speers-seed --from-literal=id=<seed ID printed above>
rm /tmp/k8speers-seed.key

kubectl apply -k examples/kind
examples/kind/check.sh          # PASS when every pod lists 5 members
```

Failure modes to exercise once `check.sh` passes:

```sh
kubectl -n k8speers delete pod peers-0      # seed restarts with the same key, maybe a new IP
examples/kind/check.sh
kubectl -n k8speers rollout restart deploy/workers   # workers come back at new IPs
examples/kind/check.sh
kubectl -n k8speers scale deploy/workers --replicas=8
examples/kind/check.sh
```

During a seed restart the workers keep listing each other; the seed drops
out for a few seconds and returns.

`networkpolicy.yaml` sets default-deny ingress and allows UDP 7400 between
members. kind's default CNI does not enforce NetworkPolicy, so the file is a
no-op there; to check it, create the cluster with `disableDefaultCNI: true`
and install a CNI that enforces policy, then delete
`allow-iroh-between-members` and confirm `check.sh` fails.

Clean up with `kind delete cluster --name k8speers`.
