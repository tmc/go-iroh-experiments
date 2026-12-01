#!/bin/bash
# check.sh waits until every k8speers pod reports the full membership:
# the seed plus all workers. It exits 0 on success, 1 on timeout.
set -eu
ns=k8speers
want=$(( $(kubectl -n $ns get deploy workers -o jsonpath='{.spec.replicas}') + 1 ))
deadline=$(( $(date +%s) + ${TIMEOUT:-120} ))
while :; do
	ok=1
	for pod in $(kubectl -n $ns get pods -l group=k8speers -o name); do
		n=$(kubectl -n $ns logs "$pod" 2>/dev/null | awk '$2=="members"{n=$3} END{print n+0}')
		echo "$pod members=$n want=$want"
		[ "$n" -eq "$want" ] || ok=0
	done
	[ $ok -eq 1 ] && { echo PASS; exit 0; }
	[ "$(date +%s)" -ge $deadline ] && { echo FAIL; exit 1; }
	sleep 5
done
