#!/bin/sh
# Development: rebuilds and restarts the hub or the mocks (started by scripts/dev.sh, or by this
# script) in the background, keeping data/dev (the mocks keep their certificates, so the pins hold).
# Two mocks of the cluster scenario: "lab" on :18006 and "branch" on :18007 (same node names and
# VMIDs, so a request to the wrong cluster shows).
#   sh scripts/dev-restart.sh hub|mock|all
set -eu
cd "$(dirname "$0")/.."
mkdir -p data/dev
what=${1:-all}
if [ "$what" = mock ] || [ "$what" = all ]; then
	pkill -f 'data/dev/pve-mock' || true
	go build -o data/dev/pve-mock ./cmd/pve-mock
	nohup data/dev/pve-mock --listen 127.0.0.1:18006 --scenario cluster --cert-file data/dev/mock-cert.pem >data/dev/mock.log 2>&1 &
	nohup data/dev/pve-mock --listen 127.0.0.1:18007 --scenario cluster --cluster-name branch \
		--cert-file data/dev/mock2-cert.pem >data/dev/mock2.log 2>&1 &
fi
if [ "$what" = hub ] || [ "$what" = all ]; then
	pkill -f 'data/dev/pve-multicluster' || true
	go build -o data/dev/pve-multicluster ./cmd/pve-multicluster
	nohup data/dev/pve-multicluster --insecure-dev --listen 127.0.0.1:18080 --data data/dev/hub --web-dir web/mc \
		--public-url http://localhost:18080 >>data/dev/hub.log 2>&1 &
fi
for i in $(seq 1 50); do
	curl -sf http://127.0.0.1:18080/healthz >/dev/null 2>&1 && break
	sleep 0.2
done
echo "restarted: $what"
