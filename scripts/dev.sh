#!/bin/sh
# Development: a mock PVE cluster and the hub (plain HTTP on 127.0.0.1:18080, web/mc from disk, so a
# reload picks up changes to the override layer). Logs go to data/dev/*.log. Stop with Ctrl+C.
#   sh scripts/dev.sh            then, once, in another shell: sh scripts/dev-setup.sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p data/dev
go build -o data/dev/pve-mock ./cmd/pve-mock
go build -o data/dev/pve-multicluster ./cmd/pve-multicluster
trap 'kill 0' INT TERM EXIT
data/dev/pve-mock --listen 127.0.0.1:18006 --scenario cluster --cert-file data/dev/mock-cert.pem >data/dev/mock.log 2>&1 &
data/dev/pve-multicluster --insecure-dev --listen 127.0.0.1:18080 --data data/dev/hub --web-dir web/mc \
	--public-url http://localhost:18080 2>&1 | tee data/dev/hub.log
