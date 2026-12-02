#!/bin/sh
# Development: creates the first hub admin (admin / "dev password 1") with the setup token from
# data/dev/hub.log and registers the mock cluster as "lab" (pinned to its current certificate).
set -eu
cd "$(dirname "$0")/.."
HUB=http://127.0.0.1:18080
jar=data/dev/cookies.txt
token=$(grep -o 'setup_token=[A-Za-z0-9_-]*' data/dev/hub.log | tail -1 | cut -d= -f2)
curl -sf -c $jar -b $jar -H 'Content-Type: application/json' -d "{\"token\":\"$token\",\"username\":\"admin\",\"password\":\"dev password 1\"}" $HUB/hub/api/setup >/dev/null
csrf=$(curl -sf -c $jar -b $jar $HUB/hub/api/session | sed 's/.*"csrf":"\([^"]*\)".*/\1/')
fp=$(curl -sf -c $jar -b $jar -H "X-PVEMC-CSRF: $csrf" -H 'Content-Type: application/json' -d '{"url":"https://127.0.0.1:18006"}' $HUB/hub/api/clusters/probe | sed 's/.*"fingerprint":"\([^"]*\)".*/\1/')
curl -sf -c $jar -b $jar -H "X-PVEMC-CSRF: $csrf" -H 'Content-Type: application/json' \
	-d "{\"id\":\"lab\",\"name\":\"Lab\",\"nodes\":[{\"url\":\"https://127.0.0.1:18006\",\"fingerprint\":\"$fp\"}]}" $HUB/hub/api/clusters >/dev/null
echo "hub admin: admin / dev password 1; cluster lab = mock (root@pam / mockpass)"
