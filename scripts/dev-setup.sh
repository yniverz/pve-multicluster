#!/bin/sh
# Development: creates the first hub admin (admin / "dev password 1") with the setup token from
# data/dev/hub.log (once) and registers the mock clusters "lab" (:18006) and "branch" (:18007),
# pinned to their current certificates. Clusters already registered are left alone.
set -eu
cd "$(dirname "$0")/.."
HUB=http://127.0.0.1:18080
jar=data/dev/cookies.txt
token=$(grep -o 'setup_token=[A-Za-z0-9_-]*' data/dev/hub.log | tail -1 | cut -d= -f2 || true)
if [ -n "$token" ]; then
	curl -s -o /dev/null -c $jar -b $jar -H 'Content-Type: application/json' \
		-d "{\"token\":\"$token\",\"username\":\"admin\",\"password\":\"dev password 1\"}" $HUB/hub/api/setup
fi
curl -sf -o /dev/null -c $jar -b $jar -H 'Content-Type: application/json' \
	-d '{"username":"admin","password":"dev password 1"}' $HUB/hub/api/login || true
csrf=$(curl -sf -c $jar -b $jar $HUB/hub/api/session | sed 's/.*"csrf":"\([^"]*\)".*/\1/')
add() { # id name url
	if curl -sf -c $jar -b $jar $HUB/hub/api/clusters | grep -q "\"id\":\"$1\""; then
		return
	fi
	fp=$(curl -sf -c $jar -b $jar -H "X-PVEMC-CSRF: $csrf" -H 'Content-Type: application/json' -d "{\"url\":\"$3\"}" \
		$HUB/hub/api/clusters/probe | sed 's/.*"fingerprint":"\([^"]*\)".*/\1/')
	curl -sf -o /dev/null -c $jar -b $jar -H "X-PVEMC-CSRF: $csrf" -H 'Content-Type: application/json' \
		-d "{\"id\":\"$1\",\"name\":\"$2\",\"nodes\":[{\"url\":\"$3\",\"fingerprint\":\"$fp\"}]}" $HUB/hub/api/clusters
}
add lab Lab https://127.0.0.1:18006
add branch Branch https://127.0.0.1:18007
echo "hub admin: admin / dev password 1; clusters lab (:18006) and branch (:18007), both root@pam / mockpass"
