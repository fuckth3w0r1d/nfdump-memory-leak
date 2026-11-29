#!/bin/sh
# Reproduce the nfcapd IPFIX template parser memory leak.
#
#   sh run.sh [datagrams per round]
#
# The target is the official Debian sid package nfdump (1.7.10-1).  The
# container has a memory limit of 64 MB, the collector is killed by the OOM
# killer while it processes the leaking datagrams.
set -e
cd "$(dirname "$0")"

BATCH=${1:-10000}

trap 'docker compose down -v >/dev/null 2>&1 || true' EXIT

docker compose down -v >/dev/null 2>&1 || true
docker compose up -d --build

i=0
while [ $i -lt 60 ]; do
	if docker compose exec -T target pidof nfcapd >/dev/null 2>&1; then
		break
	fi
	i=$((i + 1))
	sleep 1
done

docker compose cp exp/exp.py target:/tmp/exp.py

rss() {
	pid=$(docker compose exec -T target pidof nfcapd 2>/dev/null | tr -d '\r')
	docker compose exec -T target awk '/VmRSS/{print $2}' /proc/$pid/status 2>/dev/null
}

echo "=== nfcapd IPFIX template parser memory leak (CWE-401) ==="
echo "collector RSS before: $(rss) kB"

sent=0
while [ $sent -lt 1000000 ]; do
	if ! docker compose exec -T target pidof nfcapd >/dev/null 2>&1; then
		break
	fi
	docker compose exec -T target python3 /tmp/exp.py 127.0.0.1 9995 $BATCH >/dev/null 2>&1 || true
	sent=$((sent + BATCH))
done

echo "datagrams sent: $sent"
code=$(docker inspect -f '{{.State.ExitCode}}' nfdump-poc2-target)
if [ "$code" = "0" ]; then
	echo "nfcapd still running"
else
	echo "nfcapd killed, container exit code $code (137 = SIGKILL from the OOM killer)"
	docker compose logs --tail 3 target | tail -3
fi
