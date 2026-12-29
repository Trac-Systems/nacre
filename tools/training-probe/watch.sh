#!/bin/sh
# Log a node's responsiveness. Every PERIOD seconds (default
# 10) one `chain head` read, with its wall time in milliseconds, the reply
# code and the head height, as one line per read on stdout.
#   watch.sh ROOT NODE [PERIOD]
set -u
root=$1 node=$2 period=${3:-10}
probe="$(dirname "$0")/probe.sh"
while :; do
    start=$(python3 -I -c 'import time; print(int(time.time() * 1000))')
    reply=$("$probe" cli "$root" "$node" chain head 2>&1)
    end=$(python3 -I -c 'import time; print(int(time.time() * 1000))')
    summary=$(echo "$reply" | python3 -I -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    print("no-reply"); sys.exit(0)
print("ok height=%s" % d["data"]["height"] if d.get("ok") else "error=%s" % d["error"]["code"])
')
    echo "$(date +%T) $((end - start)) ms $summary"
    sleep "$period"
done
