#!/bin/sh
# Run `work check-trial` for one signed opening on a node
# and print every row of the finished job.
#   check_trial.sh ROOT NODE OPENING_REF_JSON [JOB_ID STARTED_EPOCH]
# The opening and its trial proof must already be provisioned in the node's
# training directory (tools/training-probe/reveal.sh signs them). Nothing is filed.
# With JOB_ID (and the job's start time in epoch seconds) it resumes
# waiting for an already started check instead of starting one. A status
# read that the node answers with an error (it is briefly unavailable while
# a large filing lands) is retried rather than ending the wait.
set -eu
root=$1 node=$2 opening=$3
probe="$(dirname "$0")/probe.sh"
field() { python3 -I -c "import json,sys; print(json.load(sys.stdin)$1)"; }
if [ -n "${4:-}" ]; then
    job=$4 started=${5:-$(date +%s)}
    echo "$(date +%T) resuming the wait for check-trial job $job (node $node)"
else
    echo "$(date +%T) \$ nacre work check-trial --opening $opening --source head --limit 100 (node $node)"
    reply=$("$probe" cli "$root" "$node" work check-trial --opening "$opening" --source head --limit 100)
    echo "$reply"
    job=$(echo "$reply" | field '["data"]["job_id"]')
    started=$(date +%s)
fi
while :; do
    status=$("$probe" cli "$root" "$node" jobs status --job-id "$job" 2>/dev/null || true)
    state=$(echo "$status" | field '["data"]["state"]' 2>/dev/null || echo retry)
    case "$state" in queued|running|paused|retry) sleep 5 ;; *) break ;; esac
done
echo "$(date +%T) check-trial job $state after $(($(date +%s) - started)) s"
echo "$status"
cursor=""
while :; do
    if [ -n "$cursor" ]; then
        page=$("$probe" cli "$root" "$node" jobs page --job-id "$job" --cursor "$cursor")
    else
        page=$("$probe" cli "$root" "$node" jobs page --job-id "$job")
    fi
    echo "$page" | python3 -I -c '
import json, sys
page = json.load(sys.stdin)
if not page.get("ok"):
    print(json.dumps(page)); sys.exit(0)
for row in page["data"]["items"]:
    print("ROW", row["name"], row["value"], json.dumps({k: v for k, v in row.items() if k not in ("name", "value")}))
'
    cursor=$(echo "$page" | python3 -I -c 'import json,sys; d=json.load(sys.stdin); c=(d.get("data") or {}).get("next_cursor"); print(c or "")')
    [ -n "$cursor" ] || break
done
