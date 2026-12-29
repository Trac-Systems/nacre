#!/bin/sh
# Wait for a job on a node, then print its status and, for a
# completed job with an artifact, the decoded artifact and its body.
#   verdict.sh ROOT NODE JOB_ID
root=$1 node=$2 job=$3
probe="$(dirname "$0")/probe.sh"
while :; do
    status=$("$probe" cli "$root" "$node" jobs status --job-id "$job")
    state=$(echo "$status" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["data"]["state"])')
    case "$state" in queued|running|paused) sleep 5 ;; *) break ;; esac
done
echo "$status"
decode='import base64, json, sys
s = json.load(sys.stdin)["data"]
print(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)).decode())'
artifact=$(echo "$status" | python3 -I -c 'import json,sys; r=json.load(sys.stdin)["data"]["result"]; print(r["id"] if r else "")')
[ -n "$artifact" ] || exit 0
descriptor=$("$probe" cli "$root" "$node" jobs read --id "$artifact" --offset 0 --length 4096 | python3 -I -c "$decode")
echo "$descriptor"
digest=$(echo "$descriptor" | python3 -I -c 'import json,sys; print(json.load(sys.stdin).get("digest",""))')
[ -n "$digest" ] || exit 0
"$probe" cli "$root" "$node" jobs read --id "$digest" --offset 0 --length 65536 | python3 -I -c "$decode"
