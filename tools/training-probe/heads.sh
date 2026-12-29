#!/bin/sh
# Print each node's checked head (height and block ID prefix).
#   heads.sh ROOT
root=$1
probe="$(dirname "$0")/probe.sh"
for node in a b c; do
    "$probe" cli "$root" "$node" chain head 2>/dev/null | python3 -I -c '
import json, sys
node = sys.argv[1]
try:
    d = json.load(sys.stdin)["data"]
    print(node, d["height"], d["block_id"][:16])
except Exception as error:
    print(node, "unavailable", error)
' "$node"
done
