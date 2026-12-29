#!/bin/sh
# Sign and file a commitment for EDIT from a follower's archive.
#   commit_from_copy.sh ROOT NODE EDIT STATE OUT
# Waits for NODE's next block (the registration window is the two blocks
# after the copy's head), stops NODE, and clones its data root using `cp -c`.
# Restarts NODE with NACRE_SCORE_BACKEND from the environment while
# NACRE_CONTRIBUTOR_GLUE signs from the clone and writes the receipt to OUT.
# Submits the commitment to the producer and logs timestamps.
set -eu
root=$1 node=$2 edit=$3 state=$4 out=$5
here=$(cd "$(dirname "$0")" && pwd)
probe="$here/../training-probe/probe.sh"
repo=$(cd "$here/../.." && pwd)
height() {
    "$probe" cli "$root" "$1" chain head | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["data"]["height"])' 2>/dev/null || echo -1
}
start=$(height "$node")
while [ "$(height "$node")" -le "$start" ]; do sleep 2; done
echo "$(date +%T) \$ nacre node stop (node $node, head $(height "$node"))"
"$probe" stop "$root" "$node"
copy="$root/scratch/$node-copy-$(date +%s)"
cp -Rpc "$root/$node/d" "$copy"
rm -rf "$copy/sidecar"
# Signing uses the clone while the follower restarts.
echo "$(date +%T) cloned $node's archive to $copy; restarting $node in parallel"
"$probe" start "$root" "$node" > "$out.restart" 2>&1 &
restart=$!
echo "$(date +%T) signing the commitment from the copy"
(cd "$repo/crates/nacre" && NACRE_CONTRIBUTOR_ARCHIVE="$copy" NACRE_CONTRIBUTOR_EDIT="$edit" \
    NACRE_CONTRIBUTOR_TRAINING="$root/a/d/training" NACRE_CONTRIBUTOR_STATE="$state" \
    "$NACRE_CONTRIBUTOR_GLUE" sign_commitment --ignored --nocapture 2>&1) |
    grep -E "^CALLS|test result|Error|panicked" > "$out"
cat "$out"
json=$(sed -n 's/^CALLS //p' "$out")
field() { echo "$json" | python3 -I -c "import json,sys; print(json.dumps(json.load(sys.stdin)$1))"; }
commit=$(field '["commit_ref"]') budget=$(field '["budget"]')
echo "$(date +%T) \$ nacre work commit --commit $commit --budget $budget (node a, head $(height a), window $(field '["registration_window"]'))"
"$probe" cli "$root" a work commit --commit "$commit" --budget "$budget" || echo " [exit $?]"
echo
wait "$restart" || echo "restart of $node exited with $?"
cut -c1-200 "$out.restart"
echo "$(date +%T) done"
