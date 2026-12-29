#!/bin/sh
# Release one committed edit on the producer node a.
#   reveal.sh ROOT STATE OUT COMMIT
# Waits until follower c holds the trial's draw block, stops c cleanly,
# clones its archive, restarts the follower, signs the opening from the copy,
# then waits for the producer's release window and runs
# `work reveal`. The signer output goes to OUT; command evidence to stdout.
# Environment: as probe.sh, plus CARGO_TARGET_DIR and NACRE_CONTRIBUTOR_CARGO_CONFIG;
# NACRE_CONTRIBUTOR_GLUE runs that prebuilt signing test binary instead of cargo test,
# and NACRE_GRADIENT_CHECK_TRIAL runs `work check-trial` first (see below).
# NACRE_CONTRIBUTOR_FOLLOWER names the follower to copy (default c), and
# the archive is copied using an APFS clone (`cp -c`).
set -eu
root=$1 state=$2 out=$3 commit=$4
follower=${NACRE_CONTRIBUTOR_FOLLOWER:-c}
here=$(dirname "$0")
probe="$here/probe.sh"
repo=$(cd "$here/../.." && pwd)
height() {
    "$probe" cli "$root" "$1" chain head | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["data"]["height"])' 2>/dev/null || echo -1
}
deadline=$("$probe" cli "$root" a work release-status "$commit" --source head |
    python3 -I -c 'import json,sys; d=json.load(sys.stdin)["data"]["registration"]["deadline"]; print(d["draw_height"], d["first"], d["last"])')
set -- $deadline
draw=$1 first=$2 last=$3
echo "draw $draw, first release block $first, landing $last"
while [ "$(height "$follower")" -lt "$draw" ]; do sleep 2; done
echo "$(date +%T) \$ nacre node stop (node $follower, head $(height "$follower"))"
"$probe" stop "$root" "$follower"
copy="$root/scratch/$follower-copy-$(date +%s)"
cp -Rpc "$root/$follower/d" "$copy"
rm -rf "$copy/sidecar"
echo "$(date +%T) copied $follower's archive to $copy; restarting $follower"
"$probe" start "$root" "$follower" | cut -c1-200
echo "$(date +%T) signing the opening from the copy"
if [ -n "${NACRE_CONTRIBUTOR_GLUE:-}" ]; then
    (cd "$repo/crates/nacre" && NACRE_CONTRIBUTOR_ARCHIVE="$copy" NACRE_CONTRIBUTOR_TRAINING="$root/a/d/training" \
        NACRE_CONTRIBUTOR_STATE="$state" "$NACRE_CONTRIBUTOR_GLUE" sign_opening --ignored --nocapture 2>&1)
else
    (cd "$repo" && NACRE_CONTRIBUTOR_ARCHIVE="$copy" NACRE_CONTRIBUTOR_TRAINING="$root/a/d/training" \
        NACRE_CONTRIBUTOR_STATE="$state" cargo test ${NACRE_CONTRIBUTOR_CARGO_CONFIG:+--config "$NACRE_CONTRIBUTOR_CARGO_CONFIG"} \
        -p nacre --test local_training sign_opening -- --ignored --nocapture 2>&1)
fi | grep -E "^CALLS|test result|Error|panicked" > "$out"
cat "$out"
grep -q "^CALLS" "$out"
json=$(sed -n 's/^CALLS //p' "$out")
field() { echo "$json" | python3 -I -c "import json,sys; print(json.dumps(json.load(sys.stdin)['$1']))"; }
opening=$(field opening_ref) payload=$(field payload) budget=$(field budget)
# With NACRE_GRADIENT_CHECK_TRIAL set, run `work check-trial` on the producer
# before filing the signed opening. Record the results in OUT.check-trial.
# If scoring continues when the producer reaches last - 4, file the
# opening to meet the landing deadline. Record the check rows when it finishes.
checker=""
if [ -n "${NACRE_GRADIENT_CHECK_TRIAL:-}" ]; then
    "$here/check_trial.sh" "$root" a "$opening" > "$out.check-trial" 2>&1 &
    checker=$!
    while kill -0 "$checker" 2>/dev/null && [ "$(height a)" -lt $((last - 4)) ]; do sleep 5; done
    if kill -0 "$checker" 2>/dev/null; then
        echo "$(date +%T) check-trial still running at head $(height a); filing the opening now"
    else
        wait "$checker" || echo "check-trial exited with $?"
        echo "$(date +%T) check-trial finished before filing:"
    fi
    cat "$out.check-trial"
fi
# The opening may be released once the next block is at or past `first`.
while [ "$(height a)" -lt $((first - 1)) ]; do sleep 2; done
echo "$(date +%T) \$ nacre work release-status $commit --source head (node a, head $(height a))"
"$probe" cli "$root" a work release-status "$commit" --source head
echo
echo "$(date +%T) \$ nacre work reveal --opening $opening --payload $payload --budget $budget (node a)"
"$probe" cli "$root" a work reveal --opening "$opening" --payload "$payload" --budget "$budget"
echo " [exit $?]"
echo "$(date +%T) \$ nacre work release-status $commit --source head (node a)"
"$probe" cli "$root" a work release-status "$commit" --source head
echo
if [ -n "$checker" ] && kill -0 "$checker" 2>/dev/null; then
    wait "$checker" || true
    echo "$(date +%T) check-trial finished after filing:"
    cat "$out.check-trial"
fi
