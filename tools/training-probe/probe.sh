#!/bin/sh
# Run three `nacre` nodes from the same test genesis over loopback.
# Node a runs `mining run` (producer and the contributor's training host);
# nodes b and c run `node start --check all` and follow a over direct peers.
#
#   probe.sh prepare ROOT           three data roots, scratch HOMEs, sidecar bundle
#   probe.sh seed ROOT              start the loopback HyperDHT seed; point the bundle at it
#   probe.sh start ROOT NODE [plain] start one node in the background
#                                   (`plain`: node a as `node start`, no miner)
#   probe.sh cli ROOT NODE ARGS...  one `nacre --json` CLI call on that node
#   probe.sh stop ROOT NODE         guarded `node stop`, then wait for the exit
#   probe.sh kill ROOT NODE         SIGTERM, then wait for the exit
#   probe.sh unseed ROOT            stop the seed
#
# ROOT/install/nacre must be a copy of the shipping binary, taken before any
# `cargo test` rebuilds target/debug/nacre. To optimize the scorer in a dev build,
# run `cargo build -p nacre --bin nacre
# --config 'profile.dev.package.nacre-scorer.opt-level=3'`.
# The shipping daemon has no setting for a private bootstrap list, so the
# bundle's `bare` is the same shim the ops_matrix loopback harness uses: it
# sets NACRE_SIDECAR_BOOTSTRAP to the seed and NACRE_SIDECAR_LOCAL_ONLY=1.
# Every process runs inside the loopback-only sandbox profile.
# Environment: NACRE_TEXT_TOKENIZER_DIR, NACRE_TEST_SIDECAR_DEPS, NACRE_SANDBOX_PROFILE
# (default: tools/macos-loopback-only.sb in this repository);
# `start` passes NACRE_SCORE_BACKEND and NACRE_SCORE_WORKERS (spec 03, Backends and node scoring) to the node.
set -eu
repo=$(cd "$(dirname "$0")/../.." && pwd)
profile=${NACRE_SANDBOX_PROFILE:-$repo/tools/macos-loopback-only.sb}
command=$1
root=$2
install="$root/install"
bundle="$install/sidecar"
principal=train1-operator
# The genesis test-only producer account (seeds 05.. and 06..).
payout=96813a8cd4de6af881817b43a1c6267da38cacb944f948f32ee970e6be53336f
operations=chain/block,chain/head,chain/trials,jobs/status,model/info,model/versions,\
jobs/list,jobs/page,jobs/read,node/peer-add,node/peers,node/status,node/stop,node/sync,wallet/balance,wallet/earnings,\
wallet/history,work/build,work/check-local,work/check-trial,work/commit,work/mining-status,work/my-edits,\
work/parent-status,work/release-status,work/results,work/reveal

home() { echo "$root/$1/h"; }
data() { (cd "$root/$1/d" && pwd -P); }

case "$command" in
prepare)
    test -x "$install/nacre"
    deps=${NACRE_TEST_SIDECAR_DEPS:?set NACRE_TEST_SIDECAR_DEPS to the sidecar dependency folder}
    tokenizer=${NACRE_TEXT_TOKENIZER_DIR:?set NACRE_TEXT_TOKENIZER_DIR to the tokenizer folder}
    cmp "$deps/package-lock.json" "$repo/sidecar/package-lock.json"
    mkdir -m 700 "$bundle"
    ln -s "$deps/node_modules" "$bundle/node_modules"
    ln -s "$(cd "$deps/node_modules/bare-runtime-darwin-arm64/bin" && pwd -P)/bare" "$bundle/real-bare"
    cp "$repo/sidecar/main.js" "$repo/sidecar/package.json" "$repo/tools/training-probe/seed.mjs" "$bundle/"
    cp -R "$repo/sidecar/src" "$repo/sidecar/vendor" "$bundle/"
    for node in a b c; do
        mkdir -m 700 "$root/$node"
        extra=""
        if [ "$node" = a ]; then extra="--payout $payout"; fi
        # shellcheck disable=SC2086
        python3 -I "$repo/tools/training-probe/prepare_node.py" --repo "$repo" \
            --tokenizer "$tokenizer" --home "$(home $node)" --data "$root/$node/d" \
            --principal "$principal" --operations "$operations" $extra
    done
    # The producer node's training directory (spec 08 §11.1).
    mkdir -m 700 "$root/a/d/training"
    ;;
seed)
    stores=$(printf '["%s/sidecar","%s/sidecar","%s/sidecar"]' "$(data a)" "$(data b)" "$(data c)")
    rm -f "$bundle/seed-ready.json"
    (sleep 2147483647 | env -i NACRE_OPS_STORES="$stores" \
        NACRE_TEST_OUTBOUND_SANDBOX=1 sandbox-exec -f "$profile" \
        "$bundle/real-bare" "$bundle/seed.mjs" > "$root/seed.out" 2> "$root/seed.err") \
        > /dev/null 2>&1 &
    echo $! > "$root/seed.pid"
    while [ ! -e "$bundle/seed-ready.json" ]; do sleep 0.2; done
    python3 -I - "$bundle/seed-ready.json" "$root/keys.json" "$bundle/bare" <<'EOF'
import json, os, sys
ids, endpoints = json.load(open(sys.argv[1]))
assert endpoints and all(e.startswith("127.0.0.1:") for e in endpoints), endpoints
keys = dict(zip("abc", (bytes(i).hex() for i in ids)))
open(sys.argv[2], "w").write(json.dumps({"keys": keys, "bootstrap": endpoints}))
shim = ("#!/bin/sh\nNACRE_SIDECAR_BOOTSTRAP='%s'\nNACRE_SIDECAR_LOCAL_ONLY=1\n"
        "export NACRE_SIDECAR_BOOTSTRAP NACRE_SIDECAR_LOCAL_ONLY\n"
        "exec \"${0%%/*}/real-bare\" \"$@\"\n") % ",".join(endpoints)
open(sys.argv[3], "w").write(shim)
os.chmod(sys.argv[3], 0o700)
print(json.dumps({"keys": keys, "bootstrap": endpoints}))
EOF
    ;;
start)
    node=$3
    d=$(data "$node")
    h=$(home "$node")
    if [ "$node" = a ] && [ "${4:-}" != plain ]; then
        set -- --json mining run --data "$d" --payout "$payout"
    elif [ "$node" = a ]; then
        set -- --json node start --data "$d"
    else
        set -- --json node start --data "$d" --check all
    fi
    stamp=$(date +%s)
    (cd "$h" && exec env -i HOME="$h" TMPDIR="$h" PATH=/usr/bin:/bin \
        ${NACRE_SCORE_BACKEND:+NACRE_SCORE_BACKEND="$NACRE_SCORE_BACKEND"} \
        ${NACRE_SCORE_WORKERS:+NACRE_SCORE_WORKERS="$NACRE_SCORE_WORKERS"} \
        NACRE_TEST_OUTBOUND_SANDBOX=1 sandbox-exec -f "$profile" "$install/nacre" "$@" \
        > "$root/$node/start-$stamp.out" 2> "$root/$node/start-$stamp.err" < /dev/null) &
    echo $! > "$root/$node/pid"
    ln -sf "start-$stamp.out" "$root/$node/start.out"
    ln -sf "start-$stamp.err" "$root/$node/start.err"
    # The first stdout line is the startup report.
    while [ ! -s "$root/$node/start-$stamp.out" ]; do
        if ! kill -0 "$(cat "$root/$node/pid")" 2>/dev/null; then
            cat "$root/$node/start-$stamp.err" >&2
            exit 1
        fi
        sleep 0.5
    done
    head -n 1 "$root/$node/start-$stamp.out"
    ;;
cli)
    node=$3
    shift 3
    d=$(data "$node")
    h=$(home "$node")
    cd /tmp
    env -i HOME="$h" TMPDIR="$h" PATH=/usr/bin:/bin \
        NACRE_TEST_OUTBOUND_SANDBOX=1 sandbox-exec -f "$profile" "$install/nacre" --json --data "$d" "$@"
    ;;
stop)
    node=$3
    "$0" cli "$root" "$node" node stop
    echo
    pid=$(cat "$root/$node/pid")
    while kill -0 "$pid" 2>/dev/null; do sleep 1; done
    ;;
kill)
    node=$3
    pid=$(cat "$root/$node/pid")
    # env and sandbox-exec exec into nacre, so the PID is the node's.
    kill -TERM "$pid" 2>/dev/null || true
    while kill -0 "$pid" 2>/dev/null; do sleep 1; done
    ;;
unseed)
    pid=$(cat "$root/seed.pid")
    pkill -TERM -P "$pid" 2>/dev/null || true
    ;;
*)
    echo "usage: probe.sh prepare|seed|start|cli|stop|kill|unseed ROOT [NODE] [ARGS]" >&2
    exit 1
    ;;
esac
