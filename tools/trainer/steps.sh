#!/bin/sh
# Prepare nodes, build an edit and submit its commitment. Use one scoring backend per node
# so both backends score the same blocks.
#   steps.sh up ROOT COMMIT_OUT     seed; start b (cpu), c (metal), a (metal,
#                                   no miner); peers; sync
#   steps.sh build ROOT COMMIT_OUT  `work build` (inert profile) and
#                                   `work check-local` of the built payload
#   steps.sh miner ROOT COMMIT_OUT  stop a, restart it as `mining run`, file
#                                   the commitment
# COMMIT_OUT is the signer log produced by commit_from_copy.sh.
# Environment: as tools/training-probe/probe.sh. Every command is logged with time.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
probe="$here/../training-probe/probe.sh"
command=$1 root=$2 signed=$3
json=$(sed -n 's/^CALLS //p' "$signed")
field() { echo "$json" | python3 -I -c "import json,sys; print(json.dumps(json.load(sys.stdin)$1))"; }
log() { echo "$(date +%T) \$ $*"; }
key() { python3 -I -c "import json,sys; print(json.load(open(sys.argv[1]))['keys'][sys.argv[2]])" "$root/keys.json" "$1"; }

case "$command" in
up)
    log probe.sh seed
    "$probe" seed "$root"
    log "nacre --json node start --data $root/b/d --check all (node b, NACRE_SCORE_BACKEND=cpu)"
    NACRE_SCORE_BACKEND=cpu "$probe" start "$root" b
    log "nacre --json node start --data $root/c/d --check all (node c, NACRE_SCORE_BACKEND=metal)"
    NACRE_SCORE_BACKEND=metal "$probe" start "$root" c
    log "nacre --json node start --data $root/a/d (node a, no miner, NACRE_SCORE_BACKEND=metal)"
    NACRE_SCORE_BACKEND=metal "$probe" start "$root" a plain
    for pair in "b a" "c a" "c b"; do
        set -- $pair
        log "nacre node peer add --key $(key "$2") (node $1)"
        "$probe" cli "$root" "$1" node peer add --key "$(key "$2")"
        echo
    done
    for node in b c; do
        log "nacre node sync (node $node)"
        "$probe" cli "$root" "$node" node sync
        echo
    done
    sleep 10
    for node in a b c; do
        log "nacre node peers (node $node)"
        "$probe" cli "$root" "$node" node peers
        echo
    done
    ;;
build)
    agent=$(field '["agent"]')
    payload=$(field '["payload"]')
    log "nacre work build --agent $agent (node a)"
    reply=$("$probe" cli "$root" a work build --agent "$agent")
    echo "$reply"
    job=$(echo "$reply" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["data"]["job_id"])')
    # The built artifact is the binary payload; verdict.sh prints only its
    # descriptor as text. Decoding the binary body as text can fail.
    "$here/../training-probe/verdict.sh" "$root" a "$job" 2>/dev/null || true
    log "nacre work check-local --source head --payload $payload (node a)"
    reply=$("$probe" cli "$root" a work check-local --source head --payload "$payload")
    echo "$reply"
    job=$(echo "$reply" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["data"]["job_id"])')
    "$here/../training-probe/verdict.sh" "$root" a "$job"
    log done
    ;;
miner)
    commit=$(field '["commit_ref"]')
    budget=$(field '["budget"]')
    log "nacre node stop (node a)"
    "$probe" stop "$root" a
    log "nacre --json mining run --data $root/a/d (node a, NACRE_SCORE_BACKEND=metal)"
    NACRE_SCORE_BACKEND=metal "$probe" start "$root" a
    for attempt in 1 2 3 4 5 6 7 8 9 10 11 12; do
        log "nacre work commit --commit $commit --budget $budget (node a, attempt $attempt)"
        if "$probe" cli "$root" a work commit --commit "$commit" --budget "$budget"; then
            echo " [ok $(date +%T)]"
            break
        fi
        echo " [exit $? $(date +%T)]"
        sleep 5
        status=$("$probe" cli "$root" a work release-status "$(field '["commit"]' | tr -d '"')" --source head 2>/dev/null || true)
        echo "$status"
        case "$status" in *'"ok":true'*) break ;; esac
    done
    ;;
*)
    echo "usage: steps.sh up|build|miner ROOT COMMIT_OUT" >&2
    exit 1
    ;;
esac
