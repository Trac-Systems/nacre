#!/bin/sh
# Rehearse unattended training on three loopback nodes from a fresh test genesis.
#
#   rehearse.sh BINARY ROOT
#
# BINARY is a copy of the shipping `nacre` (a debug build with the scorer
# optimised, see probe.sh). ROOT is a new directory; no ancestor may be group-
# or other-writable without the sticky bit (the node refuses such data roots),
# so on macOS use one under /private/tmp. Every key, wallet, grant and data
# root is a disposable one inside ROOT.
#
# Steps, each recorded in ROOT/steps.jsonl with the state of a, b and c:
#   nodes           probe.sh prepare/seed/start: a mines, b and c check all
#   standing-setup  the operator's one-time setup as SKILL.md "Set it up" and
#                   docs/contributor-manual.md "Set up teacher-only training
#                   once" describe it: a throwaway author wallet, the session
#                   seed, training/policy.json, the source policy, models.json
#                   (a stand-in teacher on loopback), daemon, steer and
#                   categories settings
#   preflight-*     checks that self-teach can prepare data on this network
#   session-key     the author's AddSessionKey (permissions 48 and 49) on the
#                   private terminal, once the author can pay for it
#   loop-landing    loop.py daemon in self-teach mode trains, checks, files,
#                   opens and lands one edit with no person step
#   same-state      a, b and c report the same head, model hash and balances
#   scenario-a..e   the recovery scenarios
# Then ROOT/summary.json (summary.py write) and ROOT/rehearse.log.
#
# Environment: as probe.sh, plus REHEARSE_PYTHON (Python 3.10 or later with
# blake3, numpy, dilithium-py and cryptography; default NACRE_TEST_PYTHON),
# REHEARSE_FUNDING_SECONDS (default 1800: how long the session key waits for
# the author's spendable funds), REHEARSE_LOOP_SECONDS (default 1800: how
# long the loop may take to land after setup), REHEARSE_PARAMETERS (default
# `7:Maturity=25 6:WorkMin=512 6:InitialWork=512`: the parameter rows of the
# disposable test definition that test_definition.py writes from the pinned
# test genesis; empty: the pinned test genesis itself, whose block pay matures
# after 100 blocks and whose work grows each block, see test_definition.py) and
# REHEARSE_GENESIS_DAYS (default 60: that definition's genesis time is this
# many days before now, so header times stay behind the host clock and the work
# stays at WorkMin; empty: the trace's genesis time). On Linux nothing runs
# under sandbox-exec; see probe.sh for the loopback-only flags.
set -eu
binary=$1
root=$2
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
probe="$here/probe.sh"
python=${REHEARSE_PYTHON:-${NACRE_TEST_PYTHON:?set REHEARSE_PYTHON or NACRE_TEST_PYTHON}}
funding_seconds=${REHEARSE_FUNDING_SECONDS:-1800}
parameters=${REHEARSE_PARAMETERS-7:Maturity=25 6:WorkMin=512 6:InitialWork=512}
genesis_days=${REHEARSE_GENESIS_DAYS-60}
loop_seconds=${REHEARSE_LOOP_SECONDS:-1800}
tokenizer=$(cd "${NACRE_TEXT_TOKENIZER_DIR:?set NACRE_TEXT_TOKENIZER_DIR}" && pwd -P)
profile=${NACRE_SANDBOX_PROFILE:-$repo/tools/macos-loopback-only.sb}
password=rehearsal-only-wallet
model=standin-teacher
principal=train1-operator
mkdir -m 700 "$root"
root=$(cd "$root" && pwd -P)
mkdir -m 700 "$root/install" "$root/work" "$root/out" "$root/teacher"
cp "$binary" "$root/install/nacre"
exec 3>> "$root/rehearse.log"
log() { echo "$(date +%T) $*" >&3; echo "$(date +%T) $*"; }
if [ "$(uname -s)" = Darwin ]; then
    jail="sandbox-exec -f $profile"
    jailed=NACRE_TEST_OUTBOUND_SANDBOX=1
else
    jail=""
    jailed=NACRE_PROBE_LOOPBACK=1
fi
json() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
accounts=""
step() { python3 -I "$here/summary.py" step "$root" "$1" "$2" "$3" --accounts "$accounts" | tee -a /dev/fd/3; }
# One human CLI command on node a's private terminal (terminal.py answers it).
human() { (cd /tmp && python3 -I "$here/terminal.py" --timeout 300 "$@"); }
nacre_a() { echo env -i HOME="$root/a/h" TMPDIR="$root/a/h" PATH=/usr/bin:/bin $jailed $jail "$root/install/nacre"; }
height() { "$probe" cli "$root" "$1" chain head 2>/dev/null | json 'int(d["data"]["height"])' 2>/dev/null || echo -1; }
finish() {
    log "stopping the loop, the stand-in teacher and the nodes"
    [ -s "$root/work/loop.pid" ] && kill -TERM "$(cat "$root/work/loop.pid")" 2>/dev/null || true
    [ -s "$root/teacher/pid" ] && kill -TERM "$(cat "$root/teacher/pid")" 2>/dev/null || true
    sleep 2
    for node in a b c; do [ -s "$root/$node/pid" ] && "$probe" kill "$root" "$node" || true; done
    [ -s "$root/seed.pid" ] && "$probe" unseed "$root" || true
    python3 -I "$here/summary.py" write "$root" "$root/summary.json"
    log "summary: $root/summary.json"
}
trap finish EXIT

# ---- nodes -----------------------------------------------------------------
if [ -n "$parameters" ]; then
    # A private test network may bind its own table rows (each within its 06
    # range); the nodes rebuild and check this genesis at start like any other.
    time=""
    if [ -n "$genesis_days" ]; then time="--time-ms $((($(date +%s) - genesis_days * 86400) * 1000))"; fi
    # shellcheck disable=SC2086
    "$python" -I "$here/test_definition.py" --repo "$repo" --out "$root/install/definition" $time $parameters \
        > "$root/definition.json"
    NACRE_PROBE_DEFINITION=$root/install/definition
    export NACRE_PROBE_DEFINITION
    definition="a disposable test definition, the pinned test genesis with $parameters${genesis_days:+ and its time $genesis_days days ago} (genesis $(json 'd["genesis"]' < "$root/definition.json"))"
else
    definition="the pinned test genesis"
fi
log "preparing three nodes from $definition"
"$probe" prepare "$root" > "$root/prepare.out"
# The installed 07 Maturity row: u8 file, the name as varint length and bytes, then the u128 value.
maturity=$(python3 -I -c 'import sys; raw = open(sys.argv[1], "rb").read(); key = b"\x07\x08Maturity"
at = raw.index(key) + len(key); print(int.from_bytes(raw[at:at + 16], "little"))' "$root/a/d/parameters.nbe")
network=$(head -n 1 "$root/prepare.out" | json 'd["network"]')
data_a=$(cd "$root/a/d" && pwd -P)
log "creating the throwaway author wallet on node a's private terminal"
human --answer 'passphrase \(empty for none\): =' --answer 'Type yes to confirm=yes' \
    --secret "Keystore password: =$password" -- $(nacre_a) --json --data "$data_a" wallet create \
    > "$root/wallet-create.out"
author=$(grep '^{"ok":true' "$root/wallet-create.out" | json 'd["data"]["account"]')
accounts=author=$author
log "author $author"
# The host mining configuration names the payout `mining run` may use.
printf '{"version":1,"payout":"%s"}' "$author" > "$root/a/h/.nacre/mining.json"
"$probe" seed "$root" > /dev/null
started_ok() {
    if NACRE_PROBE_PAYOUT=$author "$probe" start "$root" "$1" > "$root/$1/started.json" &&
        grep -q '^{"ok":true' "$root/$1/started.json"; then
        cut -c1-160 "$root/$1/started.json" >&3
    else
        step nodes fail "node $1 did not start: $(head -c 300 "$root/$1/started.json")"
        exit 1
    fi
}
started_ok a
started_ok b
started_ok c
"$probe" peer "$root" >&3
deadline=$(($(date +%s) + 900))
while [ "$(height b)" -lt 1 ] || [ "$(height c)" -lt 1 ] || [ "$(height a)" -ne "$(height c)" ]; do
    [ "$(date +%s)" -lt "$deadline" ] || break
    sleep 5
done
if [ "$(height b)" -ge 1 ] && [ "$(height c)" -ge 1 ]; then
    step nodes pass "from $definition: a mines to the author; b and c follow a over direct peers and check every block"
else
    step nodes fail "b or c did not follow a within 900 s"
    exit 1
fi

# ---- standing setup --------------------------------------------------------
log "standing setup inside the disposable roots"
mkdir -m 700 "$root/a/h/scratch"
# `wallet session-key-new` cannot be confirmed in this checkout: its terminal
# approve() reads at most min(input_bytes, 9) bytes and the command never
# reserves input memory, so every answer is refused as cancelled. Probe it,
# then write the same seed file and print its public key with the reference.
human --answer 'Type yes to confirm=yes' -- $(nacre_a) --json --data "$data_a" \
    wallet session-key-new --account "$author" --key-id 0 > "$root/session-key-new.out" || true
if grep -q '"code":"cancelled"' "$root/session-key-new.out"; then
    newkey="wallet session-key-new answers cancelled to the typed confirmation (ConsoleTerminal input budget 0); the kit wrote the seed file instead"
    key=$("$python" -I "$here/standing.py" seed --repo "$repo" --data "$data_a" --account "$author" | json 'd["key"]')
else
    newkey="wallet session-key-new created the seed"
    key=$(grep '^{"ok":true' "$root/session-key-new.out" | json 'd["data"]')
fi
log "$newkey"
endpoint_wait=$(($(date +%s) + 30))
(cd /tmp && exec env -i PATH=/usr/bin:/bin $jailed $jail python3 -I "$here/teacher_standin.py" \
    --ready "$root/teacher/ready.json" --model "$model" > "$root/teacher/out" 2>&1) &
echo $! > "$root/teacher/pid"
while [ ! -s "$root/teacher/ready.json" ] && [ "$(date +%s)" -lt "$endpoint_wait" ]; do sleep 0.5; done
endpoint=$(json 'd["endpoint"]' < "$root/teacher/ready.json")
# The rehearsal's venv: the Python with the data tools' and trainer's packages
# (its base site-packages by a .pth file). Self-teach runs the data tools as
# `python -E -s TOOL` (self_teach.py), so their sibling imports resolve from the
# script directory; preflight-prepare checks exactly that invocation.
"$python" -m venv --without-pip "$root/venv"
site=$("$root/venv/bin/python" -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')
base=$("$python" -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')
printf '%s\n' "$base" > "$site/rehearsal.pth"
venv_python=$root/venv/bin/python
if failure=$(cd /tmp && "$venv_python" -E -s "$repo/tools/contributor/data/prepare.py" --help 2>&1 > /dev/null); then
    prepare_result=pass prepare_reason="python -E -s prepare.py --help runs (as self-teach runs it)"
else
    prepare_result=fail prepare_reason="python -E -s prepare.py --help: $(echo "$failure" | tail -n 1)"
fi
python3 -I "$here/standing.py" files --repo "$repo" --data "$data_a" --home "$root/a/h" \
    --out "$root/out/run" --work "$root/work" --nacre "$root/install/nacre" --python "$venv_python" \
    --tokenizer "$tokenizer" --principal "$principal" --network "$network" --author "$author" \
    --endpoint "$endpoint" --model "$model" >&3
# The exam catalog binding export_catalog.py requires, as self-teach writes it
# (contributor_loop/catalog.py write_binding) before each export; written here
# once for the preflight export below.
"$venv_python" -I - "$data_a" "$repo" "$network" <<'EOF'
import os, sys
data, repo, network = sys.argv[1], sys.argv[2], int(sys.argv[3])
sys.path.insert(0, os.path.join(repo, "tools", "contributor", "loop"))
from contributor_loop import catalog
catalog.write_binding(data, {"network": network, "fork": 0})
EOF
log "restarting node a so it reads training/policy.json and models.json"
"$probe" stop "$root" a >&3
started_ok a
models=$(cd /tmp && env -i HOME="$root/a/h" TMPDIR="$root/a/h" PATH=/usr/bin:/bin $jailed $jail \
    "$root/install/nacre" --json agent models --data "$data_a" | json 'json.loads(d["data"]["text"])["teachers"]')
if [ "$models" = "['$model']" ]; then
    step standing-setup pass "author wallet, training/policy.json grant (teacher_build weight-space and gradient), source policy, models.json teacher role on the loopback stand-in, daemon/steer/categories settings; $newkey"
else
    step standing-setup fail "agent models lists teachers $models"
fi
step preflight-prepare "$prepare_result" "$prepare_reason"
if catalog=$(cd /tmp && env -i HOME="$root/a/h" TMPDIR="$root/a/h" PATH=/usr/bin:/bin "$venv_python" -E -s \
        "$repo/tools/contributor/data/export_catalog.py" "$data_a" --out "$root/work/catalog-check.jsonl" 2>&1); then
    step preflight-catalog pass "export_catalog.py exports the checked catalog of the Pool $(python3 -I -c 'import json,sys; print(json.loads(open(sys.argv[1]).readline())["catalog"]["pool"][:16])' "$root/work/catalog-check.jsonl") (binding by the loop's catalog.write_binding)"
else
    step preflight-catalog fail "export_catalog.py: $(echo "$catalog" | tail -n 1): self-teach preparation then waits with: the checked catalog export is missing or empty"
fi

# ---- the unattended service ------------------------------------------------
log "starting loop.py daemon in self-teach mode on node a"
(cd /tmp && exec env -i HOME="$root/a/h" TMPDIR="$root/a/h" PATH=/usr/bin:/bin $jailed $jail "$venv_python" -I \
    "$repo/tools/contributor/loop/loop.py" daemon --config "$root/work/daemon.json" \
    > "$root/work/loop.out" 2> "$root/work/loop.err" < /dev/null) &
echo $! > "$root/work/loop.pid"
started=$(date +%s)

# ---- session key: the operator's AddSessionKey once the author can pay ----
asset=0000000000000000000000000000000000000000000000000000000000000000
spendable() { "$probe" cli "$root" a wallet balance --account "$author" --asset "$asset" \
    --source head 2>/dev/null | json 'int(d["data"]["spendable"])' 2>/dev/null || echo 0; }
deadline=$(($(date +%s) + funding_seconds))
while [ "$(spendable)" -lt 10000000 ] && [ "$(date +%s)" -lt "$deadline" ]; do sleep 15; done
if [ "$(spendable)" -ge 10000000 ]; then
    added=$(REHEARSE_WALLET_PASSWORD=$password sh "$here/session_key.sh" "$root" "$author" "$key")
    tries=$(echo "$added" | json 'd["attempts"]')
    if [ "$(echo "$added" | json 'd["ok"]')" = True ]; then
        step session-key pass "AddSessionKey with actions 844424930131968 (bits 48 and 49), no co-key, NACRE daily limit, expiry 100000, signed on the private terminal (attempt $tries)"
    else
        step session-key fail "wallet session-key-add after $tries attempts (it retries only stale-reference): $(echo "$added" | json 'd["reply"]')"
    fi
else
    step session-key not-reached "the author's block pay is not spendable after ${funding_seconds} s (head $(height a)): 07 Maturity is $maturity blocks on this network and a session record needs a deposit, so the node cannot sign filings before then"
fi

# ---- the landing -----------------------------------------------------------
deadline=$((started + loop_seconds))
while [ "$(date +%s)" -lt "$deadline" ]; do
    if [ "$(python3 -I "$here/summary.py" history "$data_a/contributor/history.jsonl" |
        json 'd["landed"] is not None')" = True ]; then
        break
    fi
    sleep 30
done
status=$(python3 -I -c 'import json,sys; s=json.load(open(sys.argv[1])); print("%s: %s" % (s["state"], s["paused_reason"]))' \
    "$data_a/contributor/status.json" 2>/dev/null || echo "no status")
teach=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("reason"))' \
    "$root/work/loop/self-teach.json" 2>/dev/null || echo "no self-teach status")
python3 -I "$here/summary.py" history "$data_a/contributor/history.jsonl" > "$root/work/history-counts.json"
count() { json "d[\"$1\"]" < "$root/work/history-counts.json"; }
rows=$(count rows)
# Graded from this final snapshot: the wait above may end before its first
# read (the funding wait passed the deadline) or sleep through the landing.
landed=$(json 'json.dumps(d["landed"], sort_keys=True) if d["landed"] else ""' < "$root/work/history-counts.json")
log "loop status $status; self-teach $teach; history rows $rows"
if [ -n "$landed" ]; then
    step loop-landing pass "history: $landed"
else
    step loop-landing fail "no landed history row after ${loop_seconds} s; loop status $status; self-teach: $teach; history rows: $rows"
fi

# ---- same state on a, b and c ----------------------------------------------
target=$(height a)
deadline=$(($(date +%s) + 600))
while { [ "$(height b)" -lt "$target" ] || [ "$(height c)" -lt "$target" ]; } && [ "$(date +%s)" -lt "$deadline" ]; do
    sleep 5
done
python3 -I "$here/summary.py" same "$root" --accounts "$accounts" > "$root/work/same.json"
at=$(json 'd["height"]' < "$root/work/same.json")
gaps=$(json 'json.dumps(d["missing"], sort_keys=True) if d["missing"] else ""' < "$root/work/same.json")
if [ "$(json 'd["same"]' < "$root/work/same.json")" = True ]; then
    step same-state pass "at height $at a, b and c report the same block ID, model hash and author balances"
elif [ -n "$gaps" ]; then
    step same-state fail "at height $at not every read answered in full: $gaps; $(json 'json.dumps(d["nodes"], sort_keys=True)' < "$root/work/same.json")"
else
    step same-state fail "at height $at a, b and c differ: $(json 'json.dumps(d["nodes"], sort_keys=True)' < "$root/work/same.json")"
fi

# ---- scenarios -------------------------------------------------------------
nogain=$(count no_gain) filed=$(count filed)
retried=$(json '"cycle %s (%s) after cycle %s" % (d["retry"]["next_cycle"], d["retry"]["next_outcome"], d["retry"]["no_gain_cycle"]) if d["retry"] else ""' \
    < "$root/work/history-counts.json")
if [ -n "$retried" ]; then
    step scenario-a pass "a result without gain was followed by a later attempt: $retried ($nogain without gain of $rows rows)"
elif [ "$rows" -eq 0 ]; then
    step scenario-a not-reached "the loop finished no attempt: $teach"
elif [ "$nogain" -eq 0 ]; then
    step scenario-a not-reached "no attempt ended without gain ($rows rows)"
else
    step scenario-a fail "$nogain rows without gain of $rows: no later attempt after one"
fi
if [ -z "$landed" ] || [ "$filed" -eq 0 ]; then
    reason="needs a filed edit of the loop first; no edit was filed"
    step scenario-b not-reached "$reason (and an overlapping landing by another author, which needs that author's own signer)"
    step scenario-c not-reached "$reason"
    step scenario-d not-reached "$reason"
else
    step scenario-b not-supported-yet "the kit files no other author's overlapping edit yet"
    step scenario-c not-supported-yet "the kit does not yet hold the producer back to miss the window"
    step scenario-d not-supported-yet "the kit does not yet stop node a between commit-prepare and the opening"
fi
if grep -q 're-export\|reexport' "$repo/tools/contributor/trainer/trainer.py"; then
    step scenario-e not-reached "needs a size refusal of a filed edit first"
else
    step scenario-e not-supported-yet "trainer.py has only inspect, attempt, evaluate and fit-growth: no compact re-export from a saved result (spec/contributor-loop.md: one compact re-export per trained delta)"
fi
