#!/bin/sh
# Install the author's AddSessionKey (permissions 48 and 49) on node a's
# private terminal, as the operator does once the author can pay for it.
#
#   session_key.sh ROOT AUTHOR KEY
#
# ROOT is a rehearsal root (rehearse.sh), AUTHOR the author account, KEY the
# session public key (base64url). REHEARSE_WALLET_PASSWORD is the disposable
# wallet's password. The submission names the head it was built at; when a
# block lands between that read and the command's own check, the command
# answers stale-reference and nothing is signed, so the step reads the head
# again and retries, at most REHEARSE_SESSION_ATTEMPTS (default 5) times.
# Prints one JSON line {"ok", "attempts", "reply"}; the last reply is in
# ROOT/session-key-add.out.
set -eu
root=$1
author=$2
key=$3
password=${REHEARSE_WALLET_PASSWORD:?set REHEARSE_WALLET_PASSWORD}
here=$(cd "$(dirname "$0")" && pwd)
probe="$here/probe.sh"
profile=${NACRE_SANDBOX_PROFILE:-$here/../macos-loopback-only.sb}
if [ "$(uname -s)" = Darwin ]; then
    jail="sandbox-exec -f $profile"
    jailed=NACRE_TEST_OUTBOUND_SANDBOX=1
else
    jail=""
    jailed=NACRE_PROBE_LOOPBACK=1
fi
json() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
data_a=$(cd "$root/a/d" && pwd -P)
limit=${REHEARSE_SESSION_ATTEMPTS:-5}
attempts=0
ok=false
while [ "$attempts" -lt "$limit" ]; do
    attempts=$((attempts + 1))
    head=$("$probe" cli "$root" a chain head | json 'json.dumps(d["data"])')
    python3 -I "$here/standing.py" session-key-add --head "$head" --account "$author" --key "$key" \
        --expiry 100000 --limit 1000000000 > "$root/work/session-key-add.json"
    submit=$(json 'json.dumps(d["submit"], separators=(",", ":"))' < "$root/work/session-key-add.json")
    action=$(json 'd["action"]' < "$root/work/session-key-add.json")
    # shellcheck disable=SC2086
    (cd /tmp && python3 -I "$here/terminal.py" --timeout 300 \
        --secret "Keystore password: =$password" --answer 'Type yes to confirm=yes' -- \
        env -i HOME="$root/a/h" TMPDIR="$root/a/h" PATH=/usr/bin:/bin $jailed $jail "$root/install/nacre" \
        --json --data "$data_a" wallet session-key-add --submit "$submit" --action "$action") \
        > "$root/session-key-add.out" 2>&1 || true
    if grep -q '^{"ok":true' "$root/session-key-add.out"; then
        ok=true
        break
    fi
    grep -q '"code":"stale-reference"' "$root/session-key-add.out" || break
done
reply=$(grep '^{' "$root/session-key-add.out" | tail -n 1 || true)
python3 -I -c 'import json,sys; print(json.dumps({"ok": sys.argv[1] == "true", "attempts": int(sys.argv[2]), "reply": sys.argv[3]}))' \
    "$ok" "$attempts" "$reply"
