#!/usr/bin/env bash
# The AgentHub release gate (spec 13 §6). It checks builds and assembles release metadata.
# Nothing here signs, tags, uploads or publishes.
#
#   ci/agenthub.sh darwin-arm64 | linux-arm64 | linux-x64
#       The whole gate for one target: preflight (with the locked sidecar packages staged
#       from integrity-checked tarballs), two clean release builds of the checked-out revision
#       with one SHA-256, the artifact checks, its provenance statement, then on a host that
#       runs the target the RandomX and Manifest 2 engine checks and the fresh install.
#   ci/agenthub.sh fresh_install [PLATFORM]
#       The same gate, for PLATFORM or the host's platform.
#   ci/agenthub.sh check PLATFORM [DIST]
#       The preflight and the checks on an existing dist directory (default: the gate's), for
#       example a linux-x64 build from an arm64 host on an x64 machine, or a Windows dist
#       (whose runtime checks are packaging/windows/verify.ps1's).
#   ci/agenthub.sh release --source-archive TAR DIST...
#       The detached agenthub.json from the tagged commit: every declared asset's digest, each
#       with passing results for that digest, its provenance and the tagged source archive.
#
# Every check prints `status=<pass|fail|not run> check=<name>`, and the gate ends with one
# JSON summary line, also written beside the artifact as <asset>.results-<build|check>.json.
# Exit 0: every check of the run passed (candidate runs leave the release tag and the signed
# attestation `not run`). Exit 1: a check failed or never reported. Exit 3: a required check
# did not run.
#
# Environment:
#   AGENTHUB_WORK      work root (default target/agenthub); each platform uses its own folder
#   AGENTHUB_JOBS      cargo jobs (default 6)
#   AGENTHUB_RELEASE=1 also require tag v<version> at HEAD and the signed GitHub attestation
#                      (`gh attestation verify`, contacts GitHub; AGENTHUB_ATTESTATION=bundle)
#   AGENTHUB_NPM_CACHE the npm content cache holding the locked tarballs (default
#                      ~/.npm/_cacache; `npm ci` of the lock fills it)
#   AGENTHUB_SANDBOX   command prefix that confines everything that runs the artifact to
#                      loopback. It is always applied. Default on macOS: sandbox-exec with
#                      tools/macos-loopback-only.sb. Linux needs it, or AGENTHUB_CONFINED=1 on
#                      a runner whose network namespace has only loopback (the gate checks
#                      the routes, addresses and interfaces of both families).
#   AGENTHUB_RUN_FOREIGN=1  run the runtime checks although the host is another platform
#                      (an emulator registered with binfmt)
#   NACRE_TEXT_TOKENIZER_DIR  the pinned tokenizer 0 files the fixtures copy (required)
#   AGENTHUB_PYTHON    Python 3.11+ (default NACRE_TEST_PYTHON, then python3)
# Linux cross builds take the usual CC_<target>, CXX_<target> and
# CARGO_TARGET_<TARGET>_LINKER variables, and the npm cache must hold the target's Bare
# runtime tarball (`npm ci --os=linux --cpu=x64` on an arm64 host).
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
python=${AGENTHUB_PYTHON:-${NACRE_TEST_PYTHON:-python3}}
jobs=${AGENTHUB_JOBS:-6}
release=${AGENTHUB_RELEASE:-0}
cargo=${CARGO:-cargo}
# The test commands run from the repository root; keep a caller's relative target there.
case ${CARGO_TARGET_DIR:-/} in
/*) ;;
*) export CARGO_TARGET_DIR="$PWD/$CARGO_TARGET_DIR" ;;
esac
# The runtime checks a host that cannot run the artifact leaves `not run`.
runtime_checks="sandbox work-modes manifest-2 fresh-install"
# Failed checks that judge release terms and still let the gate run the artifact.
terms="size licenses third-party-licenses"

die() {
    echo "agenthub: $*" >&2
    exit 1
}

target_of() {
    case $1 in
    darwin-arm64) echo aarch64-apple-darwin ;;
    linux-arm64) echo aarch64-unknown-linux-gnu ;;
    linux-x64) echo x86_64-unknown-linux-gnu ;;
    win32-arm64) echo aarch64-pc-windows-msvc ;;
    win32-x64) echo x86_64-pc-windows-msvc ;;
    *) return 1 ;;
    esac
}

host_platform() {
    case "$(uname -s)-$(uname -m)" in
    Darwin-arm64) echo darwin-arm64 ;;
    Linux-aarch64 | Linux-arm64) echo linux-arm64 ;;
    Linux-x86_64) echo linux-x64 ;;
    *) echo unknown ;;
    esac
}

helper() {
    "$python" -I -B "$repo/ci/agenthub.py" "$@"
}

record() {
    local line="status=$1 check=$2"
    [ -n "${3:-}" ] && line="$line detail=$3"
    echo "$line" | tee -a "$results"
}

failures() {
    grep -c '^status=fail ' "$results" || true
}

# Run a helper command and keep its status lines. A helper that exits nonzero without
# reporting a failed check crashed: that is a failure of its own.
checks() {
    local status=0 before
    before=$(failures)
    helper "$@" | tee -a "$results" || status=$?
    if [ "$status" -ne 0 ] && [ "$(failures)" -eq "$before" ]; then
        record fail "helper-$1" "ci/agenthub.py $1 exited $status without a failed check"
    fi
    return "$status"
}

# The prefix that confines a command to loopback, after proving it does. The configured
# wrapper is always applied; the probe only confirms it.
sandbox_prefix() {
    local probe=()
    if [ -n "${AGENTHUB_SANDBOX:-}" ]; then
        read -r -a sandbox <<< "$AGENTHUB_SANDBOX"
    elif [ "$(uname -s)" = Darwin ]; then
        sandbox=(env NACRE_TEST_OUTBOUND_SANDBOX=1 sandbox-exec -f "${AGENTHUB_SANDBOX_PROFILE:-$repo/tools/macos-loopback-only.sb}")
    elif [ "${AGENTHUB_CONFINED:-0}" = 1 ]; then
        sandbox=()
        probe=(--confined)
    else
        return 1
    fi
    ${sandbox[@]+"${sandbox[@]}"} "$python" -I -B "$repo/ci/agenthub.py" sandbox-probe ${probe[@]+"${probe[@]}"} \
        | tee -a "$results" | grep -q '^status=pass'
}

# One clean release build of $revision in the shared build folder, moved to $work/$1. Every
# step is checked: the function runs as an `if` condition, where errexit does not apply.
build_once() {
    local slot=$1 out="$work/build" started=$SECONDS
    if ! rm -rf "$out" "${work:?}/$slot" || [ -e "$out" ] || [ -e "$work/$slot" ]; then
        record fail "build-$slot" "cannot clear $out or $work/$slot"
        return 1
    fi
    if ! mkdir -p "$out" "$work/$slot"; then
        record fail "build-$slot" "cannot create $out or $work/$slot"
        return 1
    fi
    echo "agenthub: clean build $slot of $platform ($target), log $work/build-$slot.log" >&2
    # The artifact check reports the release size limit after both builds.
    if ! "$python" -I -B "$repo/packaging/bundle.py" build --target "$target" --out-dir "$out" \
        --cargo "$cargo" --jobs "$jobs" --node-modules "$work/modules/node_modules" --defer-size-check \
        --source-revision "$revision" > "$work/build-$slot.log" 2>&1; then
        tail -n 20 "$work/build-$slot.log" >&2
        record fail "build-$slot" "see $work/build-$slot.log"
        return 1
    fi
    if ! mv "$out/$asset" "$out/$asset.json" "$work/$slot/" || [ ! -f "$work/$slot/$asset" ] \
        || [ ! -f "$work/$slot/$asset.json" ]; then
        record fail "build-$slot" "cannot move the build to $work/$slot"
        return 1
    fi
    if ! rm -rf "$out" || [ -e "$out" ]; then
        record fail "build-$slot" "cannot remove $out"
        return 1
    fi
    record pass "build-$slot" "$((SECONDS - started)) s"
}

engine_checks() {
    local log="$work/engine.log" status=0 name
    : > "$log"
    # RandomX: NacreRX1 known answers in light mode, the stock difference, and full mode
    # (the 2 GiB dataset) against light mode on the same answers. Captured output is shown
    # so the log keeps the timings and a skip cannot pass unseen. The tests run from this
    # script's checkout, whatever the caller's directory.
    (cd "$repo" && "$cargo" test --release --locked --target "$target" -j "$jobs" -p nacre-randomx \
        --test known_answers -- --include-ignored --test-threads 1 --show-output) >> "$log" 2>&1 || status=$?
    if [ "$status" -eq 0 ] && grep -q "^full and light hashes matched all 6 known answers$" "$log" \
        && grep -q "^test full_and_light_match_known_answers \.\.\. ok$" "$log" \
        && grep -q "^test matches_every_nacre_known_answer_and_differs_from_stock \.\.\. ok$" "$log"; then
        record pass work-modes "NacreRX1 known answers in light and full mode"
    else
        record fail work-modes "see $log"
    fi
    # The Manifest 2 adapter on dense, MTP and heterogeneous layouts.
    status=0
    local adapter=(
        tests::production_dense_and_mtp_width_projection
        tests::heterogeneous_f32_roundtrip_preserves_all_bits_and_true_geometry
        tests::bridge::format_two_heterogeneous_growth_incremental_export_and_verified_restore
    )
    (cd "$repo" && "$cargo" test --release --locked --target "$target" -j "$jobs" -p nacre-export --lib -- \
        --exact "${adapter[@]}" --show-output) >> "$log" 2>&1 || status=$?
    for name in "${adapter[@]}"; do
        grep -q "^test $name \.\.\. ok$" "$log" || status=1
    done
    if [ "$status" -eq 0 ] && ! grep -q "skipping artifact-dependent test" "$log"; then
        record pass manifest-2 "${#adapter[@]} adapter tests"
    else
        record fail manifest-2 "see $log"
    fi
}

fresh_install_check() {
    local app=$1 log="$work/fresh-install.log" status=0
    if ! sandbox_prefix; then
        record fail fresh-install "no loopback-only sandbox: set AGENTHUB_SANDBOX (or AGENTHUB_CONFINED=1)"
        return
    fi
    # Build outside the sandbox, then run the case confined to loopback. Its output passes
    # through the credential filter before any of it is written.
    (cd "$repo" && "$cargo" test --locked -j "$jobs" -p nacre --test ops_matrix --no-run) > "$log" 2>&1 || status=$?
    if [ "$status" -eq 0 ]; then
        (cd "$repo" && ${sandbox[@]+"${sandbox[@]}"} env NACRE_TEST_APP="$app" NACRE_TEST_APP_PLATFORM="$platform" \
            "$cargo" test --locked -j "$jobs" -p nacre --test ops_matrix -- --ignored --exact fresh_install::fresh_install \
            --nocapture) 2>&1 | helper redact >> "$log" || status=$?
    fi
    grep '^fresh_install: ' "$log" || true
    if [ "$status" -eq 0 ] && grep -q "test result: ok. 1 passed" "$log"; then
        record pass fresh-install "$(grep -c '^fresh_install: ' "$log") steps"
    else
        record fail fresh-install "see $log"
    fi
}

# Checks that failed so far and stop the gate from running the artifact: everything but
# the release-term checks, and in release mode a missing tag or attestation.
launch_blockers() {
    awk -v release="$release" -v terms=" $terms " '
        match($0, /check=[^ ]+/) {
            name = substr($0, RSTART + 6, RLENGTH - 6)
            if ($0 ~ /^status=fail / && index(terms, " " name " ") == 0) print name
            else if ($0 ~ /^status=not run / && release == "1" && (name == "release-tag" || name == "attestation")) print name
        }' "$results" | sort -u | tr '\n' ' ' | sed 's/ $//'
}

# The checks on $1/$asset. Sets checked_app and checked_digest once it reads the artifact.
check_dist() {
    local dist=$1 app blocked name
    if [ ! -f "$dist/$asset" ]; then
        record fail artifact "no $asset in $dist"
        return
    fi
    app="$(cd "$dist" && pwd -P)/$asset"
    if ! checked_digest=$(helper digest "$app"); then
        record fail artifact "cannot read $app"
        return
    fi
    checked_app=$app
    checks verify-artifact --platform "$platform" --artifact "$app" || true
    if [ ! -f "$app.intoto.json" ]; then
        checks provenance --platform "$platform" --artifact "$app" --out "$app.intoto.json" || true
    fi
    local signed=()
    [ -n "${AGENTHUB_ATTESTATION:-}" ] && signed=(--bundle "$AGENTHUB_ATTESTATION")
    local flags=()
    [ "$release" = 1 ] && flags=(--release)
    checks verify-provenance --platform "$platform" --artifact "$app" --statement "$app.intoto.json" \
        ${flags[@]+"${flags[@]}"} ${signed[@]+"${signed[@]}"} || true
    # Windows assets run under packaging/windows/verify.ps1 on Windows.
    case $platform in win32-*) return ;; esac
    if [ "$(host_platform)" != "$platform" ] && [ "${AGENTHUB_RUN_FOREIGN:-0}" != 1 ]; then
        for name in $runtime_checks; do
            record "not run" "$name" "this $(host_platform) host does not run $platform; use ci/agenthub.sh check $platform"
        done
        return
    fi
    blocked=$(launch_blockers)
    if [ -n "$blocked" ]; then
        for name in $runtime_checks; do
            record "not run" "$name" "the gate does not run an artifact that failed: $blocked"
        done
        return
    fi
    if [ -z "${NACRE_TEXT_TOKENIZER_DIR:-}" ] || [ ! -d "$NACRE_TEXT_TOKENIZER_DIR" ]; then
        record "not run" sandbox "no tokenizer"
        for name in work-modes manifest-2 fresh-install; do
            record fail "$name" "set NACRE_TEXT_TOKENIZER_DIR to the pinned tokenizer 0 files"
        done
        return
    fi
    engine_checks
    fresh_install_check "$app"
}

# The JSON summary of this run, for the artifact it checked if it reached one.
summary() {
    local kind=$1 artifact=()
    [ -n "$checked_app" ] && artifact=(--artifact "$checked_app" --digest "$checked_digest")
    helper summary --results "$results" --platform "$platform" --kind "$kind" --release "$release" \
        ${artifact[@]+"${artifact[@]}"}
}

setup() {
    platform=$1
    target=$(target_of "$platform") || die "unknown platform $platform"
    asset="nacre-$platform"
    case $platform in win32-*) asset="$asset.exe" ;; esac
    work="${AGENTHUB_WORK:-$repo/target/agenthub}/$platform"
    mkdir -p "$work"
    work=$(cd "$work" && pwd -P)
    results="$work/results.txt"
    : > "$results"
    checked_app=""
    checked_digest=""
    preflight_flags=()
    [ "$release" = 1 ] && preflight_flags=(--release)
    return 0
}

gate() {
    setup "$1"
    case $platform in win32-*) die "Windows assets build with packaging/windows/build.ps1; check them with ci/agenthub.sh check" ;; esac
    revision=$(git -C "$repo" rev-parse HEAD)
    local staged=0
    if rm -rf "$work/modules" && [ ! -e "$work/modules" ]; then
        staged=1
    else
        record fail sidecar-lock "cannot clear $work/modules"
    fi
    if [ "$staged" = 1 ] && checks preflight --platform "$platform" --modules "$work/modules" \
        ${preflight_flags[@]+"${preflight_flags[@]}"} && build_once a && build_once b; then
        if checks compare --platform "$platform" "$work/a" "$work/b"; then
            if rm -rf "$work/dist" && mkdir -p "$work/dist" && cp -p "$work/a/$asset" "$work/a/$asset.json" "$work/dist/"; then
                check_dist "$work/dist"
            else
                record fail artifact "cannot stage $work/dist"
            fi
        fi
    fi
    summary build
}

check_only() {
    setup "$1"
    checks preflight --platform "$platform" ${preflight_flags[@]+"${preflight_flags[@]}"} || true
    check_dist "${2:-$work/dist}"
    summary check
}

# The helper gets only the archive and the dist folders, after an option terminator, so no
# dry-run flag of the helper reaches the release output.
release_manifest() {
    [ "${1:-}" = --source-archive ] && [ $# -ge 3 ] || die "usage: ci/agenthub.sh release --source-archive TAR DIST..."
    local archive=$2 flags=()
    shift 2
    [ "$release" = 1 ] && flags=(--release)
    local out="${AGENTHUB_WORK:-$repo/target/agenthub}/release"
    mkdir -p "$out"
    helper release --out "$out/agenthub.json" --source-archive "$archive" ${flags[@]+"${flags[@]}"} -- "$@"
}

main() {
    case ${1:-} in
    darwin-arm64 | linux-arm64 | linux-x64) gate "$1" ;;
    fresh_install) gate "${2:-$(host_platform)}" ;;
    check) [ $# -ge 2 ] || die "usage: ci/agenthub.sh check PLATFORM [DIST]"; check_only "$2" "${3:-}" ;;
    release) shift; release_manifest "$@" ;;
    *) sed -n '2,44p' "${BASH_SOURCE[0]}" >&2; exit 1 ;;
    esac
}

# Sourcing defines the functions only (ci/tests/test_agenthub_sh.py).
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    main "$@"
fi
