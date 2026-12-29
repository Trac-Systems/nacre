#!/usr/bin/env bash
# Collect the Unix test cell on Apple Silicon. Use the resulting receipt with
# the other matrix receipts under --results, or with the Linux receipts under
# --unix-results when using split roots. The receipt, the staging folder and the
# virtual environment go to the git-ignored .local/ folder, and the pinned
# tokenizer is staged in its input directory .local/inputs/tokenizer.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"

refuse() {
    printf '%s: %s\n' "$1" "$2" >&2
    exit 1
}

if [[ $(uname -s) != Darwin || $(uname -m) != arm64 ]]; then
    refuse unavailable "The local macOS cell requires an Apple Silicon Mac."
fi

results="$root/.local/ci-results"
cell=unix-macos-15-aarch64-apple-darwin
if [[ -e "$results/$cell" ]]; then
    refuse receipt_exists "Move the existing receipt out of $results before collecting a new one."
fi

mkdir -p "$results"
stage=$(mktemp -d "$root/.local/macos-ci.XXXXXX")
logs="$stage/logs"
mkdir "$logs"
echo "Collecting local macOS evidence in $stage"

record_revision() {
    git rev-parse --verify HEAD > "$1" ||
        refuse git_failure "Could not record HEAD in $1."
}

require_clean_tree() {
    git --no-optional-locks -c core.fsmonitor=false status --porcelain=v1 \
        --untracked-files=all --ignore-submodules=none > "$1" ||
        refuse git_failure "Could not record Git status in $1."
    [[ ! -s "$1" ]] || refuse dirty_tree "The checkout has changes. See $1."
}

record_revision "$logs/revision-before.log"
revision=$(< "$logs/revision-before.log")
require_clean_tree "$logs/tree-before.log"

python=${PYTHON:-python3.13}
verifier=ci/verify-windows.py
tokenizer="$root/.local/inputs/tokenizer"
venv="$root/.local/macos-ci-venv"
export NACRE_TEXT_TOKENIZER_DIR="$tokenizer"
export NACRE_TOKENIZER_JSON="$tokenizer/tokenizer.json"
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-"$root/target"}
export CARGO_TERM_COLOR=never CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0

"$python" -B "$verifier" --raw-pins > "$logs/setup-inputs.log" 2>&1
"$python" -B "$verifier" --tokenizer-inputs "$tokenizer" --fetch >> "$logs/setup-inputs.log" 2>&1
{
    rustup show
    "$python" -m venv "$venv"
    "$venv/bin/python" -m pip install --require-hashes --no-deps -r ci/requirements-ci.txt
    "$venv/bin/python" -m pip check
    npm --prefix sidecar ci --include=optional
    runtime=$(node -p 'process.platform + "-" + process.arch')
    bare="$root/sidecar/node_modules/bare-runtime-$runtime/bin/bare"
    chmod +x "$bare"
    "$bare" --version
    cargo fetch --locked
} > "$logs/dependencies.log" 2>&1
export PATH="$venv/bin:$PATH"
export NACRE_TEST_PYTHON="$venv/bin/python" NACRE_TEST_BARE="$bare" CARGO_NET_OFFLINE=true

cargo fmt --all --check 2>&1 | tee "$logs/format.log"
cargo clippy --locked --workspace --all-targets -- -D warnings 2>&1 | tee "$logs/clippy.log"
# nacre-order alone: the workspace build turns on fixture-replay for it.
{
    cargo check --locked -p nacre-order
    cargo check --locked -p nacre-order --no-default-features
    cargo clippy --locked -p nacre-order --all-targets -- -D warnings
} 2>&1 | tee "$logs/order-standalone.log"
cargo build --locked -p nacre-randomx-cdylib 2>&1 | tee "$logs/randomx.log"
export NACRE_RANDOMX_LIB="$CARGO_TARGET_DIR/debug/libnacre_randomx.dylib"
"$python" -B "$verifier" --unix-suite "$stage" --runner macos-15 --local-macos --revision "$revision"

mv "$logs/"*.log "$stage/$cell/"
rmdir "$logs"
"$python" -B "$verifier" --sanitize "$stage"
require_clean_tree "$stage/$cell/tree.log"
record_revision "$stage/$cell/revision-after.log"
[[ $(< "$stage/$cell/revision-after.log") == "$revision" ]] ||
    refuse revision_changed "Expected HEAD $revision. See $stage/$cell/revision-after.log."
mv -n "$stage/$cell" "$results/"
[[ ! -e "$stage/$cell" ]] || refuse receipt_exists "A receipt already exists at $results/$cell."
rmdir "$stage"
echo "Wrote local macOS receipt to $results/$cell"
