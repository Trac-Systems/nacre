#!/usr/bin/env bash
# One target and one fresh Cargo target directory per invocation.
set -euo pipefail

target=${1:-}
case "$target" in
    x86_64-pc-windows-msvc) arch=x64; processor=AMD64; other=aarch64-pc-windows-msvc ;;
    aarch64-pc-windows-msvc) arch=arm64; processor=ARM64; other=x86_64-pc-windows-msvc ;;
    *) printf 'Usage: %s <x86_64-pc-windows-msvc|aarch64-pc-windows-msvc>\n' "$0" >&2; exit 2 ;;
esac
[[ $# == 1 ]] || exit 2
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
root=$PWD
case "$(uname -s)" in
    Linux)
        if grep -qx 'ID=ubuntu' /etc/os-release && grep -qx 'VERSION_ID="24.04"' /etc/os-release; then
            runner=ubuntu-24.04
        else
            runner=local-linux
        fi
        ;;
    Darwin)
        if [[ $(sw_vers -productVersion) == 15.* ]]; then
            runner=macos-15
        else
            runner=local-darwin
        fi
        ;;
    *) printf 'Unsupported cross host: %s\n' "$(uname -s)" >&2; exit 2 ;;
esac

results=${NACRE_CI_RESULTS:-"$root/.local/ci-results"}
mkdir -p -- "$results"
result=$(cd -- "$results" && pwd -P)/cross-$runner-$target
mkdir -- "$result"
revision=$(git rev-parse HEAD)
printf 'revision=%s runner=%s target=%s\n' "$revision" "$runner" "$target" > "$result/inputs.log"
python=${NACRE_TEST_PYTHON:-python3}
verifier="$root/ci/verify-windows.py"
sdk_version=10.0.26100.0
key=${target//-/_}
upper=$(printf '%s' "$key" | tr '[:lower:]' '[:upper:]')
setup_status=blocked
fetch_status=blocked
cargo_status=blocked
object_status=blocked

write_result() {
    "$python" - "$result" "$runner" "$target" "$revision" "$setup_status" "$fetch_status" "$cargo_status" "$object_status" <<'PY'
import json
from pathlib import Path
import sys
folder, runner, target, revision, *statuses = sys.argv[1:]
steps = dict(zip(("setup", "fetch", "cargo-check", "objects"),
                 (int(s) if s.isdigit() else s for s in statuses)))
Path(folder, "result.json").write_text(json.dumps(dict(
    kind="cross", runner=runner, target=target, revision=revision, steps=steps
)), encoding="utf-8")
PY
    "$python" -B "$verifier" --junit "$result"
}

if [[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && $runner != local-* &&
      -z ${NACRE_CROSS_RUNNER:-} && -z ${MSVC_ROOT:-} && -z ${WINSDK_ROOT:-} ]]; then
    status='skipped: missing-msvc-sdk'
    setup_status=$status fetch_status=$status cargo_status=$status object_status=$status
    for step in setup fetch cargo-check objects; do
        printf '%s\n' "$status" > "$result/$step.log"
    done
    printf '%s: %s (%s). Provision approved read-only MSVC_ROOT and WINSDK_ROOT on a cross runner to enable this check.\n' \
        "$status" "$runner" "$target" | tee -a "$result/setup.log"
    write_result
    exit 0
fi

work=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/nacre-msvc.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
tools="$work/tools"
mkdir -- "$tools"
export CARGO_TARGET_DIR="$work/target"
export CARGO_TERM_COLOR=never

# Explicitly re-enable errexit inside the step. The parent records its status
# and can still run independent evidence collection.
run_step() {
    local output=$1
    shift
    local -a codes
    set +e
    (set -euo pipefail; "$@") 2>&1 | tee "$result/$output.log"
    codes=("${PIPESTATUS[@]}")
    set -e
    step_status=${codes[0]}
    if [[ $step_status == 0 && ${codes[1]} != 0 ]]; then
        step_status=${codes[1]}
    fi
    if [[ $step_status == 0 && $output != objects ]]; then
        printf '\nCI phase completed: %s\n' "$output" >> "$result/$output.log"
    fi
}

absolute_tool() {
    local path
    if [[ "$1" == /* ]]; then
        path=$1
    else
        path=$(type -P "$1") || path=
    fi
    [[ "$path" == /* && -f "$path" && -x "$path" ]] || {
        printf 'Cross setup: missing absolute executable for %s\n' "$1" >&2
        return 2
    }
    printf '%s\n' "$path"
}

select_llvm() {
    clang=$(absolute_tool clang)
    clang_cl=$(absolute_tool clang-cl)
    lld_link=$(absolute_tool lld-link)
    llvm_lib=$(absolute_tool llvm-lib)
    llvm_ar=$(absolute_tool llvm-ar)
    readobj=$(absolute_tool llvm-readobj)

    local clang_version clang_cl_version lld_version ar_version readobj_version
    clang_version=$("$clang" --version | sed -nE '1s/.*clang version ([0-9]+\.[0-9]+\.[0-9]+).*/\1/p')
    clang_cl_version=$("$clang_cl" --version | sed -nE '1s/.*clang version ([0-9]+\.[0-9]+\.[0-9]+).*/\1/p')
    lld_version=$("$lld_link" --version | sed -nE '1s/.*LLD ([0-9]+\.[0-9]+\.[0-9]+).*/\1/p')
    ar_version=$("$llvm_ar" --version | sed -nE 's/.*LLVM version ([0-9]+\.[0-9]+\.[0-9]+).*/\1/p')
    readobj_version=$("$readobj" --version | sed -nE 's/.*LLVM version ([0-9]+\.[0-9]+\.[0-9]+).*/\1/p')
    printf 'clang=%s (%s) clang-cl=%s (%s) lld-link=%s (%s) llvm-ar=%s (%s) llvm-lib=%s llvm-readobj=%s (%s)\n' \
        "$clang" "$clang_version" "$clang_cl" "$clang_cl_version" "$lld_link" "$lld_version" \
        "$llvm_ar" "$ar_version" "$llvm_lib" "$readobj" "$readobj_version"
    if [[ -z "$clang_version" || "$clang_version" != "$clang_cl_version" || "$clang_version" != "$lld_version" \
          || "$clang_version" != "$ar_version" || "$clang_version" != "$readobj_version" ]]; then
        printf 'Cross setup: select matching LLVM releases.\n' >&2
        return 2
    fi
    # llvm-lib has no version switch. It is the llvm-ar executable in lib mode.
    if [[ ! "$llvm_lib" -ef "$llvm_ar" ]]; then
        printf 'Cross setup: llvm-lib must resolve to the selected llvm-ar executable.\n' >&2
        return 2
    fi
}

with_target_tools() {
    local suffix
    local -a variables=()
    # Bash export cannot set hyphenated names. Pass both spellings to Cargo
    # so cc and cmake see the selected tools ahead of inherited defaults.
    for suffix in "$target" "$key"; do
        variables+=("CC_$suffix=$tools/clang-cl" "CXX_$suffix=$tools/clang-cl" "AR_$suffix=$tools/llvm-lib")
        variables+=("CMAKE_TOOLCHAIN_FILE_$suffix=$root/ci/msvc.cmake" "CMAKE_GENERATOR_$suffix=Ninja")
        if [[ $arch == x64 ]]; then
            variables+=("CC_MASM_ASM_$suffix=$tools/llvm-ml")
        fi
    done
    env "${variables[@]}" "$@"
}

launcher() {
    local file=$1
    shift
    {
        printf '#!/usr/bin/env bash\nexec'
        printf ' %q' "$@"
        printf ' "$@"\n'
    } > "$file"
    chmod +x "$file"
}

setup() {
    printf 'revision=%s runner=%s image=%s target=%s arch=%s\n' \
        "$revision" "$runner" "${ImageVersion:-local}" "$target" "$processor"
    uname -smr
    if [[ ${GITHUB_ACTIONS:-false} == true && $runner == local-* ]]; then
        printf 'Cross setup: expected Ubuntu 24.04 or macOS 15, observed %s.\n' "$runner" >&2
        return 2
    fi
    if [[ ${MSVC_ROOT:-} != /* || ${WINSDK_ROOT:-} != /* || ! -d ${MSVC_ROOT:-} || ! -d ${WINSDK_ROOT:-} ]]; then
        printf 'Cross setup: provision approved read-only MSVC_ROOT and WINSDK_ROOT (absolute directories).\n' >&2
        return 2
    fi
    df -Pk "$work"
    git --version
    "$python" --version
    "$python" -B "$verifier" --check-compiler-env
    rustup toolchain list | tee "$work/rust-toolchains.log"
    if grep -q '^1\.99\.1-' "$work/rust-toolchains.log"; then
        rustc +1.99.1 -vV
        cargo +1.99.1 -V
    fi
    "$python" -B "$verifier" --raw-pins
    "$python" -B "$verifier" --self-test
    select_llvm

    # Compile a real opposite-machine object before using the SDK.
    printf 'int nacre_ci_probe(void) { return 0; }\n' > "$work/wrong.c"
    "$clang" --target="$other" -c "$work/wrong.c" -o "$work/wrong.obj"
    "$readobj" --file-headers "$work/wrong.obj"
    "$python" -B "$verifier" --machine "$work/wrong.obj" --target "$other"
    if "$python" -B "$verifier" --machine "$work/wrong.obj" --target "$target" > "$work/wrong.log" 2>&1; then
        printf 'Cross setup: opposite machine was accepted\n' >&2
        return 2
    fi
    cat "$work/wrong.log"
    grep -F 'observed 0x' "$work/wrong.log"

    if [[ ${WINSDK_VERSION:-$sdk_version} != "$sdk_version" ]]; then
        printf 'Cross setup: SDK version must be %s (got %s).\n' "$sdk_version" "$WINSDK_VERSION" >&2
        return 2
    fi
    printf 'MSVC=%s Windows SDK=%s/%s\n' "$MSVC_ROOT" "$WINSDK_ROOT" "$sdk_version"
    local -a includes=("$MSVC_ROOT/include" "$WINSDK_ROOT/Include/$sdk_version/"{ucrt,shared,um,winrt})
    local -a libraries=("$MSVC_ROOT/lib/$arch" "$WINSDK_ROOT/Lib/$sdk_version/"{ucrt,um}"/$arch")
    for path in "${includes[@]}" "${libraries[@]}"; do
        if [[ ! -d "$path" || ! -r "$path" ]]; then
            printf 'Cross setup: missing target SDK/CRT directory %s\n' "$path" >&2
            return 2
        fi
    done

    local llvm_bin=${llvm_ar%/*} llvm_rc llvm_mt llvm_ml cmake nasm
    # These companion tools have no usable version switch.
    llvm_rc=$(absolute_tool "$llvm_bin/llvm-rc")
    llvm_mt=$(absolute_tool "$llvm_bin/llvm-mt")
    if [[ $arch == x64 ]]; then
        llvm_ml=$(absolute_tool "$llvm_bin/llvm-ml")
    fi
    printf 'llvm-rc=%s llvm-mt=%s llvm-ml=%s\n' "$llvm_rc" "$llvm_mt" "${llvm_ml:-unused}"
    cmake=$(absolute_tool cmake)
    absolute_tool ninja
    nasm=$(absolute_tool nasm)
    "$cmake" --version
    ninja --version
    "$nasm" -v

    local -a overlay_args=() cl_args=() clang_args=() lib_args=()
    for path in "${includes[@]}"; do
        overlay_args+=(--include "$path")
        cl_args+=("/imsvc$path")
        clang_args+=(-isystem "$path")
    done
    for path in "${libraries[@]}"; do
        lib_args+=("/libpath:$path")
    done
    "$python" -B "$verifier" --overlay "$work/includes.json" "${overlay_args[@]}"
    launcher "$tools/clang-cl" "$clang_cl" "--target=$target" \
        /clang:-ivfsoverlay "/clang:$work/includes.json" "${cl_args[@]}"
    printf 'AWS-LC selected compiler: %s\n' "$tools/clang-cl"
    launcher "$tools/clang" "$clang" "--target=$target" \
        -ivfsoverlay "$work/includes.json" "${clang_args[@]}"
    launcher "$tools/lld-link" "$lld_link" "${lib_args[@]}"
    launcher "$tools/llvm-rc" "$llvm_rc" "${cl_args[@]/\/imsvc/\/I}"
    ln -s "$llvm_lib" "$tools/llvm-lib"
    ln -s "$llvm_ar" "$tools/llvm-ar"
    ln -s "$readobj" "$tools/llvm-readobj"
    ln -s "$llvm_mt" "$tools/llvm-mt"
    ln -s "$nasm" "$tools/nasm"
    if [[ $arch == x64 ]]; then
        launcher "$tools/llvm-ml" "$llvm_ml" --m64
    fi

    mkdir -- "$work/probe"
    cat > "$work/probe/CMakeLists.txt" <<'CMAKE'
cmake_minimum_required(VERSION 3.20)
project(nacre_msvc_probe C CXX)
add_library(probe STATIC probe.c probe.cpp)
CMAKE
    cat > "$work/probe/probe.c" <<'C'
#include <WINDOWS.h>
#ifndef _DLL
#error Expected the dynamic CRT
#endif
__declspec(dllexport) unsigned long nacre_ci_probe(void) { return GetCurrentProcessId(); }
C
    cat > "$work/probe/probe.cpp" <<'CPP'
#include <windows.h>
#include <vector>
#ifndef _DLL
#error Expected the dynamic CRT
#endif
size_t nacre_ci_cpp_probe(void) { return std::vector<DWORD>{GetCurrentProcessId()}.size(); }
CPP
    "$cmake" -S "$work/probe" -B "$work/probe-build" -G Ninja -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_TOOLCHAIN_FILE="$root/ci/msvc.cmake"
    "$cmake" --build "$work/probe-build" --verbose
    find "$work/probe-build" -name '*.obj' -print | while IFS= read -r object; do
        "$tools/llvm-readobj" --file-headers "$object"
        "$python" -B "$verifier" --machine "$object" --target "$target"
    done
    local -a probe_objects=("$work/probe-build"/CMakeFiles/probe.dir/*.obj)
    # /noentry bypasses the CRT startup object, so name the dynamic CRT imports explicitly.
    "$tools/lld-link" /dll /noentry "/out:$work/probe.dll" "${probe_objects[@]}" kernel32.lib vcruntime.lib ucrt.lib
    "$python" -B "$verifier" --machine "$work/probe.dll" --target "$target"

    if [[ ${NACRE_CI_OFFLINE:-0} != 1 ]]; then
        rustup toolchain install 1.99.1 --profile minimal --component rustfmt --component clippy
        rustup target add --toolchain 1.99.1 "$target"
    fi
    rustup target list --installed --toolchain 1.99.1 | grep -Fx "$target"
    rustc +1.99.1 -vV
    cargo +1.99.1 -V
    local cfg
    cfg=$(rustc +1.99.1 --print cfg --target "$target")
    printf '%s\n' "$cfg"
    grep -Fx "target_arch=\"${target%%-*}\"" <<< "$cfg"
    grep -Fx 'target_os="windows"' <<< "$cfg"
    grep -Fx 'target_env="msvc"' <<< "$cfg"
}

verify_objects() {
    local build=$1
    shift
    "$python" -B "$verifier" --objects "$build" "$@"
    if [[ $cargo_status == 0 ]]; then
        "$python" -B "$verifier" --aws-lc-cmake "$build" --compiler "$tools/clang-cl" \
            --output "$result/aws-lc-cmake.log"
    fi
}

export WINTOOLS="$tools" NACRE_CROSS_TARGET="$target" NACRE_CROSS_PROCESSOR="$processor"
run_step setup setup
setup_status=$step_status
if [[ $setup_status == 0 ]]; then
    export "CARGO_TARGET_${upper}_LINKER=$tools/lld-link"
    export "AWS_LC_SYS_CMAKE_BUILDER_$key=1"
    if [[ ${NACRE_CI_OFFLINE:-0} == 1 ]]; then
        export CARGO_NET_OFFLINE=true
    fi
    run_step fetch with_target_tools cargo +1.99.1 fetch --locked --target "$target"
    fetch_status=$step_status
    if [[ $fetch_status == 0 ]]; then
        run_step cargo-check with_target_tools cargo +1.99.1 check --workspace --all-targets --locked --offline --target "$target"
        cargo_status=$step_status
        options=(--target "$target" --readobj "$tools/llvm-readobj" --ar "$tools/llvm-ar")
        if [[ $cargo_status != 0 ]]; then
            options+=(--partial)
        fi
        run_step objects verify_objects "$CARGO_TARGET_DIR/$target/debug/build" "${options[@]}"
        object_status=$step_status
    fi
fi
for step in fetch cargo-check objects; do
    if [[ ! -e "$result/$step.log" ]]; then
        printf 'Blocked by a preceding cross setup or fetch failure. See setup.log and fetch.log.\n' > "$result/$step.log"
    fi
done
write_result
[[ $setup_status == 0 && $fetch_status == 0 && $cargo_status == 0 && $object_status == 0 ]]
