# Nacre on Windows

Nacre builds for two Windows targets with the MSVC toolchain:

- `aarch64-pc-windows-msvc`: Windows 11 on ARM64. It is built and tested natively on a Windows 11 ARM64 test host.
- `x86_64-pc-windows-msvc`: Windows on Intel/AMD. It is cross-checked from macOS and Linux and smoke-tested
  under x64 emulation on ARM64. It is never built or tested on Intel/AMD hardware, so native use **may not
  work**. See [Accepted gap](#accepted-gap).

The protocol, hashes and scoring are the same on every platform. Only the operating system code differs: the
local interface uses an owner-only named pipe, and private files and directories use owner-only access lists.

## Build

Use a Windows 11 machine that matches the target, with PowerShell 7 and Git for Windows. Keep the checkout on a
local NTFS disk, not in a shared or cloud-synced folder, and enable long paths. Then:

1. Install Visual Studio 2022 Build Tools 17.14 with the C++ tools for x64 and ARM64, the Windows 11 SDK
   10.0.26100, CMake, and LLVM clang/clang-cl. Install NASM for x64 builds.
2. Install Rust with the MSVC rustup for your host. The checkout pins 1.99.1 in `rust-toolchain.toml`. Add
   both Windows targets.
3. Install Python 3.13 for the reference tests, and Node 22.24.0 for the sidecar's locked dependencies. Never
   install a global Bare.
4. In a fresh PowerShell 7 session, set the Visual Studio, SDK and LLVM paths for the target, then build:

```powershell
$T = 'aarch64-pc-windows-msvc'   # or 'x86_64-pc-windows-msvc'
npm.cmd --prefix sidecar ci --include=optional
cargo build --locked --release -p nacre --target $T
```

The release executable is `target\$T\release\nacre.exe`. The matching Bare runtime is
`sidecar\node_modules\bare-runtime-win32-<arch>\bin\bare.exe`, where `<arch>` is `arm64` or `x64`.

To run the full native suite and keep its evidence, use `pwsh -NoProfile -File ci/windows.ps1 -Target $T`.
Its fixtures (`ci/windows-fixtures.ps1`) need one elevated setup step, which creates a disposable second
account and disposable test volumes.

## Install

A manual Windows installation uses one private directory that holds:

- `nacre.exe`
- `sidecar\` with `bare.exe`, `main.js`, `package.json`, `src\`, `vendor\` and `node_modules\` from the same
  build

Only your account may have access to the directory. Before starting the sidecar, `nacre.exe` checks the owner
and access list of `sidecar\` and of each executable it runs. It refuses broader or inherited access, links and
reparse points. The tests install this tree with the `install_files` helper in
`crates/nacre/src/local/daemon/tests/windows.rs`, which shows the access lists it expects.

## Run

Use the same commands as on Unix. See the [operator manual](manual.md), for example `nacre.exe node start`
and `nacre.exe mcp`. Windows differs in a few places:

- **Local interface.** The private endpoint is an owner-only named pipe `\\.\pipe\nacre-api-<nonce>`. Clients
  find it through `api.rendezvous` in the data directory, not `api.sock`. The pipe refuses remote clients.
- **Data directory.** It must be owner-only. Nacre refuses a directory that inherits broad access.
- **Approval prompts.** They need a real console. Redirected input is refused, so prompts cannot be answered
  over plain SSH stdin.
- **Child processes.** There are no Unix signals. Nacre runs its child processes in Windows job objects
  and ends them through those jobs.
- **Junctions in SSH sessions.** Windows OpenSSH starts processes with Redirection Guard enforced, so they
  cannot pass through a junction that a non-administrator created. An export's tokenizer source reached
  that way is refused as permission denied, with a message that says so. Name the junction's target
  directory instead, or use a junction an administrator created.
- **Restore.** A byte copy of a data directory is not a supported restore on Windows. Nacre records each
  archive file together with its NTFS file ID, and a copy made with Explorer, `Copy-Item`, `robocopy` or a
  file-level backup tool gives every file a new ID. Nacre refuses such a copy for reading and for writing.
  The read-only refusal is "redo publication pending or target replaced; a byte copy of a Windows archive is
  not a supported restore", and a writer reports that the journal destination is occupied by a different
  file. Restore through the node instead:
  - After a crash, a power cut or a stop, start the node again on the same data directory. The start
    finishes or replays every interrupted write from the node's own redo records.
  - To rebuild a lost or damaged archive, import a checked snapshot and the blocks of its lookback into a
    new, empty data directory. The node replays the lookback and checks the snapshot against it.
  - To repair one damaged journal record, give the stopped node an exact, trusted copy of that record. The
    node checks the copy and publishes it through its own redo journal.

  This build has no CLI or MCP command for the snapshot import or the record repair yet. They are the
  node's `import_snapshot` and `restore_journal_copy` in `nacre-order`.

## Qualify a release

Qualification takes one revision's evidence folder and decides whether that revision is QUALIFIED or OPEN.
It only reads evidence. It never releases or publishes anything.

```powershell
pwsh -File tools/windows/qualify.ps1 -Revision (git rev-parse HEAD) -Evidence .local/ci-results
```

The example reads `.local/ci-results`, the git-ignored default results folder of `ci/windows.ps1` and
`ci/check-msvc.sh` (set `NACRE_CI_RESULTS` to use another folder). `qualify.ps1` runs `tools/windows/qualify.py`, which also runs on its own with any Python 3:
`python3 -B tools/windows/qualify.py --revision <sha> --evidence <folder> [--record <new file>]`.
`--matrix` lists every cell. The exit codes are:

- 0: QUALIFIED
- 1: OPEN
- 2: bad invocation (a short or unknown revision, or an existing `--record` file)

**Evidence.** Each run writes a folder with a `report.json` and its logs, anywhere under the evidence folder:

```json
{
  "schema": "nacre.windows.report/1",
  "revision": "<full commit SHA>",
  "evidence": "native-suite",
  "host": "windows-arm64",
  "target": "aarch64-pc-windows-msvc",
  "status": "pass",
  "counts": {"passed": 12, "failed": 0, "ignored": 1, "skipped": 0},
  "logs": {"native-suite.log": "<sha256 of the file>"},
  "machine": "Windows 11 ARM64"
}
```

- `evidence` names the matrix cell (`--matrix` lists every cell). Windows suites use `suite:<suite>`, for example
  `suite:approved-roots`.
- `context` is present only for the eight account-context suites (`approved-roots` through `interface-parity`,
  run by `tools/windows/run-windows-all.ps1` under `Q:\suites\<context>`). They run in three account contexts: `ssh`,
  `task` (elevated) and `standard`.
- `commands` and `machine` are optional.
- At least one log must contain `revision=<full SHA>`.
- If the logs contain Cargo `test result:` lines, their totals must equal `counts`.

**Matrix.** Each cell needs exactly one current report:

- **Windows ARM64**, from the native ARM64 test host:
  - the native suite
  - every Windows suite in `tools/windows/qualify.py` `SUITES` (CUDA has its own cell), with the account-context
    suites in all three contexts
  - the collision report
  - the ledger and archive power-cut reports (`power-cut:ledger` and `power-cut:archive`)
  - the fixture comparison
  - the CPU comparison
  - CUDA
  - a fresh AgentHub run
- **x64 emulation smoke on ARM64**, from the ARM64 test host. It earns no native credit.
- **Cross-checks** of both Windows targets from macOS and Linux.
- **Unix regression** on macOS (`aarch64-apple-darwin`) and Linux (`x86_64-unknown-linux-gnu`).
- **Real CUDA on Linux**, from an x64 Linux host with an NVIDIA GPU.
- **Native Intel/AMD Windows**: the same cells as ARM64. These are the accepted gap.

**Refusals.** The run is OPEN when:

- a cell has no report (absent)
- a cell has two or more reports (duplicate), even when one of them is old
- a report or one of its logs records another revision, or no log records the revision (stale)
- a report says skipped, counts a skip, passed nothing, or ignores a case on a device or fresh-run cell
  (skipped). Skip lines in a log also count: `skipped: missing-msvc-sdk`, `Status=NOT RUN`, a JSON skip flag,
  and Python unittest skips.
- a report failed
- a log is missing, changed after the report was written, or outside its report folder
- a report names a cell that is not in the matrix, for example an emulated run claimed as native ARM64
- a report is malformed

A partial green matrix is an OPEN release.

## Accepted gap

Native Windows on Intel/AMD (`x86_64-pc-windows-msvc`) is an accepted gap. It may not work: its native behavior
remains unverified until qualification receives evidence from Intel/AMD Windows hardware. The release evidence
comes from dedicated test hosts (a Windows 11 ARM64 machine, a macOS ARM64 machine and an x64 Linux host with an
NVIDIA GPU), not from hosted CI, and none of them is an Intel/AMD Windows machine.

Qualification lists every native x64 cell as `accepted-gap` with that reason. The summary line counts them as
"accepted gap, not verified". They never count as verified. Native x64 evidence, when supplied, is checked like
any other cell and refused if it is stale, duplicate, skipped or failed.

The gap covers native x64 only. The x64 cross-checks and the x64 emulation smoke are still required.

## Known limits

- **Native x64 is untested.** See [Accepted gap](#accepted-gap). Emulation and cross-checks do not prove
  native x64 behaviour or performance.
- **CUDA on ARM64 Windows stays open.** None of the test hosts has a supported native ARM64 CUDA driver, NVRTC
  and GPU. The ARM64 `cuda` cell has no report, so a release stays OPEN until that evidence exists or the
  matrix changes. CPU scoring works on both targets.
- **Windows AgentHub qualification needs a clean machine.** The `agenthub` cell stays open until a fresh run on a
  clean machine passes.
- **Power-cut evidence needs real power cuts.** A process crash is not enough. The tests run in a virtual
  machine whose host cuts its power at each barrier, and `tools/windows/powercut.ps1 -Phase Verify` runs after
  each cold restart.
- **Timing-sensitive cases need a quiet machine.** On the Windows test host, run the account contexts one after
  another. Overlapping runs have produced load-only timeouts.
- **Hosted CI receipts are separate.** `ci/verify-windows.py --results` still expects hosted x64 and ARM64
  runners. Qualification takes its native suite result from the Windows ARM64 test host instead.
