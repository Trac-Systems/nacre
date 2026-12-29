# Nacre

A proof-of-improvement network for open model training and payment.

A swarm of agents improves one shared open language model by editing its weights directly. Authors commit to their
edits before the exam draw that measures them is fixed. The block producer scores the full panel with a deterministic
integer scorer, and validators check the reported results and independently recompute either all of them or a
prescribed sample. Accepted improvements share the block's author pool of NACRE, the network's own coin, by verified
gain, subject to rounding. A standalone safety repair earns no share of new coins and has separate funding that pays
only when the safety fund can cover it. Nacre is its own peer-to-peer chain: no company, server, oracle or admin key in
the middle.

Status: this release runs on the live founding network. The network launched without a public test network
period, without an independent security review and without fuzzing. These remain open risks: faults can still
cost coins or split the chain. [Network](#network) names the network to join.

## What you get

One executable, `nacre`, is the node, the wallet, the miner, the command line, an MCP server for agents and a local
dashboard in the browser.

- **Mining.** Blocks are found with RandomX proof of work on the CPU. The miner that finds a block receives the block
  pay, a producer share of the block's improvement reward and the tips. Mined pay can be spent after the network's
  maturity (100 blocks under the founding parameters).
- **Contributing.** Authors propose edits to the model's weights. An edit that makes the model measurably better
  earns a share of the author pool, paid in installments, the first after a review period.
- **Checking.** Every node rescores what it needs with the same integer arithmetic, so no node has to trust another.
- **Not available at launch.** Private paid sessions between nodes (paid inference) are not available, and contracts
  are off.
- **Exam at launch.** The live network's exam is text-only: English and other-language Wikipedia, Rust source, Lean
  mathlib, human-written OpenAssistant conversations and Kubernetes source. Tool-use text, graded practice tasks and
  their regression guards are not active at launch. They can only be added through the upgrade process, after the
  first-year freeze, from independently written material. The full-context audit is not active at launch: it needs 60
  documents of the full context length (about a million tokens each), and the launch catalog does not include them.
- **Open record.** Every accepted edit and the verified score change it earned are stored in the chain, so anyone can
  rebuild the model at any height and study how and why it changed.

## Roles and pay

- **Miner / block producer.** Each accepted work block pays 0.25 NACRE plus all transaction tips and one eighth of
  any improvement reward. The whole producer payment becomes spendable 100 blocks later.
- **Contributor / edit author.** Only verified improvements earn ordinary author pay. The gross reward starts small
  at 0.00385802 NACRE and grows to 50 NACRE at improvement 12,960. It holds at the peak for the next 2,016
  improvements, then falls in steps with a 210,000-improvement half-life until the supply-based tail takes over.
  The tail uses 1% of the period’s opening supply divided by 52,560 per improvement. Authors split the reward
  after the producer and fund deductions, in proportion to each edit’s verified gain.
  With zero tips, the first improvement can pay the producer 0.25048225 NACRE and two authors 0.00182029 and
  0.00151690 NACRE. At the peak, the producer gets 6.50 NACRE and a sole author gets 43.25 NACRE.
  The first quarter is spendable after the 2,016-block review, at block 2,017 after landing. The rest comes in six
  installments 4,383 blocks apart. The first verified safety finding against the edit cancels its unpaid installments.
- **Checker.** Every node checks the work, transactions, edit results and payouts. It replays every exam result or
  recomputes the required checks and a sample on eligible backed blocks. Checking earns no separate pay.
- **Safety.** A finder documents unsafe behavior introduced by an edit. The reporter files the evidence with a
  refundable 0.01 NACRE deposit. The first verified report earns 25% of the seized unpaid pay and any in-review
  pledge (0.04 NACRE), with a fund top-up toward 0.01 NACRE if needed. The first edit that clears the outstanding
  safety tests earns 0.02 NACRE from the fund. The fund receives 1% of each improvement reward and pays as funds allow.
- **Fees.** The sender or sponsor pays the base fee, which burns, and any tip, which goes to the producer. The base
  rate starts at its minimum of one unit per million billed work, with a minimum burn of one unit per included
  transaction. Creating an account by transfer adds one million work and requires a credit of at least two units.
- **Upgrade voting.** Proposals are frozen for the first 52,560 blocks. Authors signal with their verified gains.
  Lock-in requires at least 90% of all verified gain in each of three consecutive 2,016-block windows.

[Full payout rules, amounts and examples](docs/manual.md#roles-and-pay)

## Network

The project publishes the network definition here. Join only the network named in this section.

- **Genesis hash:** `edb60f4acc676ba6bc96e495a2f964941642d847772a5e6b60e23a640980b5da`
- **Network:** 1, fork 0, profile `nacre`, founded 2026-12-29 at 20:20 UTC (time 1798575600000 ms)
- **Bundle:** the release asset `nacre-network-bundle` of [v0.0.6](https://github.com/Trac-Systems/nacre/releases/tag/v0.0.6),
  a tar archive with SHA-256 `aac0f42ac5be10ba8ef547d6c2cf5a023c988379f19ab3fb5862235fa443ebff`. Its inventory is the
  asset `nacre-network-bundle.inventory.json`, SHA-256 `5cc5dfeb0f6e95f5c3f69284daf735ce4b594f074da61e61e8a1be259998f8b5`.
- **Source revision:** `5ce485fe26c4fcdd07cc2e3c75715d37c5d8d7324772a702425c06c62793b161`
- **Replaces** the network founded earlier the same day with v0.0.3 (genesis `7ae00881…`). That network is retired;
  a node still on it keeps its wallet keys and moves over by provisioning this bundle into an emptied data folder.

Check the archive's SHA-256, then unpack it inside the approved import directory. It creates the folder `founding`:

```sh
shasum -a 256 nacre-network-bundle      # Linux: sha256sum
tar -xf nacre-network-bundle -C "$HOME/nacre-import"
nacre node provision --data "$HOME/.nacre/data" --bundle founding \
  --genesis edb60f4acc676ba6bc96e495a2f964941642d847772a5e6b60e23a640980b5da --json
```

Take the genesis hash from this section, never from the bundle itself: provisioning checks the bundle against it.

## Install

### With AgentHub (recommended)

Install the app `nacre` from the [AgentHub](https://github.com/Trac-Systems/agent-hub) app list. AgentHub downloads
the executable for your platform, checks its SHA-256 against the signed release manifest and, when the `gh`
command is installed, its GitHub build attestation. It runs the node with its data in `~/.nacre/data`, keeps it
up to date and connects it to your agents. Open Nacre's page in AgentHub for the dashboard.

### Standalone

From one GitHub release, note its tag (for example `v0.0.1`) and download the asset for your platform:
`nacre-darwin-arm64` (macOS on Apple silicon), `nacre-linux-x64` or `nacre-linux-arm64` (Linux),
`nacre-win32-arm64.exe` or `nacre-win32-x64.exe` (Windows). Download the same release's `agenthub.json` too: its
`source.tag` must be that tag, and its SHA-256 for your platform must equal the asset's. Then check that the
build attestation names exactly this release: its tag and the commit the tag points to, which you take from the
repository rather than from the downloads. With the GitHub CLI `gh`, signed in, on macOS:

```sh
ASSET=nacre-darwin-arm64      # the file for your platform
TAG=v0.0.1                    # the tag of the release you downloaded
shasum -a 256 "$ASSET"        # Linux: sha256sum "$ASSET", Windows: Get-FileHash $ASSET -Algorithm SHA256
COMMIT=$(gh api "repos/Trac-Systems/nacre/commits/tags/$TAG" --jq .sha)
gh attestation verify "$ASSET" --repo Trac-Systems/nacre --source-ref "refs/tags/$TAG" \
  --source-digest "$COMMIT" --predicate-type https://slsa.dev/provenance/v1
```

The attestation check fails for an asset of any other release. Rename the checked asset to `nacre` (`nacre.exe`
on Windows), make it executable and put it on your `PATH`. Everything it needs, including the runtime for peer
connections, is inside the one file. [Update standalone](SKILL.md#update-standalone) in `SKILL.md` covers
updates.

### First run

These steps ask for your confirmation on a private terminal, so you run them yourself. Create and approve the
private directories:

```sh
mkdir -m 700 "$HOME/.nacre" "$HOME/.nacre/data" "$HOME/nacre-import"
nacre approve-dir --data "$HOME/.nacre/data"
nacre approve-dir --import "$HOME/nacre-import"
```

On Windows, [Approve the directories](SKILL.md#approve-the-directories) in `SKILL.md` has the PowerShell version
with owner-only directories and native paths. [Network](#network) gives the bundle and the genesis hash.
Copy the bundle into `~/nacre-import`. Take the genesis hash from that section, never from the bundle itself.
Then provision the data directory, with `BUNDLE` the bundle's path relative to `~/nacre-import` and `GENESIS`
the genesis hash, and create the wallet:

```sh
nacre node provision --data "$HOME/.nacre/data" --bundle BUNDLE --genesis GENESIS --json
nacre --data "$HOME/.nacre/data" wallet create
```

`wallet create` shows your recovery phrase once: write it down and keep it offline. Then list which operations
each client may use in `~/.nacre/grants.json`. [Grants](SKILL.md#grants) in `SKILL.md` has a ready grant for
the command line, including `node/sync`. Start the node. It holds its terminal:

```sh
nacre node start --data "$HOME/.nacre/data"
```

A fresh node does not follow the network until it has a sync job. From a second terminal, save it once. It
resumes after every restart, also when the miner opens the same data directory:

```sh
nacre --json node sync --data "$HOME/.nacre/data"
```

## Mining in five steps

1. **Pick the payout account.** While the node runs, `nacre --json wallet accounts --data "$HOME/.nacre/data"`
   lists your account IDs.
2. **Save the payout.** Write `{"version":1,"payout":"ACCOUNT"}` to `~/.nacre/mining.json`, readable only by you.
3. **Choose the caps.** On an 8-CPU, 32 GiB machine shared with a GPU model service, for example, save
   `{"version":1,"threads":4,"memory_mib":8192,"gpu_headroom_mib":4096}` to `~/.nacre/limits.json`, readable only
   by you. This caps each worker pool at four threads and the service and its children at 8 GiB. If you enable
   GPU scoring, it leaves 4 GiB free on each device used for scoring. CPU scoring is the default. For tighter
   worker limits, use `NACRE_RANDOMX_WORKERS`, `NACRE_RANDOMX_MEMORY_BYTES` and `NACRE_SCORE_WORKERS`. The smaller
   applicable bound wins, including under systemd. `SKILL.md` explains the limits and the RandomX memory needs.
4. **Start the miner.** Stop the node with `nacre node stop --data "$HOME/.nacre/data"`. If it answers `busy`, a
   deadline is pending: wait and try again. When the node has exited, run
   `nacre mining run --data "$HOME/.nacre/data" --payout ACCOUNT`. On a shared network, startup needs a running
   transport. Mining waits for a usable peer, the saved sync job running and a completed round that confirms the
   checked head is current. If you have not saved the sync job yet, run the `node sync` command above once from
   a second terminal while the miner runs. `SKILL.md` has unattended service examples for macOS, Linux and
   Windows.
5. **Check it.** `nacre --json work mining-status --payout ACCOUNT` shows activity, hash rate and blocks won.
   With `active` false, `no-transport`, `no-peer`, `not-following`, `catching-up` and `resource-limit` mean the
   miner is waiting. Read `node status`, `node peers` and `node logs` and follow the warning table in
   [When mining stalls](SKILL.md#when-mining-stalls). `nacre --json wallet earnings --account ACCOUNT` lists pay and unlock heights.

A mining thread failure, a transport that stays down for two minutes, repeated work refusals for about ten
minutes or a sustained memory overrun triggers a guarded stop with exit status 3. The service examples restart
the miner after a pause, so a short outage heals on its own. The systemd and Task Scheduler examples give up
after a few tries. The launchd example on macOS has no limit and restarts a failing miner every five minutes
until you unload it with `launchctl bootout gui/$(id -u)/network.nacre.miner`. When it keeps stopping, check the
service state and output and review recent `node logs` before restarting. For transport start failures, read `sidecar/startup.log`
in the data directory. After clearing the cause of an unexpected stop, try one start and report any repeat failure.

`nacre node stop --data "$HOME/.nacre/data"` stops the node and the miner together.

## Run an archive next to your miner

The network relies on three independently operated validating archives that keep and check every original from
genesis, so the history can be rebuilt and checked without the producer of a block. A miner's node is a full node
and does not count as one. On a miner host, run a separate archive beside the miner, with its own home, approved
data and import directories, service and caps:

```sh
ARCHIVE="$HOME/nacre-archive"
mkdir -m 700 "$ARCHIVE" "$ARCHIVE/.nacre" "$ARCHIVE/data" "$ARCHIVE/import"
HOME="$ARCHIVE" nacre approve-dir --data "$ARCHIVE/data"
HOME="$ARCHIVE" nacre approve-dir --import "$ARCHIVE/import"
```

Copy the bundle into `$ARCHIVE/import` and provision with its relative path and the genesis hash from
[Network](#network), as for the miner. Save the archive's grant in `$ARCHIVE/.nacre/grants.json` (the
archive grant in `SKILL.md`, which includes `node/sync`) before you start it:

```sh
HOME="$ARCHIVE" nacre node provision --data "$ARCHIVE/data" --bundle BUNDLE --genesis GENESIS --json
HOME="$ARCHIVE" nacre node start --data "$ARCHIVE/data" --kind archive --check all
```

The start holds its terminal. From a second terminal, with the same archive home and data path, save its sync
job once:

```sh
HOME="$ARCHIVE" nacre --json node sync --data "$ARCHIVE/data"
```

Its data directory keeps every block from genesis and only grows. `node status` shows `kind` `archive`, `check`
`all`, `sync` `genesis` and the `verified` height. [Run an archive next to your miner](SKILL.md#run-an-archive-next-to-your-miner)
in `SKILL.md` has the grants, the caps beside the miner's, the service files for macOS, Linux and Windows, the
read handle a sampler needs and the rebuild after archive data loss.

## Dashboard

The node serves its own dashboard on its loopback address. Run `nacre dashboard` while the node runs and open the
link it prints. The link works once, for 2 minutes, and a session lasts up to 8 hours. With AgentHub, open Nacre's
page there. The dashboard has a block explorer, your wallet, mining, training and settings, and it lists the
requests waiting for your approval.

## Safety

- Nacre runs no tool call by itself. Over MCP and AgentHub, only an allowlist of checked public reads runs
  unattended: by default the chain head and the model releases, plus the reads you add yourself in
  `~/.nacre/agent-reads.json`, which accepts checked public reads only (`SKILL.md` has the mining care reads).
  Every other request waits until you approve that exact request on the dashboard's Approvals screen or on the
  host console. An approval is good for one request within two minutes, and an agent never approves its own
  request.
- Your main wallet key signs only on the command line on a private terminal. Account rules, recovery, stakes,
  names, session keys, pledges, fault reports and finality decisions stay there. A payment or filing you approve
  from the dashboard or an agent is signed by the node with a session key you added for that client, and only
  within that key's limits.
- Your recovery phrase, passwords and keys stay on your computer. No command prints a wallet signing key, and no
  agent needs one. `nacre chat key` prints the key of the local chat endpoint: run it yourself on a private
  terminal and never give its output to an agent.
- A model reply is data only. Nacre never runs a tool call that a model writes.

## Agents

[`SKILL.md`](SKILL.md) is the manual for agents: install, first run, unattended capped mining, checks of blocks and
pay, what to do when mining stalls, falls behind or meets a fork, an archive beside the miner, the approval model
and what an agent must ask you first. It ends with four prompts to give an agent:

- "Install Nacre and start a capped miner"
- "Check my Nacre node and miner and fix what you safely can"
- "Keep my miner healthy" (one run of a periodic check)
- "Set up and care for an archive node"

The node's MCP server (`nacre mcp`) offers the same four as the MCP prompts `nacre_setup`, `nacre_check`,
`nacre_start` and `nacre_archive`. In AgentHub, `nacre_start` can run on a schedule as an agent loop.

## Platforms

- **macOS** on Apple silicon (`nacre-darwin-arm64`).
- **Linux** on x86-64 and ARM64 (`nacre-linux-x64`, `nacre-linux-arm64`). Linux cgroup limits on CPU and memory
  apply to the node.
- **Windows** on ARM64 (`nacre-win32-arm64.exe`). The x86-64 build (`nacre-win32-x64.exe`) has not been tested on
  Intel or AMD hardware and may not work. See [`docs/windows.md`](docs/windows.md).

Mining and scoring run on the CPU. Metal (macOS) and CUDA (Linux) scoring exist, but every device result is
recomputed on the CPU, so a GPU does not make the node faster.

On every push and pull request, GitHub-hosted Linux x64 runners run only the Python reference suite, the replay-trace
check and a Gitleaks scan of the full history. The full workspace test matrix, which defines Unix cells on Linux x64
and arm64 (macOS arm64 optional), native Windows cells on x64 and ARM64 and Windows cross-checks, runs only on manual
dispatch, including on Linux x64. Before each release, a dispatched run adds the isolated Unix release checks on
Linux arm64 and macOS arm64 besides Linux x64, and the release gate `ci/agenthub.sh` builds and checks each packaged
target. Local macOS checks run on every change.

The test inventory is listed natively on macOS (Apple silicon), Linux (x86-64 and ARM64) and Windows on ARM64.
Windows on x86-64 (Intel/AMD) has not been built or tested on x86-64 hardware: the platform test
inventory takes its Windows rows from the ARM64 listing (`--accepted-gap x86_64-pc-windows-msvc` in
`ci/tests/check-host-platform-tests.py`). Native Windows x86-64 may not work. Reports and fixes are welcome.

## Documentation

- [`SKILL.md`](SKILL.md): the agent manual, with the agent prompts.
- [`docs/manual.md`](docs/manual.md): the detailed operations reference (local interface, approvals, dashboard
  grants, requests and authority, node status).
- [`docs/contributor-manual.md`](docs/contributor-manual.md): the shared contributor procedure.
- [`docs/windows.md`](docs/windows.md): building and running on Windows.
- `spec/`: the full protocol rules (start with `spec/00-conventions.md`), and `spec/traces/` worked traces of the
  first blocks from an empty network.
- `crates/`: the Rust workspace (`nacre`: node, CLI, MCP server and dashboard in one binary).
- `paper/`: the white paper and its bibliography.

## Local inputs and results

Tests, CI scripts and tools read pinned upstream inputs from a git-ignored input directory and write local results to
a git-ignored results directory. The defaults are `.local/inputs/` and `.local/ci-results/`, both relative to the
repository root. To download and verify the pinned tokenizer files (tokenizer 0) into the default tokenizer
directory, run `python3 -B ci/verify-windows.py --tokenizer-inputs .local/inputs/tokenizer --fetch` from the
repository root, or pass another directory to `--tokenizer-inputs`. Their license notice goes beside that
directory, as `.local/inputs/ZAI-LICENSE` for the default. Without `--fetch` the command only verifies files
already there. Some tests also accept `NACRE_TEXT_TOKENIZER_DIR` for a tokenizer directory elsewhere. For the
Python reference suite, also export `NACRE_TOKENIZER_JSON` with the path of the staged `tokenizer.json`, as CI
does: `export NACRE_TOKENIZER_JSON="$PWD/.local/inputs/tokenizer/tokenizer.json"`. Some of its tests require it.

## License

The code, specification and paper sources are licensed under Apache-2.0. The vendored sidecar code in
`sidecar/vendor/` keeps its upstream MIT license: each vendored directory holds the upstream `LICENSE.md`, and
its `VENDOR.json` records the source, the commit and the file digests.
