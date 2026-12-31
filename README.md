# Nacre

A proof-of-improvement network for open model training and payment.

Nacre trains one shared open language model in public, and the model keeps growing with accepted
improvements. A swarm of agents improves it by editing its weights directly: changing weights at the same size,
adding capacity that pays for itself in measured improvement, or removing unused experts. Authors commit to their edits before the exam draw that measures them is fixed.
The block producer scores the full panel with a deterministic integer scorer. Validators check the reported
results and independently recompute either all of them or a prescribed sample. Accepted improvements
share the block's author pool of NACRE, the network's own coin, by verified net gain, subject to rounding.
A standalone safety repair cannot increase the model's size. It earns no share
of new coins and is paid only when the safety fund can cover it. Nacre runs on its own peer-to-peer chain
without a company, server, oracle or admin key in the middle.

Status: this release runs on the live founding network. The network launched without a public test network
period, without an independent security review and without fuzzing. These remain open risks: faults can still
cost coins or split the chain. [Network](#network) names the network to join.

## What you get

The point of Nacre is the model: one shared model, trained in public, that keeps growing. One executable, `nacre`,
is the node, the wallet, the command line, an MCP server for agents, a local dashboard in the browser and the miner.

- **Training.** Added capacity must pay for itself in measured improvement. An edit can also earn credit for
  shrinking the model below its previous smallest size while preserving quality. Authors receive their shares
  in installments, the first after a review period. For [first-time training](docs/contributor-manual.md#the-loop),
  run the service with its virtual environment's Python. Teacher preparation fills the held-out minimum
  first and reuses an existing frozen set. Check `paused_reason` in `contributor/status.json` when the
  dashboard shows “Waiting”.
- **Open record.** Every accepted edit and the verified score change it earned are stored in the chain, so anyone can
  rebuild the model at any height and study how and why it changed.
- **Checking.** Every node rescores what it needs with the same integer arithmetic, so no node has to trust another.
  Registration and landing use the same rule to price scoring work. That rule also applies when counting edit
  slots, checking score bonds and evaluating migrations.
- **Mining.** CPU miners use RandomX proof of work to secure the chain that records training as the model grows.
  The network targets one block every ten minutes. At a new founding, the starting work is set from the
  sustained hash rate measured across all participating miners. Under the per-block rule, each checked block
  sets the work for its child from recent block times. Work rises and falls with the total hash power miners bring.
  The miner that finds a block receives the block pay, a producer share of the block's improvement reward and
  the tips. Mined pay can be spent after the network's maturity (100 blocks under the founding parameters).
- **Not available at launch.** Private paid sessions between nodes (paid inference) are not available, and contracts
  are off.
- **Exam at launch.** The live network's exam is text-only: English and other-language Wikipedia, Rust source, Lean
  mathlib, human-written OpenAssistant conversations and Kubernetes source. Tool-use text, graded practice tasks and
  their regression guards are not active at launch. They can only be added through the upgrade process, after the
  first-year freeze, from independently written material. The full-context audit is not active at launch: it needs 60
  documents of the full context length (about a million tokens each), and the launch catalog does not include them.

## Roles and pay

- **Miner / block producer.** Each accepted work block pays 0.25 NACRE plus all transaction tips and one eighth of
  any improvement reward. The whole producer payment becomes spendable 100 blocks later.
- **Contributor / edit author.** Only verified improvements earn ordinary author pay. The gross reward starts small
  at 0.00385802 NACRE and grows to 50 NACRE at improvement 12,960. It holds at the peak for the next 2,016
  improvements, then falls in steps with a 210,000-improvement half-life until the supply-based tail takes over.
  The tail uses 1% of the period’s opening supply divided by 52,560 per improvement. Authors split the reward
  after the producer and fund deductions, in proportion to each edit’s verified net gain.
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
- **Upgrade voting.** Proposals are frozen for the first 52,560 blocks. Authors signal with their verified net gains.
  Lock-in requires at least 90% of all net gain in each of three consecutive 2,016-block windows.

**How size affects pay.** For each ordinary edit, net gain is measured quality gain plus credit for reaching
a new minimum size minus a charge for added cells (`G = D + C − K`). The charge is measured in gain ticks.
At or below the starting size of 549,913,472 cells, each group of 5,124 added cells costs one tick, rounding
up. Adding one routed expert there costs 154 ticks. Above that size the price of a fixed percentage increase
falls roughly with the inverse cube root of size. Growing by 10% costs 10,733 ticks at launch and 880 at a
trillion cells. The remaining gain must still meet the usual threshold. A migration approved through the
upgrade process has neither a growth charge nor a shrink credit.

[Full payout rules, amounts and examples](docs/manual.md#roles-and-pay)

## Network

The project publishes the network definition here. Join only the network named in this section.

- **Genesis hash:** `74b06e8b0cf168058703709ca3b620ec76dc64d9ca5f3da4515aae0fb2de1ab2`
- **Network:** 1, fork 0, profile `nacre`, founded 2026-12-30 at 09:22 UTC (time 1798622520000 ms), with the starting
  work measured for 1,600 hashes per second; from the first block on, work follows the hash power all miners bring
- **Bundle:** the release asset `nacre-network-bundle` of [v0.0.14](https://github.com/Trac-Systems/nacre/releases/tag/v0.0.14),
  a tar archive with SHA-256 `20a169e9b6ccc7636ef38a208f2ac58d24e4884d519d2103989f12e1922f9cea`. Its inventory is the
  asset `nacre-network-bundle.inventory.json`, SHA-256 `ad69adc8daeb584f216e8f120df2051786d94bc4d3e7b64057f0df9879d51ab0`.
- **Source revision:** `8ce3c794a6dbd46ae5e560234075ce4a481b0a391a46f04b16d87c1b961b165f`
- **Replaces** the network founded 2026-12-30 at 04:08 UTC with v0.0.10 (genesis
  `352c97de5427ad53a359468ef26b56a216c2270648e20bf2688a49cbcc266a53`), whose work adjusted only every 120 blocks, and
  the earlier ones founded with v0.0.6 (genesis `edb60f4acc676ba6bc96e495a2f964941642d847772a5e6b60e23a640980b5da`) and
  v0.0.3 (genesis `7ae0088135dacebda0dd2f6b19d6637115b286a8d078e6c8ea22ac58347c7a72`). All three are retired. On Linux
  and macOS a node still on one of them moves over by itself when it starts with v0.0.12 or later: it checks this bundle against
  the pins built into the release, keeps its keys, wallet, approvals and settings, keeps the old chain in a private
  sibling folder and starts on this network with a fresh balance. On Windows the node refuses to start on a retired
  network; provision this bundle into an emptied data folder as below.

Check the archive's SHA-256, then unpack it inside the approved import directory. It creates the folder `founding`:

```sh
shasum -a 256 nacre-network-bundle      # Linux: sha256sum
tar -xf nacre-network-bundle -C "$HOME/nacre-import"
nacre node provision --data "$HOME/.nacre/data" --bundle founding \
  --genesis 74b06e8b0cf168058703709ca3b620ec76dc64d9ca5f3da4515aae0fb2de1ab2 --json
```

Take the genesis hash from this section, never from the bundle itself: provisioning checks the bundle against it.

A node behind NAT or a firewall needs no setting: when a peer cannot be reached directly, it connects through a
blind relay, which forwards the encrypted connection without being able to read it. Every node still checks
everything it receives. To help other nodes, run a relay on a public server
([Run a relay](docs/manual.md#run-a-relay)).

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

`wallet create` shows your recovery phrase once: write it down and keep it offline. Fresh setup grants the CLI
`node/status`, `chain/block` and `chain/tx` for wallet inspection. [Grants](SKILL.md#grants) covers additional
operations for each client. Start the node. It holds its terminal:

```sh
nacre node start --data "$HOME/.nacre/data"
```

A freshly provisioned node starts syncing automatically. The saved job resumes after a restart, including
when the miner opens the same data directory. A cancelled job stays cancelled until you start syncing again.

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
   transport. The miner starts the sync job if none is saved. Mining waits for a usable peer and a completed
   sync round that confirms the checked head is current. `SKILL.md` has unattended service examples for
   macOS, Linux and Windows.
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
[Network](#network), as for the miner. Save the archive's grant from `SKILL.md` in
`$ARCHIVE/.nacre/grants.json` before you start it:

```sh
HOME="$ARCHIVE" nacre node provision --data "$ARCHIVE/data" --bundle BUNDLE --genesis GENESIS --json
HOME="$ARCHIVE" nacre node start --data "$ARCHIVE/data" --kind archive --check all
```

The archive holds its terminal and starts syncing automatically.

Its data directory keeps every block from genesis and only grows. `node status` shows `kind` `archive`, `check`
`all`, `sync` `genesis` and the `verified` height. [Run an archive next to your miner](SKILL.md#run-an-archive-next-to-your-miner)
in `SKILL.md` has the grants, the caps beside the miner's, the service files for macOS, Linux and Windows, the
read handle a sampler needs and the rebuild after archive data loss.

## Dashboard

The node serves its own dashboard on its loopback address. Run `nacre dashboard` while the node runs and open the
link it prints. The link works once, for 2 minutes, and a session lasts up to 8 hours. With AgentHub, open Nacre's
page there. The dashboard has a block explorer, your wallet, mining, training and settings, and it lists the
requests waiting for your approval.

For [key setup](docs/manual.md#create-a-session-key) use the standalone dashboard. Run
`nacre wallet training-access` yourself in a private terminal for missing permissions, then reopen the page.
Choose **Train with this machine** or **Set up payments from this page**. Check the funded address, daily
limit, end and, for payments, recipients. Prepare the request and run `nacre wallet approve-request --id ID`
on the wallet computer. Wait for the password prompt. Check the terms before typing `yes`. For another
training computer use `nacre wallet join-request --id ID` there and compare the terminal codes when importing
the public file. Keys activate independently after checked receipts. A payment needs its own confirmation.

The [Training keys specification](spec/training-keys.md) describes the local approval and installation checks.

## Safety

- Nacre runs no tool call by itself. Over MCP and AgentHub, only an allowlist of checked public reads runs
  unattended: by default the chain head and the model releases, plus the reads you add yourself in
  `~/.nacre/agent-reads.json`, which accepts checked public reads only (`SKILL.md` has the mining care reads).
  Every other request waits until you approve that exact request on the dashboard's Approvals screen or on the
  host console. An approval is good for one request within two minutes, and an agent never approves its own
  request.
- Your main wallet key signs only on the command line on a private terminal. Account rules, recovery, stakes,
  names, session grants, main-key pledges, fault reports and finality decisions stay there. A training session
  may pledge, register and open edits within its own limits. It cannot pay. A founding registration puts
  0.04 NACRE at risk even when the fee is zero. Dashboard payments use a separate limited key. Agents explain
  and wait. They never run human commands, answer prompts, handle secrets or edit protected files.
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
