# Training probe

Scripts that run three `nacre` nodes from the pinned test genesis
(`spec/traces/00-genesis.json`) over loopback. Node a mines and hosts
training; b and c follow it over direct peers and check every block.
`probe.sh` holds the shared functions; its header lists the commands and the
environment. Copy the shipping binary to `ROOT/install/nacre` before any
`cargo test` rebuilds `target/debug/nacre`.

## Rehearsal of unattended training

`rehearse.sh BINARY ROOT` checks, from one shipping binary copy and this
checkout's `tools/contributor`, whether the version accepts and includes
valid training with no person step. It:

1. prepares and starts a, b and c (`probe.sh prepare`, `seed`, `start`,
   `peer`), with node a mining to a throwaway author wallet created on its
   private terminal;
2. does the operator's one-time setup inside ROOT as SKILL.md ("Set it up")
   and `docs/contributor-manual.md` ("Set up teacher-only training once")
   describe it: the session seed and, once the author can pay, its
   AddSessionKey with permissions 48 and 49 (`actions` 844424930131968),
   a dedicated `training/policy.json` grant with
   `"teacher_build":["weight-space","gradient"]`, the
   `contributor/source-policy.json` opt-in, `models.json` with a `teacher`
   role on a loopback stand-in, and the daemon, steer and categories files;
3. runs `tools/contributor/loop/loop.py daemon` on node a in self-teach mode
   (`"provision":"teacher"`, both methods, `"search":false`);
4. waits for a landed history row and compares the block ID, model hash and
   author balances of a, b and c at one checked height;
5. reports the scenarios: (a) a result without gain starts a new plan,
   (b) an overlapping landing first gets a re-check, (c) a missed window
   re-files the kept result, (d) a kill of node a mid-filing recovers the same
   signature, (e) a size refusal re-exports without training.

Each step is recorded as `pass`, `fail`, `not-supported-yet` or
`not-reached` with its exact reason and the state of the three nodes in
`ROOT/steps.jsonl`. `ROOT/summary.json` is that list with sorted keys, so
summaries of the same run on two platforms can be compared byte for byte.
Times go to `ROOT/rehearse.log` only.

```sh
export NACRE_TEXT_TOKENIZER_DIR=... NACRE_TEST_SIDECAR_DEPS=... NACRE_TEST_BARE=...
export NACRE_TEST_PYTHON=/path/to/venv/bin/python   # blake3, numpy, dilithium-py, cryptography
cargo build -p nacre --bin nacre --config 'profile.dev.package.nacre-scorer.opt-level=3'
cp target/debug/nacre /somewhere/nacre
root=$(mktemp -d /private/tmp/rehearse.XXXXXX)/r   # no group-writable ancestor
sh tools/training-probe/rehearse.sh /somewhere/nacre "$root"
```

`REHEARSE_FUNDING_SECONDS` and `REHEARSE_LOOP_SECONDS` (1800 each) bound
the waits for the author's spendable funds and for the landing (the second
counts from the loop's start, so it includes the first).

### The disposable test definition

The rehearsal does not run on the pinned test genesis itself. Its block pay
matures only after 100 blocks (07 `Maturity`), and its genesis time
(1800000000000, 2027-01-15) is after the host clock: a producer clamps the
host clock into the header time window after the median of recent times
(`child_times` in crates/nacre-order/src/node/read.rs), so every header takes
the median plus one millisecond and the per-block work rule raises the work
by about e^(1/11) per block without end (about 70,000 hashes per block at
height 100).

A private network may bind its own table rows within their 06 ranges, and a
node starts from any installed non-founding definition whose genesis it can
rebuild from the pinned documents, the installed table and the Pool 2
commitments (`read_installed` in crates/nacre/src/status.rs). So
`rehearse.sh` first runs `test_definition.py`, which takes the pinned trace,
sets the rows of `REHEARSE_PARAMETERS` (default
`7:Maturity=25 6:WorkMin=512 6:InitialWork=512`; 25 is the lowest Maturity
above the fixed Finality 24) and the genesis time `REHEARSE_GENESIS_DAYS`
(default 60) days before now, and rederives the RuleSet, UpgradeState, State
and Genesis that commit to them. `probe.sh prepare` installs it on a, b and c
when `NACRE_PROBE_DEFINITION` names it. Header times then stay behind the
host clock (each takes the median plus BlockDrift), the work stays at
WorkMin, and blocks come at a steady rate (WorkMin expected hashes each; the
debug build mines a few dozen per second in practice, well below the
`hash_rate` that `work mining-status` reports); the author can pay from
height 26. No rule, check or node code changes: the nodes check this genesis
at start like any other, and b and c check every block. Set `REHEARSE_PARAMETERS=` and `REHEARSE_GENESIS_DAYS=`
(empty) to run on the pinned test genesis.

Helpers: `terminal.py` answers the prompts of a human CLI command on a
pseudo-terminal (typed secrets never reach the transcript),
`teacher_standin.py` is the deterministic stand-in teacher endpoint,
`standing.py` writes the operator's files and the `session-key-add` input,
`summary.py` records steps and writes the summary.

### Linux

The same script runs unchanged. There is no `sandbox-exec`: every process
runs unwrapped with the same loopback-only flags (the seed listens on
`127.0.0.1`, the bundle's `bare` shim sets `NACRE_SIDECAR_LOCAL_ONLY=1`
and the seed as the only bootstrap, the stand-in teacher binds
`127.0.0.1`, peers are added by key). Run it in a network namespace
without outside routes, for example `unshare -rn sh -c 'ip link set lo up;
sh tools/training-probe/rehearse.sh ...'`, and set `NACRE_TEST_BARE` to the
platform's Bare runtime.

### What the rehearsal does itself

The kit changes no code outside this directory. Where this checkout has no
operator-side writer, it does the step itself and records it:

- `wallet session-key-new` is tried first; if it answers `cancelled` (older
  checkouts), `standing.py seed` writes the same seed file and prints its
  public key with the Python reference.
- The preflights run the data tools as self-teach runs them
  (`python -E -s TOOL`) and bind the exam catalog with the loop's own
  `catalog.write_binding`; `export_catalog.py` exports the Pool 2 catalog of
  the test network.
- `session_key.sh` builds the AddSessionKey submission at the node's head
  and runs `wallet session-key-add` on the private terminal. The command
  pins the head of the archive it inspects and refuses a submission built at
  any other head (`stale-reference`, nothing signed), so the step reads the
  head again and retries, at most `REHEARSE_SESSION_ATTEMPTS` (5) times.

### Block rate

Two steps are bound to one head and fail when a block lands while they run:
`wallet session-key-add` (the submission's `at` must equal the head of the
journal prefix the CLI's archive inspection opens, and every human CLI
command first replays and checks each stored block, about 1 to 5 s per
block under load) and self-teach's catalog export (the loop reads the head
before and after `export_catalog.py` and waits "the checked point changed
during catalog export" when they differ).

Measured on the Mac at load 130 to 150 (2026-12-30, debug build):

| WorkMin | blocks | author can pay | session key | export |
| --- | --- | --- | --- | --- |
| 512 | 6.3 s apart | height 26 after 4 min | stale-reference, every attempt | lost 7 retries in 18 min |
| 2048 | 7.0 s apart | height 26 after 5 min | stale-reference, 5 of 5 | lost 3 retries in 10 min |
| 4096 | 1.5 to 3.5 min apart | not reached (stopped at height 3) | not reached | not recorded |

So on that machine the block interval did not follow WorkMin (a fixed cost
per block of about 6 s dominated up to 2048), and no setting tried gives
blocks well above both head windows while still funding the author in about
10 minutes; no edit was filed. The next attempt needs an interval of about
20 to 30 s, measured first with a short `probe.sh` run at the current load.
