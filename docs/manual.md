# Nacre operator manual

## Roles and pay

Amounts below use the founding terms. NACRE is the network’s coin. One coin contains 100,000,000 base units.

| Who earns what | Founding pay |
| --- | --- |
| Miner / block producer | 0.25 NACRE per accepted work block, one eighth of the gross improvement reward, and all transaction tips |
| Contributor / edit author | A share of the author pool by verified net gain. The gross reward starts at 0.00385802 NACRE and peaks at 50 NACRE |
| Checker | No separate payment |
| Safety finder / reporter | The filing account earns 25% of seized unpaid pay and 25% of any seized pledge. The fund queues any shortfall below 0.01 NACRE |
| Repair author | 0.02 NACRE from the safety fund for the first accepted edit that clears all outstanding safety tests |
| Safety fund | 1% of each gross improvement reward, used for finder top-ups and repairs |

**Miner / block producer.** The producer builds the block, checks the edit results in full and supplies the proof of
work. Every accepted work block after genesis earns block pay even when it carries no edit. The producer’s share is
one eighth of the gross improvement reward rounded down to a whole base unit. Block pay, that share and the block’s
tips become spendable together at the start of the block 100 blocks after the award.

**Contributor / edit author.** Commit an edit before the exam draw is fixed, then reveal it for the network to
evaluate. Authors earn ordinary author pay only for verified improvements. Each edit must qualify against the model
as it stands immediately before that edit, and the total net gain must meet the block’s requirement. A block with
qualifying edits advances the reward schedule once, even when it carries several edits.

For an ordinary improvement the paid gain in ticks is `G = D + C − K`. Each tick is 2⁻³² nat per scored target.

- `D` measures quality on the paired exam. It must be nonnegative and every guard must pass. At zero, the
  edit must shrink the model and earn positive credit.
- `C` credits one tick per full 1,281 cells saved below the smallest size so far on this branch. A new
  minimum takes effect even when the saving rounds down to zero. Clearing weights leaves storage allocated.
- `K` charges for the increase in allocated cells across the whole edit, including disabled experts and
  regrowth. At or below 549,913,472 cells, divide the added cells by 5,124 and round up. Above that size
  the price of a fixed percentage increase falls approximately in proportion to the inverse cube root of
  the starting size. A 10% increase costs 10,733 ticks at launch and 880 at a trillion cells.

If `D + C` is at most `K`, the edit cannot land. The remaining gain must reach `4,295 + 8 × se`, where
`se` is the paired standard error. Neither size term enters that calculation. The charge applies once
to gain and costs no coins. The [exact size calculation in spec 04](../spec/04-edits.md) uses integer rounding.

- The reward is small at first and grows in proportion to the improvement count. The first pays 0.00385802 NACRE.
  The 12,960th reaches 50 NACRE, and the next 2,016 improvements also pay 50 NACRE each.
- After that, the decay rate changes every 2,016 improvements and follows a half-life of 210,000 improvements.
  At each rate change, compare the decayed reward with the tail rate. The tail pays 1% of outstanding coins at the
  opening of that period divided by 52,560, rounded down to a base unit. The network switches permanently to the
  tail when the decayed rate first falls below it, and recalculates the tail at each subsequent period’s opening.
  Outstanding coins include locked and immature amounts. Each rate period counts improvements regardless of how
  many work blocks or calendar days pass.
- Subtract the producer’s cut and the safety fund’s 1% (rounded down) to get the author pool. An edit’s share is
  its net gain divided by the total net gain, times the pool. Round each share down to whole units,
  then give leftover units to the edits with the largest fractional remainders, using accepted order for ties.
  The signed author receives the share automatically. A share can round to zero.

Two examples with zero tips show the whole block’s allocation.

- **First improvement.** Out of the 0.00385802 NACRE reward, 0.00048225 NACRE goes to the producer, for a total of
  0.25048225 NACRE with block pay. The fund gets 0.00003858 NACRE, leaving 0.00333719 NACRE for authors. For
  two accepted edits with net gains of 9,600 and 8,000, the shares are 0.00182029 and 0.00151690 NACRE.
- **Peak improvement.** Out of the 50 NACRE reward, 6.25 NACRE goes to the producer, for a total of 6.50 NACRE
  with block pay. The fund gets 0.50 NACRE. A sole author earns the remaining 43.25 NACRE. The first installment
  is 10.8125 NACRE and each of the next six is 5.40625 NACRE.

An author’s share is paid in seven installments. The 2,016-block review starts with the block after landing.
The first quarter, rounded down, becomes spendable at the start of block 2,017 after landing. The remaining
amount is divided into six installments due 4,383 blocks apart. The last installment includes any rounding
remainder. Zero installments are skipped. The first verified safety finding against the edit cancels all still
unpaid installments, even when the report comes after review. An installment becomes spendable at the start of
its due block and can only be seized before that block. A chain reorganization reverses awards from removed blocks.

Each registered author locks a 0.04 NACRE pledge (4,000,000 units) from spendable funds. For a landed edit, it
returns at the start of block 2,017 after landing unless seized during review. If the edit fails to land, it returns
at the start of the block after its scheduled landing. The pledge is separate from any burned registration fee.

**Checker.** Every validating node checks the proof of work and chain rules, transaction authorization and
execution, edit ordering and eligibility, exam draw, reported gains and resulting balances. It recomputes all
exam results for unbacked blocks with results and for standalone repairs. On other eligible backed blocks it
recomputes the mandatory checks and a private sample. Full audits replay every result. Checking and relaying
evidence earn no separate payment.

Registration, landing, slot counts, score bonds and migrations use the same prices for scoring work.
With the same inputs and limits, an edit that fits at registration passes the same work check at landing.
Registration checks one proposed edit against its starting model. Landing checks the actual sequence
and all other work in the block under the applicable limits. A registration reserves no capacity.
A bond or a private sample gives no work discount.

**Safety finder and reporter.** A finder reproduces unsafe behavior introduced by a specific landed edit. The
reporter reserves the report and then opens it with the evidence. The filing account earns the award for the
first verified report against that edit. It posts a 0.01 NACRE deposit (1,000,000 units) apart from fees. The
deposit returns on a verified report and burns on a completed negative report. An unopened reservation expires
33 blocks after posting, burning the deposit unless a verified finding against that edit already exists.

The first verified finding seizes the edit’s unpaid author and repair installments and any pledge still in
review. The reporter gets 25% of the unpaid amount and 25% of the seized pledge, each rounded down to base units.
The rest of the seizure burns. The safety fund queues any shortfall below 0.01 NACRE. Direct and funded top-up
payments each become spendable 100 blocks after their respective credit. Later valid reports on the same edit
can add evidence and recover their own deposits. Collection occurs once per edit.

A score dispute concerns an incorrect exam result in a block. When a proven score error removes a reversible backed block,
a qualifying filing in the surviving replacement block collects one quarter of the seized mining bond for the
reporter and burns the rest. The filing deposit is 0.001 NACRE (100,000 units), returned on a proved mismatch and
burned if the disputed result is correct. The award becomes spendable 100 blocks after the replacement. A proven
error in a reversible unbacked block also removes the block and its pay. Only a backed block has a bond to collect.

**Repair author and safety fund.** The first accepted edit that leaves all outstanding safety tests passing earns
a single repair order of 0.02 NACRE (2,000,000 units). An ordinary improvement can earn that order alongside its
ordinary author share and pays the usual growth charge if it adds cells. A standalone repair must change the
model without increasing its size or lowering measured quality. It can pass at unchanged size and quality.
Even if it sets a new minimum, which the chain records, its credit, paid gain and voting weight are zero.
It earns only the repair order and leaves the improvement schedule unchanged.

The fund receives 1% of gross improvement rewards. It services finder top-ups and repair orders in queue
order from its existing balance before adding the current block’s contribution. Payment waits until the fund can
cover the next order in full. An order can wait indefinitely. A funded repair follows the same installment schedule
as ordinary author pay, measured from its funding block. The first verified finding against the repair cancels an unfunded
order or seizes its funded but unpaid installments.

**Fees.** The transaction sender pays unless an authorized sponsor pays. The base rate starts at its minimum of
0.00000001 NACRE (one unit) per million billed work. Multiply the current rate by the millions of work used and round the
total up once to a base unit. Every included transaction burns at least one unit, including an included failure.
Any tip goes to the producer once, and any unused fee reserve returns to the payer. A first voluntary transfer
that creates a recipient account adds one million billed work to the transaction. The new account must receive
at least 0.00000002 NACRE (two units), credited in full. Protocol payouts can credit a new account without the
creation charge or transfer minimum.

In paid mode, the edit author or authorized sponsor pays a registration fee that burns. The fee is 0.00001 NACRE
(1,000 units) plus 0.000001 NACRE (100 units) per declared weight use, with an extra 0.001 NACRE
(100,000 units) for a structural edit. Work-only registration requires extra proof of work and a zero coin fee.
The author pledge applies in either mode, and revealing an edit adds no registration fee.

**Upgrade voting.** The first nominal year freezes upgrade proposals for 52,560 work blocks. After the freeze,
each accepted ordinary edit gives its signed author voting weight equal to its verified net gain. In a proposal’s voting
window, all accepted gain counts toward the total, and only gain from edits signaling support counts toward the yes share.
An upgrade locks in after at least 90% support in each of three consecutive complete 2,016-block windows. A window
with zero gain or with support below 90% resets the streak. A locked upgrade is scheduled one window later.
A migration approved through this process pays no growth charge and earns no shrink credit. A successful
migration lowers the recorded minimum if the installed model is smaller than the previous minimum.

Rules: [Rewards](../spec/07-rewards.md), [Safety](../spec/16-safety.md), [Transactions](../spec/08-transactions.md),
[Block validation](../spec/06-consensus.md), [Upgrades](../spec/10-upgrades.md).

## Local interface

Run `nacre mcp` as a local stdio server from your MCP client. The client should launch
the executable directly and speak MCP on its stdin and stdout. Stdout carries
newline-delimited JSON-RPC messages. To select a data directory explicitly, use
`nacre --data /absolute/approved/path mcp`. With no selector, the launcher uses the
approved data directory. `nacre approve-dir --data /absolute/path` records the
directory after confirmation on a private terminal (on Windows, a real console).
Restart the MCP session after changing the approved directory.

Prepare a fresh data directory with `nacre node provision --data PATH --bundle
MEMBER --genesis HASH --json`. First confirm the empty private data directory
and the source directory with `approve-dir --data` and `approve-dir --import`,
respectively. Renew older approvals before provisioning.
Use a relative bundle member under the approved import directory. Take the
expected genesis hash from the published [network definition](../README.md#network),
never from the bundle. Genesis binds the work rule, the first block's work
(`InitialWork`) and its limits (`WorkMin` and `WorkMax`). At a new founding,
the sustained hash rate measured across all miners on this puzzle sets
`InitialWork` for the ten-minute target. The per-block adjustment applies
only if genesis binds that rule and `WorkMemory`. Earlier histories keep
their own rules.

The bundle contains `genesis.nbe`, `parameters.nbe`, the catalog under
`objects/` with filenames equal to their lowercase IDs, and the pinned
artifacts under `tokenizer/`.
A founding bundle (the 193-row founding table and Pool 4) also contains
`definition/` with the founding document under its own name and definitions 00
through 15 under their published filenames; typed `.nbe` inputs beside them are
not installed. The node rebuilds the genesis from these sources at every start
and refuses a founding table without them, a second founding document, the
sources beside an earlier table, or any changed source.
Start the node normally on the same approved directory after installation.

The adapter can initialize and list tools, prompts and resources while detached. A call
that needs the daemon returns `unavailable` if the approved daemon is absent.
Tool discovery describes the interface, including operations whose daemon owners
are still in development. Run `nacre interface inventory --json` to see the
current manifest and its handler registration flags. Use an installed node build
that implements the operation you need.

The adapter uses the approved directory's private Unix socket or Windows
named pipe. It attaches as the host's MCP principal and requests a 60-second
handle for the exact operation. In the protected `grants.json`, the grant must
name client `mcp`, the principal, network, fork and allowed operations. With
several MCP subjects the host can select one in a mode-0600
`~/.nacre/mcp.json` with `version` 1, `principal`, `network` and `fork`.
The daemon also checks the trusted launcher identity and the live grant. The
CLI and MCP use separate client identities. Keep the bootstrap token, scoped
handles and any signing material out of client configuration, tool arguments
and logs.

When AgentHub hosts the node, the host also records its consent in a mode-0600
`hub.json` beside `grants.json`, with `version` 1 and a `consents` list. Each row
names the `principal`, `client`, `network` and `fork`, the host's `consent` ID,
the approved `permissions` (`localhost`, `money`, `p2p`), the cumulative
`requests`, `fees` and `spend`, optional `assets` and an exclusive work-height
`expiry`. A hosted handle needs `money` for money tools, `p2p` for operations
that reach peers and `localhost` on the loopback listener. Every money attempt,
including a retry after a timeout, also counts against the host's caps for that
consent ID, across reattachment and restart. After the host changes the consent
ID, attach again. Missing approval returns `permission-denied`. Exhausted caps
return `limit-exceeded`.

### Review a sensitive request

MCP and hosted bearer clients can use an allowlist of public reads unattended:
`chain/head`, `model/info` and `model/versions`, and the reads you add in
`agent-reads.json` (see [Allow agent reads](#allow-agent-reads)). Protected
reads, local changes, jobs, disclosures, signing, spending and relay require
one approval for the complete request. Each action in a batch is covered by
that review and still needs its own standing authority.

Save the proposed arguments as a JSON object in a private file. Review it on
the host's private terminal with:

```sh
nacre --data PATH approval approve --client mcp --operation node/peers --request REQUEST.json
```

Check the principal, checked point, effect, arguments, recipients and any caps
shown, then type `yes`. The console displays an opaque approval reference.
Put it in MCP request metadata as `params._meta["nacre/decision"]` and send the
same arguments. An authorized bearer on the local HTTP interface sends the
reference in the `X-Nacre-Decision` header. The reference is valid for up to
two minutes and is bound to the approved client, principal, data directory,
network, fork, checked point, exact operation, arguments, effect and current
host consent and limits. Model output, Boolean arguments and tool annotations
supply no approval.

For `wallet/send` and `wallet/batch-send`, an unsponsored CLI or MCP request can
omit `submit.unit_limit`. The node allows 1,600,000 work per output up to the
transaction maximum. The dashboard starts a single send at 1,600,000 work.
If the node says the transaction work limit is too low, raise it before
reviewing the payment again.

The dashboard's Approvals screen lists the same refused requests for two minutes.
Review one there and approve it once to get the same kind of reference, shown once
on the page. Deny ends it, and the exact retry then answers `cancelled`. The page
approves only requests whose role its own grant has; any other one carries a note
and needs the console. Only the dashboard's own browser session can list or decide
them, never MCP, the CLI, a bearer handle or a hosted caller.

The node consumes the reference before signing, reserving or starting the
effect. Reattachment preserves that one-use rule. A restart, a changed grant or
host consent and a revocation end every waiting request and every unused
reference. Changed terms, an advanced or replaced checked point, expired consent
and replay require a fresh review. After a timeout, check the operation's status before requesting
another approval. To withdraw a pending approval from the private terminal,
run `nacre --data PATH approval cancel --id REFERENCE`. A third-party client
can still use any other tools or access the host gives it. This review covers
Nacre's local operations.

MCP exposes three resources.

- `nacre://manual` for this operator manual.
- `nacre://contributor-manual` for the shared contributor procedure.
- `nacre://status` for the JSON result of the scoped `node/status` read, including
  its error envelope when the read fails.

MCP also lists the four agent prompts of `SKILL.md`, the agent manual:
`nacre_setup`, `nacre_check`, `nacre_start` and `nacre_archive`. They take no
arguments and reach no daemon. AgentHub runs `nacre_start` as Nacre's agent loop.

CLI output is human-readable by default. For local operations invoked through the
CLI, `--json` requests the JSON envelope. Exit 0 means success, 1 means invalid
command usage, 2 means the daemon was unavailable, and 3 means an operation
failed. In MCP, read `structuredContent` for the envelope and use the short
text content as a summary. For action decisions use the stable error code or
the structured data.

### Allow agent reads

An agent that checks and cares for a miner reads node, peer, log, mining and
pay status. To let it do so without an approval for each read, save
`agent-reads.json` with mode 0600 in the configuration directory, beside
`grants.json`. This file enables the mining care reads that the agent prompts
use:

```json
{"version":1,"reads":["node/status","node/peers","node/logs","work/mining-status","work/mining-templates","wallet/earnings"]}
```

The `mcp` grant must still name each read. The node reads the file once at
start, so restart the node or the miner service after a change. Its log then
records `Agent reads without approval:` with the list in force, and
`nacre_node_logs` shows it to the agent. Without the file the default three
reads apply. Remove the file to return to them.

The file accepts only these reads, each already checked local public data
without a job, a network fetch, a change or private content: `chain/head`,
`model/info`, `model/versions`, `node/status`, `node/peers`, `node/transport`,
`node/logs`, `work/mining-status`, `work/mining-templates`,
`work/mining-exposure`, `chain/blocks`, `chain/search`, `wallet/earnings`,
`model/selection` and `model/skipped`. `chain/tx`, `chain/receipts`,
`chain/block` and `wallet/balance` keep a copy of their reply object for the
caller, `wallet/history` and `wallet/safety` include private wallet records,
and `node/start-info` is another name for the status reply, so none of them can
be listed. An unknown or other operation, a repeated name or a malformed file
stops the start with `invalid-argument`.

An entry covers only its own operation, for an authenticated MCP or hosted
request whose grant names it. Aliases, batch members and follow-up requests
have their own admission. Node status includes the checked genesis ID. MCP
adds mining exposure to mining status only when the node also allowlists that
read. The `approvalRequired` flag in the MCP tool list reflects the running
node's allowlist and shows the default policy when the node is unavailable.
An agent that gets `human-action-required` for a read should ask you once and
wait for a decision.

### Record a standing consent for filings

An agent that trains or posts bounties for days files many requests. To let a
named agent principal make its own training and bounty filings without an
approval for each request, save `agent-standing.json` with mode 0600 in the
configuration directory, beside `grants.json`:

```json
{"version":1,"grants":[{"principal":"assistant","client":"mcp",
  "rows":["work/build","work/commit-prepare","work/commit","work/reveal","jobs/import"],
  "until_ms":"1893456000000"}]}
```

Each entry names one principal and client (`cli`, `mcp` or `dashboard`), the
rows it covers and an optional expiry in Unix milliseconds. Only `work/build`,
`work/commit-prepare`, `work/commit`, `work/reveal`, `jobs/import`,
`bounty/open`, `bounty/reveal` and `bounty/settle` can be listed: they file,
prepare or import your own work. The consent stands in for the approval of
each request only. The grant must still name each row, and the limits you set
in `training/policy.json`, the session policy and the bounty grant still
apply. Payments to someone else, anything that runs or publishes model output,
wallet operations and human CLI operations always ask. The node checks the
file at start, where a malformed file or another row stops the start with
`invalid-argument`, and reads it again for each request, so a change applies
without a restart. A file that stops parsing while the node runs grants
nothing. Remove the file to withdraw the consent.

## Dashboard

The node serves its own dashboard on its loopback address. Run `nacre dashboard`
while the node runs and open the link it prints. A link works once and expires after
2 minutes. The browser session lasts up to 8 hours and ends when the node stops. Run
the command again for a new link.

For key setup on a standalone node, run `nacre wallet training-access` yourself on a
private terminal. Check the client, principal, network, author if configured, resource
ceilings and every permission to be added. Confirm once and reopen the dashboard.
This pins the selected CLI and dashboard in the protected configuration and keeps the
training service separate. A fresh installation grants the wallet CLI `node/status`,
`chain/block` and `chain/tx`. The [permission table](../spec/training-keys.md)
lists the setup operations. Other features need their own approvals.

For a broader dashboard the operator can choose operations from this example grant in
`grants.json`. Use the installed network and fork and the intended dashboard principal.

```json
{"principal":"operator","client":"dashboard","network":4,"fork":0,"operations":[
  "approval/approve","approval/deny","approval/list","approval/show",
  "bounty/list","bounty/open","bounty/reveal","bounty/settle","bounty/show",
  "bounty/tokenize","chain/block","chain/blocks","chain/head","chain/item-proof",
  "chain/pending","chain/receipts","chain/relay-dispute","chain/search","chain/trials","chain/tx",
  "chat/complete","compute/benchmark","compute/budget","compute/scorer-backends",
  "exam/plan","exam/plan-view","exam/post-status","exam/posts","exam/view",
  "jobs/cancel","jobs/import","jobs/list","jobs/page","jobs/read","jobs/status",
  "model/diff","model/export","model/follow","model/patch","model/pull","model/release",
  "model/selection","model/skipped","model/slices-preview","model/update","model/verify","node/logs","node/peer-add",
  "node/peers","node/principal","node/relay-set","node/relay-status","node/status",
  "node/stop","node/sync","node/transport","safety/findings","safety/payments","safety/status","serve/check","serve/check-external","serve/earnings",
  "serve/providers","serve/request","serve/set-price","serve/start","serve/status",
  "serve/stop","serve/tab-key-create","serve/tab-keys","serve/tabs","upgrade/my-signals",
  "upgrade/proposals","upgrade/set-signals","upgrade/signal-window","verify/ancestry",
  "verify/block","verify/dispute","verify/edit","verify/export-file",
  "verify/model-hash","verify/receipt","verify/state","verify/transaction",
  "wallet/accounts","wallet/balance","wallet/batch-send","wallet/claim",
  "wallet/earnings","wallet/escrow-open","wallet/estimate-fee","wallet/hash-lock",
  "wallet/history","wallet/holdings","wallet/locks","wallet/new-account","wallet/payment-request",
  "wallet/recovery","wallet/recurring-payments","wallet/refund","wallet/resolve",
  "wallet/review-ownership","wallet/safety","wallet/schedule-claim","wallet/schedule-open",
  "wallet/send","wallet/session-keys","wallet/session-status","wallet/storage-price",
  "wallet/stream-open","wallet/stream-withdraw","wallet/swap-plan","wallet/tab-close",
  "wallet/tab-open","wallet/tab-top-up","wallet/time-lock",
  "wallet/training-cancel","wallet/training-join","wallet/training-machines","wallet/training-request",
  "wallet/watch-add",
  "wallet/watch-remove","work/agent-profiles","work/agent-start","work/agent-status",
  "work/agent-stop","work/behavior-map","work/build","work/check-local","work/data-sources",
  "work/loss-map","work/mining-exposure","work/mining-setup","work/mining-start",
  "work/mining-status","work/mining-stop","work/mining-templates","work/my-edits",
  "work/parent-status","work/predicted-risk","work/release-status","work/results",
  "work/source-add","work/source-decide","work/training-control","work/training-history",
  "work/training-reports","work/training-status"]}
```

Leave out what the page should not do. Without the `wallet/send` line it shows balances
and cannot pay. With several dashboard subjects, select one in a mode-0600
`~/.nacre/dashboard.json` with `version` 1, `principal`, `network` and `fork`. The page
never gains more than this grant, and it cannot use operations reserved for the human CLI.
Removing the grant ends open sessions at their next request.

The page has six sections. Home says whether the node is in sync, what the wallet
holds, whether mining is on and what it earned, and whether training is on. Blocks is
the block explorer: the newest blocks, the next one with the transactions this node
holds for it (`chain/pending`), and one search box for a block, a transaction, an
address or a name. Wallet, Mining, Training and Settings follow. Everything most people
never need is under Settings, Advanced. The page follows the light or dark look of the
computer, and Settings changes it for the open browser tab.

The page calls shared operations. Settings, Advanced, All functions lists them with
their MCP names and shows whether this build runs them. Hosted and MCP requests to
sensitive operations require a private terminal approval or one on the Approvals
screen. For key setup the standalone page shows a short command with a request ID.
Open your own private terminal and use the installed CLI. The page cannot run the
command or approve a main-key signature.

The page asks before every request that can cost something. The node checks the request
first and starts nothing. It then accepts exactly the request you approved, once and
within 2 minutes. A changed recipient, amount, fee or chain needs a new approval, and
closing the question costs nothing. To pay from the page, an account needs a session key,
and the node needs that key and a limit for the dashboard's principal in its private
`sessions` directory. With `wallet/session-status` the page reads which keys those are and
what each may still spend. Each request it sends ends its own budget right after the
payment, so another client that pays with the same approval in between asks for a new review.

### Create a session key

Choose the funded ledger account by its full address. In diagnostics, **Local job ID —
never send money here** (`work_account`) identifies a work budget. **Training account**
is the author in the service's `training/policy.json`.

- For training choose **Train with this machine** in Training or **Training machines**
  under Wallet → Security. Set a daily limit and end date. On the founding network
  a filing key can pledge, register and open edits. Even a fee-free registration locks
  0.04 NACRE. A fault can cost that pledge. This key cannot pay anyone.
- For payments choose **Set up payments from this page** in Wallet. Set the daily
  limit, end date and recipients, either anyone or a list of addresses. The key
  allows ordinary NACRE transfers from this page. Confirm each payment separately.
  Use this key for dashboard payments. There is no plain main-key send command.

Choose **Prepare for review**. The proposal expires within 15 minutes. Keep the
session open. Run `nacre wallet approve-request --id ID` yourself in a private
terminal, substituting only the displayed 64 lowercase hex digits. Wait for the
password prompt. Enter the wallet password and, only if asked, the recovery
passphrase. Never enter recovery words. Check the network, account, powers,
recipients, limits, first invalid block, fees, deposits and any returns. Type
`yes` once for the exact list. If the head moves, read the refreshed review before
answering again. A password mismatch or cancellation leaves the request unsigned.

The last 144 blocks are about a day. Session pledges and self-paid fees count
once at registration. Refunds do not restore daily allowance. Dates are estimates.
The first invalid block stays fixed. The proposed training limit covers one
planned registration and the default end is about seven days away.

For another computer, select **My wallet is on another computer** there. Enter the same
public address and run `nacre wallet join-request --id ID` on that computer. Review
its local limits and confirm. Save the public join file. Its seed stays on that
machine. On the wallet computer choose **Add another computer**, import one or more
files and prepare a review. Compare each five-group code directly between the two
terminals. Stop on any difference. The full digest becomes a public transaction memo.

One review can queue several separate transactions. Each is valid for one block.
Some can succeed alone and a failed transaction can still cost its fee. Check each
outcome before retrying. Each machine has its own limit against the same balance.
After a matching successful receipt the node installs its local policies and seed
automatically. No restart is needed. An incomplete installation stays disabled.
Running a training service, paying for models and using data need separate approval.

Renew on the original machine before the next trial outlasts the key. Let pending
openings land first. Renewal revokes and adds separately. It can interrupt training
or leave both keys live. Revoke a lost machine from the wallet even if it is offline.
Revocation takes effect on chain and can prevent unfinished work from landing.
Withdrawal stops local use. It cannot recall a copied join file or a queued transaction.
Check the chain and revoke unwanted keys. Agents may explain the process and wait.
They must never run these commands, answer prompts, handle secrets or edit protected files.

To check a proof, a score report or a paid answer you got as a file, copy it into the
approved import directory and choose the same file on the page. The proof can be about
any block this node has checked.
To publish a model release or patch, name the dashboard's principal with client
`dashboard` in the private `model-publishers.json`. Publishing saves the file under
`model-publications` in the data directory and sends nothing.

A payment over time or in installments starts from the page with a session key. The wallet
lists the live ones for the account that pays and for the one that is paid, with what was
collected. Cancelling needs the main key: `nacre wallet stream-cancel` or
`nacre wallet schedule-cancel` in the terminal.

Time locks, locks with a secret and escrow start from the page with a session key too. The
wallet lists what an account locked itself. Everyone else in a lock opens it with the
transaction ID of the person who made it. These lists, and the one of stakes, names and
assets, need a session key of the account that is approved for the dashboard's principal.
The page can make the secret of a lock. It
shows the secret once and never sends it before you release the lock with it. Releasing or
sending back an escrow needs the main key: `nacre wallet escrow-release` or
`nacre wallet escrow-refund` in the terminal. To plan a
swap, save `BTC.json`, `TAP.json`, `ETH.json` or `TNK.json` in a mode-0700
`swap-endpoints` directory of the data directory, readable only by you, with `endpoint`,
`contract`, `endpoint_unit` and `contract_unit`. Both units are `bitcoin-blocks` for BTC
and TAP, `unix-seconds` for ETH and `trac-blocks` for TNK.

Prepaying a provider opens a tab, and a tab needs a tab key. Leave its field empty and the page takes one the node made
that no tab uses (`serve/tab-keys`), or has it make one with `serve/tab-key-create`. The
node keeps the secret half and signs your running total with it.

Under Advanced, Paid answers, the page starts and stops a provider, changes its prices and
sends a question to another one. All of this is closed on every network today: the node
refuses it, and the page shows Not open yet. Where it is open, the provider account, its prices and the
dashboard's principal under `operators` have to be in `service/policy.json` first. The
node takes only exactly those prices. A question goes out for a tab that `tabs` in the
same file names for that principal. Its account needs no session key. The page can also show
a paid answer to an outside checker that `checkers` names with `disclose`. A paid check stays
with `serve/paid-check`, because its payment has to be signed somewhere else first.

Under Advanced, Bounties, the page opens a bounty, shows its test and pays it out with a
session key that lists these actions. The test is a JSON file with one list of token IDs for
each text, 1 to 16 texts of more than 128 tokens and 4096 in all. The page can write that
file from plain texts, which only your own node sees. It puts only the hash of the test on
the chain. Keep the file, because only it can show the test later.

Training shows what the contributor loop does: its state, the current attempt, the local
test and the memory it uses. Results lists the newest 200 attempts with the verdict of the
network, and Data lists the data the loop may learn from. The loop is a
separate program. It and the node share the files `status.json`, `history.jsonl`, `sources.json`
and `control.json` in the `contributor` folder of the data directory. The folder and the files
have to belong to your account, and nobody else may be able to write them.

The trial the page shows comes from the loop, which names it when it signs an edit. That does
not mean the edit arrived. The page shows a sending block, and Home an open submission, only
once `work/my-edits` and `work/parent-status` have that edit in the checked chain.

Results also shows **Safety reports**, the faults found in accepted edits, from
`work/training-reports`. Each report has its state, the deposit at stake, the fees, what it
earned and the block its proof is due by. A report that waits for approval appears here before
any attempt exists. The deposit comes back unless the network finds no fault or the report runs
out. The node reads these rows from `reports.jsonl` in the same folder and takes the
fees, the outcome and the credits from its own checked chain.

An agent may propose a data source, and you decide on it. A new entry waits as `pending`, also
one you add yourself, and the loop trains only on entries you approved. The page asks before
each decision and before it starts, stops or limits the training. The node takes a decision only
for the exact entry you saw. In the terminal, `nacre work data-sources` lists the entries with
their digests, and `nacre work source-decide --id ID --digest DIGEST --approve true` decides on
one. MCP and hosted requests for `work/source-decide`, `work/source-add` and
`work/training-control` need a fresh approval each time.

Plans come from the steering choice in `control.json`: Automatic (the first model in
`models.json` that has the role the loop needs), Nobody (built-in plans only) or one model of
`models.json` by its ID. The page offers the IDs the node read from `models.json` at start,
and the node refuses any other choice.

An agent run needs an entry in `training/policy.json` and a profile that the operator lists
in `training/profiles.json`, both for the dashboard's principal. The page shows which
profiles those are, what one run may use and what is left. The page lists the exam posts of
its principal with their dates under Advanced, Test questions. A post is opened in the
terminal with `nacre exam open-seal`.

### Exam posting pause

Exam posting is paused by default on this release until the network has upgraded. Earlier
releases reject every block at the draw of a trial that holds an agreed exam opening, so a
post can split nodes that have not upgraded. While the pause holds, this node's producer omits
exam seals and openings (actions 56 and 57) from its own blocks, whether queued here,
released on schedule or received from a peer, and its relay neither keeps nor forwards them.
`nacre exam post`, `nacre exam prepare`, `nacre exam open` and `nacre exam open-seal` refuse
with "Exam posting is paused on this node until the network has upgraded." Blocks from other
producers that contain exam posts are still checked normally.

Seals made before the pause stay pending. A deposit whose opening does not complete burns at
its trial's landing height. `nacre exam posts` lists this wallet's posts. Once the network
has upgraded, set `NACRE_EXAM_POSTING=resume` in the environment of both the node and the
CLI to post again. Any other value, or none, keeps the pause.

Advanced, Model files shows the address of the local Chat Completions endpoint when the node
runs with `--openai-port`. Its key stays in the terminal: `nacre chat key`.

Every chat runs on one release chosen the same way: in the dashboard, `nacre chat complete`,
`chat/complete`, MCP chat and the Chat Completions endpoint. By default that is the stable
release, the newest checked release at least the stable wait below the checked head that no
safety finding excludes. The wait is 2016 blocks unless the node starts with
`--stable-wait BLOCKS` (or `NACRE_STABLE_WAIT`), a whole number from 2016 to 4032. Leave out
`source` or send `{"stable":true}` for it. Only `{"latest":true}` chats with the latest checked
release, which may still carry a behavior a later finding excludes; every reply then warns.
`{"head":true}` is refused for chat. `{"at":...}` and `{"height":"N"}` pick an exact earlier
release, with a warning. Each completion reports the selection: the checked point, the exact
release, the wait, its age, `stable`, `latest` or `historical`, the model hash and any warning.
Until the chain is one wait long, or while findings exclude every candidate, a default chat
fails with `unavailable` and nothing else is used instead. A running chat stays on its release
while the chain grows, and stops if that release leaves the checked branch or a new finding
excludes it; send a new request then. The Chat Completions endpoint names the stable release
`nacre` and the latest `nacre-latest`. `GET /v1/models` lists both with the selection, or with
the reason and the next possible height when none exists yet, and replies and the first stream
chunk carry it under `nacre.selection`, with `system_fingerprint` set to the model hash.
A reply is data only: no tool call in it is ever run by Nacre.

Paid service stays off: no reviewed private session definition exists, so the node never
negotiates `nacre-infer/1` and sends no private request, response, tab total or checker
evidence. Request review already applies the protection rules. Earlier networks protect a
request only within 16 blocks of each quoted release. Under the founding safety rules a
default purchase also names exactly the stable release of the configured wait at the checked
head, and a filing must land within 16 blocks after the service block. A recent release needs
its own explicit choice, which `serve/request` does not take yet, so such a request is refused.
A request without protection runs only with `unprotected: true`, and that never changes the
release.

If the network accepts an upgrade that this version does not know, Home says so from the
lock on. The node then stops before its first block and stays read-only. The page keeps
Stop Nacre and turns off everything that writes to the chain. To refuse the upgrade,
run `nacre upgrade reject --proposal ID --at AT` on the stopped node.

If two final histories disagree, Home shows both, the last block they share and the block
this node recorded as final. The page cannot choose between them. Stop the node and run
`nacre node finality-recover --history HISTORY` with `selected` or `alternative` from
`finality_conflict` in `nacre node status`. The terminal asks for the full block ID. The next start follows only that history.

Stakes, names, assets, session keys, a recovery and closing the account need the main key.
The page fills in one command for each, such as `nacre wallet name-register`, with the most
it may cost. Any account can finish a recovery whose time has come and pay for it, so the page
asks which one signs. Run it in a private terminal while the node keeps running. The terminal
shows every effect and fee, asks for the key and hands the transaction to the running node,
which sends it with its next block. Mining, following and serving go on meanwhile. A command
is good for the block the page made it at, so make it right before you run it.

### Mining

With `nacre node start`, including a start by AgentHub, you can mine from the
dashboard even when `training/policy.json` sets a payout. In **Mining**, choose
the payout account and thread count, then confirm **Start mining**. The node saves
the choice for this data directory and resumes mining at the next node start.

While the dashboard miner runs, it is the node's only block producer. The training
producer pauses, but training previews and filings continue with the training payout.
The miner checks for a released opening due in the next block, then a queued
commitment in its registration window, then a queued transfer. It mines an empty
block if nothing is ready. Block rewards go to the account chosen on the page.
**Stop mining** clears the saved start and returns production to the training
producer without stopping the node.

Only the dashboard can read `work/mining-setup`. When `available` is true, `state`
is `startable`, `starting` (a saved start is pending), `running` or `stopped`
(see `problem` for the cause). A failure returns production to the training
producer but leaves the saved start in place. In the `mining-run` state, the
page cannot start or stop the miner separately. The setup read reports the
live miner's payout even when the wallet is elsewhere. If the page can read
the payout balance but cannot list local accounts, Wallet shows the public
account under Watching. This does not add the account to the wallet.

When the dashboard opens, the live miner's payout takes precedence on the
mining screens. The account selected for training and voting stays selected.
**Last 144 blocks** covers the newest 144 blocks, about a day at the target
block rate. The dashboard reads up to 400 earnings entries. If older entries
remain, **Latest 400 entries** shows only the rewards in those entries. A
total that cannot be determined from them is shown as **Not known**.

**Blocks found** (`blocks_won` in `work mining-status`) counts the blocks in the
selected chain that paid this account. It belongs to the chain and not to one run
of the miner: a restart keeps it, and it reads the same with the miner stopped.
If the network replaces one of these blocks, the count goes down. It goes up again
if that block returns. **Interrupted searches** (`stale_work`) counts searches that
ended early since mining was last started, because a new block came in, the work
changed or mining stopped. It says nothing about who found the block.

The speed (`hash_rate`) covers only time spent hashing. Its clock starts at the
first completed hash of a search. Between two searches it is the speed of the one
that just ended, and the next template starts without one. It is null while a search
is set up and when the last reading is five seconds old. The page then says **Getting ready** or **No reading**, and the speed
chart keeps a gap. A null is not a speed of zero. A miner that waits
hashes nothing, and the chart shows that as zero.

History lists attempts (`work mining-templates`). One block can have several, because
the miner starts another one when there is something new to include. Only an attempt
whose block is in the chain (`selected`) shows a payout and the block it can be spent
from. The amounts of all other attempts are estimates. A `reversed` attempt had
a block that the network replaced, and its reward is gone.

`nacre mining run` runs the node and miner together. Stop a running node first, and save
`{"version":1,"payout":"..."}` as `mining.json` in the `.nacre` folder of your home
directory, readable only by you. This separately approved runner carries the same
training work and continues unattended across templates and blocks. The one-use
MCP approval applies to an MCP launch.

The miner works only while the node is connected and current. It needs a running
transport, a usable peer, the saved `node sync` job running and a finished sync round in
which no peer offered more history. It checks this before each search, after every start
and after every reconnect. While it waits, `work mining-status` shows `active` false and
the reason in `warning`: `no-transport`, `no-peer`, `not-following`, `catching-up` or
`resource-limit`. `node logs` records each wait and each resume. A block found while the
node is not ready is not published. `mining run` does not start without its transport.
Mining ends if the transport stays down for two minutes, the mining thread fails or the
node refuses work for about ten minutes in a row. With `mining run` this also triggers
the guarded node stop and the command exits with status 3. Only on a private network,
ID 4 or above, does `"isolated":true` in `mining.json` let the node mine without peers.

To cap the whole service, including the transport and other child processes, save
`{"version":1,"threads":1,"memory_mib":8192,"gpu_headroom_mib":4096}` as `limits.json`
beside `mining.json`, also readable only by you. Each cap is optional and applies to
`node start` as well. `threads` limits every worker pool. While the service uses more
CPU than that plus half a core, the miner holds new work; if the service stays above that
bound for thirty seconds anyway, with or without a miner, the node stops and exits with
status 3. `memory_mib` covers the node
and its child processes together. At nine tenths of it the miner holds its work and
frees its search memory. If the service stays at the ceiling for thirty seconds, the
node stops and exits with status 3. `gpu_headroom_mib` keeps that much graphics memory
free on every device the node scores on. Under systemd, `CPUQuota` and `MemoryMax` still
apply, and the node sizes its work to the smaller bound. `node logs` shows the caps in
force after each start. An unreadable or invalid file stops the start.

AgentHub runs `nacre dashboard --ticket --json --data PATH`, which prints
`{"url":"...","expiresIn":120}`. The node lets AgentHub show the page in a frame only
when it starts with `AGENT_HUB_ORIGIN` set to one `http://127.0.0.1:PORT` origin.

## Requests and authority

Use the generated name for the operation, such as `nacre_node_status` for
`node/status`. Each tool lists its input and output schemas and declares its
permission class and money and job flags. Supply one closed JSON object with
unique fields. Use exact JSON integers up to 32 bits for numeric fields and decimal
strings for wide integers, including amounts in base units. Write hashes as
64 lowercase hex characters. Use canonical unpadded base64url for byte and
wire strings.

A branch selection can use a checked block identity, a height, or head where
the operation accepts it. Before authorizing a debit, resolve the exact branch
and account bytes, and review the recipient, asset, maximum amount, fees,
deposits and deadline. Check that the selected authority covers the action and
its cumulative costs. A returned job ID or object reference remains scoped to
its owner. Use the job status, page and read operations for results that arrive
after the initial job acknowledgment.

Bounty open, reveal and settle take an optional `sender_proof`. Without it the node
signs the filing with the session key that `submit.budget` names, as it does for
payments. The node must hold that key, and its private `sessions` directory must
approve it for the calling principal and the sending account. The installed key must
allow the action on its own lane, and opening a bounty also needs a key without a
recipient list. Otherwise the request is refused before anything is signed, with
`human-action-required` when no approval exists.

The trusted CLI is the designated path for human signing and branch decisions.
These commands run on the stopped node's private terminal. They show every
effect and fee, ask for the key and queue the transaction, which the node sends
after its next start. A guarded MCP call returns `human-action-required`. Enter recovery credentials or signing secrets only
on the private terminal or credential device. Wallet setup, mining setup and
dashboard ticket issuance are host or human entry points.

`nacre wallet create` takes its network from the installed definition, the
genesis that the pinned documents, its parameter table and its pool rebuild.
It shows the new recovery phrase once on the private terminal. With `--json`
the phrase is never shown and the reply carries only the public account,
label, watch-only flag and address. `--recovery-file PATH` writes the phrase
instead to a new owner-only file at that path under the approved backup
directory. An existing file is never replaced, and a failed creation removes
the file it wrote. Keep an encrypted copy with `nacre wallet backup --path
PATH` and restore it on a data root without a wallet with `nacre wallet
restore --backup PATH`. Signing with a wallet key stays unavailable on networks 1 to 3.

Nacre works with whatever agent or model you use. Your own agent drives the node through
MCP or the CLI. The development commands `nacre agent contributor` and `nacre agent teacher`
also have a built-in model client, which is off until you write `models.json` in the `.nacre`
folder. Only you write that file, readable only by you (mode 0600 on macOS and Linux); no
agent or request changes it. Without it those commands refuse every job. For example:

```json
{"version":1,
 "endpoint":"https://models.example/v1/chat/completions",
 "key_file":"/home/you/.config/model-key",
 "models":[
  {"id":"example-model-a","roles":["interactive","contributor","teacher"]},
  {"id":"example-model-b","roles":["contributor"],
   "headers":{"X-Example-Route":"batch"},"max_in_flight":2}]}
```

- `version` is 1.
- `endpoint` is required: an `https` address with a host and a path, or an `http` address
  on `127.0.0.1`, `localhost` or `[::1]` for a model server on this machine. A path with a
  `.` or `..` segment, plain or percent-escaped, is refused. Every request goes to that one
  address exactly as written, never through a proxy or a redirect.
- `key_file` is optional, and an endpoint that needs no key leaves it out. It is the absolute
  path of a file that holds only the key, owned by you with mode 0600, with one link, not a
  link itself and not inside an approved folder. The command reads it for each request and
  sends it only in the `Authorization: Bearer` header. A reply that contains the key is refused,
  also when a JSON escape spells it or when it is split over streamed parts or adjacent strings.
- `key_files` is optional: a key file per role, such as
  `{"contributor":"/home/you/.config/model-key","teacher":"/home/you/.config/teacher-key"}`,
  each path with the same rules as `key_file`. Work that needs a role named there reads only
  that role's file, also when it is missing or not private; it never falls back to `key_file`
  or to another role's key. A role it does not name uses `key_file`, or sends no key without one.
- `max_in_flight` at the top level is optional, 1 to 128: how many requests may run at once
  across every model of the list, counted across every `nacre agent` call, besides each model's
  own limit. Without it only the per-model limits apply.
- `models` lists 1 to 16 models, in your order of preference for each role. Each `id` is 1 to
  128 ASCII letters, digits or `/ _ . -`, as an edit recipe records it, never `auto` or `off`
  in any letter case, and no two are the same.
- `roles` names one or more of `interactive`, `contributor` and `teacher`. Teacher work
  needs `teacher` and runs in batch mode. Contributor work needs `interactive` in
  interactive mode and `contributor` in batch mode.
- `headers` is optional: up to 8 headers for that model, each name 1 to 64 token characters
  and each value 1 to 1024 printable ASCII characters without a space at either end. The node
  sets `Authorization`, `Host`, `Content-Length`, `Content-Type`, `Accept`, `Expect`,
  `Idempotency-Key`, `Transfer-Encoding`, `Connection` and `Proxy-Authorization` itself, in
  any letter case, so those names are refused.
- `max_in_flight` is optional, 1 to 8 and 1 by default: how many requests to that model may
  run at once, counted across every `nacre agent` call. A request is admitted only while
  `models.json` is still the list it was checked against.

An unknown field, a missing one or a value out of range refuses the whole file, and the
message names the field but never a value. The node reads the file when it starts, and an
invalid file stops the start: node status lists in `training_profiles` the first four models
the contributor agent may use, and the dashboard offers the models with the `contributor`
role for planning, besides "Automatic" (`auto`, the first of them) and "Nobody" (`off`). A
saved choice that names no such model, or no longer does, shows and counts as `auto`. A
change takes effect at the next start; `nacre agent` reads the file on every call.
`nacre agent models --data PATH` prints the checked list for a program that sends its model
requests through the node, such as the contributor loop: each model's `id`, `roles` and
`max_in_flight`, the steering choice in force, the `planners` it names in order and the
`teachers`. It never shows the endpoint, the key file or a header. Nacre sets no spending,
token, request or time-of-day limit. What you spend with your provider is between you and it.
When the endpoint answers 429 or 503, the command waits as `Retry-After` says or backs off,
and a reply that names another model than the one asked for stops further requests to that
model. A request the endpoint refused that way before processing it is refused for capacity
and asked again as it is. Every request frees its place when it ends, also when a signal or a
crash ends its `nacre agent` process before it records the outcome: each process holds a lock
of its own while its request may be in flight, and the next admission frees the place of a
request whose lock is free (or that an earlier version admitted, which names no lock), as one
whose outcome is unknown. One that was never sent, such as one whose
connection was refused, is asked again as it is. One whose outcome is unknown, such as one cut
by its timeout or by a stop, is sent again only as the same request at the same step, with the
same `Idempotency-Key`, until `nacre agent confirm-cancel` records its cancellation. A reply
completes its step only when it prints whole as the command's result, which `--json` bounds at
16 MiB with escapes; a larger one is refused as `too-large` and its run cannot continue.

Stop any running node before reviewing an MCP launch. The host grants standing
permission for `nacre_node_start` with a private
`mcp-launch.json` in the Nacre configuration directory. Set `version` to
`1` and specify the approved absolute `data` path and configured MCP
`principal`. Review each launch on the private terminal with
`nacre --data PATH approval approve --operation node/start --request REQUEST.json`.
Use the requested launch options as the JSON object. An empty object requests
the defaults. Pass the approved reference in MCP metadata with those options.
Use the same home router setting in the terminal and MCP environments, or
specify it explicitly in the arguments. The returned Job tracks the launch process. The startup
diagnostic in `sidecar/startup.log` inside the approved data directory reports
the effective mode after the sidecar joins the checked branch topic, or
reports that transport is unavailable. Foreground CLI startup also prints
the diagnostic. With `--json`, it goes to stderr.

Restart open MCP agent sessions after upgrading Nacre so the launcher can read
the current job records.

An older launcher can leave an unfinished version 1 record without a lease.
If these records fill the active launch slots, the refusal reports their
count. To free one slot, close the MCP sessions for that data directory and
inspect a `launch-jobs/<job-id>.json` record for the affected principal. Confirm
that it has `"version":1` and `"exit":null`. Check its recorded PID with
`ps -p PID -o pid=,lstart=,command=`. Remove that one JSON file only after you
have verified that the original launch process has ended. If the record has
no PID or you cannot verify that the launch ended, leave it in place. The next
launcher sweep removes the orphaned status file.

Home router mode defaults to off. Use `nacre node start --home-router` to
enable it or `--home-router=false` to turn it off for a run. In MCP pass the
boolean `home_router`. An explicit boolean takes precedence over the first
defined environment variable in this order, `NACRE_HOME_ROUTER` then
`TRAC_HOME_ROUTER`. The variable enables the mode only when its value is
exactly `1` or `true`. Embedded callers can set
`nacre_p2p::SidecarConfig::home_router`, or pass `homeRouter` to the sidecar's
`Transport` constructor.

Read this node's transport identity with `nacre node transport` or MCP
`nacre_node_transport`. `key` is the public swarm key that other hosts pass to
`node peer-add`, `domain` the network, fork, genesis and split this node offers
and `protocol` its data protocol. `nacre node peers` and `nacre node
relay-status` list each remote key with `up`, `via_relay`, `usable`, `protocol`
and `domain`. A peer is usable while it is connected with a Hello that the
current transport child authenticated on the same domain and that advertises
headers and bodies. After a transport restart or a redial, the domain and the
usable flag return only with the peer's next Hello. To check a set of hosts,
compare the `node transport` key of each host with the key the other hosts
list as usable on the same domain.

A node behind NAT or a firewall reaches its peers through blind relays, with
no setting. It always dials a peer directly first. When a peer cannot be
reached directly, the node connects through one of its relays in random
order and moves on to the next relay when one fails. A direct connection that
opens but brings no answer from the peer within 8 seconds counts as failed.
When every relay failed for a peer in a row, its next relay attempt waits 15
seconds, twice as long after each further failed round, up to 10 minutes;
direct attempts go on meanwhile. Such a peer shows `via_relay` true. A relay only forwards the end-to-end encrypted connection
between the two nodes: it cannot read or change it, and each node still
checks everything it receives. The relay list is the release's built-in relays
plus the node's own keys. Relay records are not exchanged between nodes, so
a node uses only this list.

Choose the mode with `nacre node relay-set --mode N --keys '[KEY,…]' --data
PATH` or MCP `nacre_node_relay_set`. Mode 1, the default for every node,
uses relays as a client. Mode 2 also relays for other nodes. Mode 0 turns
relays off and connects directly only. `--keys` lists your own relay keys, at
most 128 together with the built-in ones; `'[]'` keeps only the built-in
relays. The setting is saved in the data directory once the transport runs
it, and applies again after a restart. A mode the transport cannot run, such
as mode 2 when it cannot listen, or a setting that cannot be saved, fails and
leaves the previous mode running and saved. `nacre node start --relay` runs mode 2 for that start without
changing the saved mode. A light node or sampler has no transport and refuses
`--relay`. `node status` and `node relay-status` report `relaying` with the
`mode`, the number of `relays` the node may use and how many connected peers
are `relayed`.

A node in mode 2 limits what it relays. Set the limits in `relay.json` in the
Nacre configuration directory, with `version` 1 and any of these fields:

| Field | Default | Meaning |
| --- | --- | --- |
| `max_sessions` | 256 | Relayed sessions open at once |
| `max_sessions_per_client` | 16 | Sessions one client key may hold at once |
| `session_bytes_per_second` | 2097152 | Forwarded bytes per second in one session |
| `total_bytes_per_second` | 8388608 | Forwarded bytes per second over all sessions |
| `idle_timeout_seconds` | 120 | A session without traffic for this long is closed |

A session over its own rate is closed. When all sessions together exceed the
total rate, the relay closes them all; clients then reconnect, directly or
through another relay. `max_sessions_per_client` and
`session_bytes_per_second` must not exceed their totals, and the idle timeout
is at least 10 seconds. A start with an invalid file is refused.

## Read node status

Read the node's kind and score-check mode together with the synchronization
state. Compare the head height and its improvement count with the verified and
finalized blocks. Read claimed work at head separately from independently
verified work. An imported checkpoint or skipped checks can change what the
node has verified. For a sampler, inspect the reported archive sources,
boundaries, checks, custody and availability.

Start source checks with `nacre node start --kind sampler`. Under the approved
data root, create a private `sampler/` directory and a mode-0600
`sampler/profile.json`. Set `version` to 1, `genesis` to the local genesis ID,
`split` to the candidate's split digest or null on the original fork, and `at`
to the exact candidate (an At with network, fork, decimal-string height and
block ID). Set `sources` to three entries, each with a distinct lowercase
`operator` ID, a `minimum` of `sample` or `all`, and the absolute `directory`
containing its private `api.sock`. Pin each operator independently. A remote
operator must provide a separately authenticated and encrypted channel to
its local read operation, terminating in a private socket on this host.

Provision a scoped `archive/check` read handle for each endpoint in the
corresponding private `sampler/archive-1.handle` through
`sampler/archive-3.handle` file. Replace the profile and handles atomically
when the candidate or provisioned sources change. Read all three results
with `nacre node status` or MCP `nacre_node_status`. The process checks for
replacements once per second and rechecks unchanged sources every 30 seconds.
Archive agreement leaves the local verified and finalized boundary at genesis.

Each archive's operator issues its handle on the archive host. Post
`/v1/auth/attach` on the archive's private socket with its bootstrap token
from `api.token` as the bearer, for the subject the archive's `grants.json`
selects for `cli`, with `operations` set to `["archive/check"]` and `seconds`
set to 0. Give the sampler the reply's `handle` once. The read grant survives
archive restarts while the scope remains approved for that subject and
domain. To revoke the grant, post its reply `id` to `/v1/auth/revoke` using
the archive's bootstrap on the private endpoint. The sampler uses only
its scoped handle and refuses the bootstrap token. Ordinary timed handles
still expire or end on restart. A source reports `unavailable` when its
archive is stopped or does not answer within 15 seconds, `unauthenticated`
for a revoked or expired handle, and `missing-data` when it answers without
custody or availability.

In `node status`, `work.difficulty` gives the work required for the next child
of `verified`, or `null` if unavailable. Block 1 uses `InitialWork`. Under
the per-block rule, nodes calculate each later block's work from recent
timestamps on its branch through its parent. A block's own timestamp first
counts toward its child's work. The work mode indicates a full dataset,
light cache or skipped work check, separate from score checking. Check
readiness, the branch and any warning first.

Ten minutes is the target interval across the network. A solve can take
arbitrarily long. If miners leave, the next block still requires the work
already set by its parent. Waiting alone never changes it. Local timeouts
for lost transport or repeated work refusals do not limit solve time.

The [work simulation](../spec/06-consensus.md#work-response-and-timestamp-skew)
uses the mean time for each solve. The table shows how long it took for block
intervals to stay in each range after the rate changed, rounded to minutes.

| Hash rate change | 5–20 minutes | 9–11 minutes (within 10% of target) |
|---|---:|---:|
| Tenfold drop | 238 | 334 |
| Tenfold rise | 62 | 237 |

A pending deadline reports the nearest obligation. If stopping returns
`busy`, check the reported deadline and live windows before trying again.
After restart or branch replacement, recheck branch, deadlines and
authority before resuming.

If a checked status or mining read returns `missing-data` with “Retry the
read,” retry after the transient gap clears. An ordinary `unverified` error
means the node could not verify the required data. The “Finality conflict.
Advancement is stopped pending explicit recovery.” hint means chain
advancement has stopped. Preserve the conflict evidence for explicit recovery
before resuming.

On these failed reads, a historical hint may show the last checked At and
warning for that operation. For mining reads, the payout must match the saved
read. A successful read for the operation replaces the previous observation.
The history is tied to the same live scoped grant and principal. A fresh grant,
including one issued on reattachment after expiration, starts with no
historical warning. Reusing an attached MCP session can retain the hint.
A new CLI invocation or a daemon restart starts with a fresh grant.

## Run a relay

A relay helps nodes behind NAT or a firewall reach each other. Run it on a
server with a public address. `nacre relay serve --data DIR [--port PORT]`
runs only the transport with a serving blind relay: no chain, no wallet, no
model and no scoring. It needs no other Nacre state and no approved data
root. On its first start it creates its key in `DIR/keys/swarm.key`, readable
only by its user, and keeps it across restarts. `DIR` must be a folder that
only this user can open (mode 0700); a missing folder is created. `--port`
fixes the UDP port, which you then open in the server's firewall; without it
the relay picks a free port. With `--json` it prints one JSON line with its
UDP port once it serves, and nothing else on stdout. The limits are the same
as for a node in mode 2, set in `DIR/relay.json`. The relay never reads, stores or logs the
connections it forwards.

Print the relay's public key with `nacre relay key --data DIR` and give it to
the nodes that should use it (`node relay-set`). The key is printed only by
this command. `nacre relay status --json --data DIR` shows whether it runs,
its key and UDP port, the open relayed `sessions`, the connected `clients` and
the forwarded `bytes`.

On Linux, run it as a plain systemd service under its own user, for example in
`/etc/systemd/system/nacre-relay.service` after `useradd --system
nacre-relay`:

```ini
[Unit]
Description=Nacre blind relay
After=network-online.target
Wants=network-online.target

[Service]
User=nacre-relay
ExecStart=/usr/local/bin/nacre relay serve --data /var/lib/nacre-relay --port 49737
StateDirectory=nacre-relay
StateDirectoryMode=0700
CacheDirectory=nacre-relay
Environment=HOME=/var/lib/nacre-relay
Environment=XDG_CACHE_HOME=/var/cache/nacre-relay
Restart=on-failure
RestartSec=10
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
```

Start it with `systemctl enable --now nacre-relay` and read its key with
`sudo -u nacre-relay nacre relay key --data /var/lib/nacre-relay`. The cache
directory holds the transport runtime that the executable unpacks.

## Run an archive next to your miner

A deployment needs three independently operated validating archives, each
retaining and checking every original input from genesis, and recovery without
the original producer before availability is claimed (spec 12, Publication and
custody, and spec 16, retention). `mining run` opens its data directory as kind
`full`. Reopening that directory with another command does not make it an
archive. On each miner host, run a separate archive node beside the miner with
its own home and `.nacre` configuration, its own approved data and import
directories, its own service and its own `limits.json`. On macOS and Linux, set
`HOME` to a private folder of the same account for every archive command and
its service. On Windows the configuration follows the account's profile, so
use a separate local user account.

Approve and provision the archive's empty data directory as for any node, then
start it with `nacre node start --data PATH --kind archive --check all`.
The archive starts syncing automatically and the saved job resumes after each
restart. The archive needs no wallet, payout or `mining.json`. Its CLI grant
names `archive/check` besides the status, peer, log, sync and stop
operations. A second writer on either data directory is refused with `busy`.
Each node has its own private socket, loopback port, transport identity and
sidecar store.

`node status` shows `kind` `archive`, `check` `all`, `sync` `genesis`, no
`checkpoint` and no `skipped` checks. `verified` is the height and block ID it
has checked through and equals `head` when it is current. The archive retains
every original from genesis and never prunes, so its data directory grows with
the chain. `resources.disk_used_bytes` is the used space of its volume. Each
`archive/check` replays the retained history from genesis into a scratch
directory under the service's temporary directory, which must be outside the
data directory. Block work is checked with the RandomX light cache of 268435456
bytes. The archive builds no mining dataset. Its `threads` and `memory_mib`
caps and the miner's apply separately, so size them together for the host. A
service that stays at its memory ceiling, or above its thread cap plus half a
core, for thirty seconds stops with status 3. `SKILL.md` has service
definitions for launchd, systemd and Task Scheduler with the same bounded
restart policy as the miner's.

After archive data loss, stop the archive if it still runs and keep the miner
and the other archives running. Create a new empty private data directory,
approve it again, since the old approval pinned the removed directory, and
provision it from the bundle with the trusted genesis ID. Start it with
`--kind archive --check all`. It rebuilds from its peers and checks every
block again from genesis. Wait until `verified` equals
the network tip, then issue a new durable `archive/check` grant for
the replacement data directory and update the sampler's handle.
