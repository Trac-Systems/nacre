# 06 Work chain and improvements

Status: v8 (conditional exam profile inactive)

One work solution makes one block. Every block settles a transaction list,
possibly empty. Each checked non-genesis block pays BlockPay.
Only an accepted regular improvement advances the improvement
reward schedule.
Neither training, an opening, coins nor a score bond are prerequisites for
extending the chain. Compare checked histories by accumulated work.
The network measurements below remain open on the running network.

Apply 00 and 10 for the conditional exam profile. Under policy 1
the following supplements replace fixed 1544-row, version and
panel rules even at zero scale. Within these supplements r alone
denotes evidence scale, distinct from r(X). R in row and proof
formulas denotes logical draw length, distinct from 07 reward R.
For the separate founding policy 2 use the version, settlement,
capacity and evidence rules marked below with [16](16-safety.md).
Policy 3, the 05 text founding base and the production founding, uses
every policy 2 rule here with 1008 logical rows and 1000 stored rows
in place of 1552 and 1544, and positions 1000+i in place of 1544+i.
In ordinary award and demand rules Some refers to improvement only.
Apply common opening, prefix and registration-root checks also to
repair. Earlier numerical examples retain their original profiles.

## Encoding and verification conventions

Use 00. Field order is wire order, including for tuples supplied to H.
`v` means 1:u16, `v2` means 2:u16 and `v6` means 6:u16. Use exactly the version shown.
Net is (network:u32, fork:u32). Hashes, account IDs and salts are raw
32-byte fields (Hash). Z denotes 32 zero bytes. For each ID hash the
complete object under its assigned tag. For a core take the exact prefix
indicated, including the version. Use the purposes and digests in 09.
A puzzle grants no account authority.

### Authority

```text
Authority        = bytes<AuthorityBytes>
Key              = bytes<KeyBytes>
Sig              = bytes<SigBytes>
```

Authority contains exactly one canonical 08 AuthorityContent. Use 08's
Signer, AuthRule and Proof grammar. Key and Sig contain one tagged
08 hybrid PublicKey and matching hybrid Witness respectively (09).
No trailing bytes. Require initial exactly for an absent account or one
with auth=None and verify the 08 account ID. Otherwise use installed auth.
An absent account has zero funds. Training and score proofs do not install
auth, issue a session or advance a nonce. Protocol credit never installs auth.
Master may sign commitments and reveals. A Session needs bit 48 or 49
respectively and must pass 08 epoch, scope, expiry and allowance checks.
Only Master sponsors training. Only a separate 08 §6.7 mining key
can attest a positive score bond. Recovery and contract authorities
cannot sign these messages. Enforce 08 depth, witness and joint size
checks at creation, including first use, rotation and recovery.

For work-only attempts a human CLI may authorize Signer 3
TrainingDelegate(delegate:Key, grant:Sig). Require a Single(Hybrid)
author without stored auth, its matching initial rule, payer=author,
no sponsor and zero fee. Verify the primary grant under `training-delegate`
on the 09 digest of (v6, Net, anchor:Hash, start:u64, trial:u64,
author:Hash, delegate:Key). Use identical initial and delegation bytes in
commitment and opening, each with a one-element proof by that delegate
for `commit-sign` or `reveal-sign`. If either uses this mode both must.
The grant cannot redirect rewards, post collateral, authorize a Tx or
cover any other trial. Before an on-chain session exists, agents may only
use these nonspending grants or relay signed actions. Keep Master keys private.

### Arithmetic and ordering

Use checked u128 for nonnegative arithmetic after widening, including
sums, products, shifts, counts and work. Unsigned division rounds down.
Check before narrowing. Heights, trial numbers and timestamps are u64.
Item count is u64. Transaction count stays u32. Use the wider scratch
specified below for limit comparisons. Reject overflow, underflow, illegal encodings,
unrepresentable results, duplicates where forbidden and failed checks.
Use `clamp(x,a,b) = min(b,max(a,x))` only where specified. Compare
numbers numerically and IDs by unsigned lexicographic bytes. Use 00
ordered list roots. Preserve sequences.

## Genesis

```text
Genesis = v, Net, time_ms:u64, zero_model:Hash, initial_state:Hash,
          rules:Hash, parameters:Hash, reward_table:Hash, pool:Hash,
          guards:Hash, tokenizer:Hash
```

The network definition pins the 274 Genesis bytes, including the initial
median-time origin. Its ID is `H("genesis", NBE(Genesis))`. Require fork 0,
the 01–02 zero manifest for this network profile, and the derived State
below. Resolve rules to 10's `H("rules", NBE(RuleSet))` with predecessor Z
and no bridge at genesis. Check the versioned format catalog and all
referenced preimages including the 01 tokenizer, 03 scorer, 05 Pool
(policy = Pool.policy, guards = Pool.suites), parameter table and immutable
07 RewardTable 2 and the work definition below. Every repeated ID must match its RuleSet field.
Require Manifest 2 profile 0 on mainnet, minimum 549913472.
Use Manifest 1 profile 1 with actual tiny dimensions for disposable
traces. Both require Config.tokenizer = Pool.tokenizer = 0, the 01
tokenizer with vocabulary 154880.
Initialize height, chainwork, gain, improvements, supply, epoch_supply,
tail, balances and locks to zero. Set minimum to 04's genesis size,
base_rate to 07.BaseInitial and last_target to InitialTarget. Genesis
has no producer or reward. Use its time_ms and ID at height 0.

## Blocks

```text
BlockHeader = v6, Net, genesis:Hash, height:u64, parent:Hash, time_ms:u64, work:u64,
              producer:Hash, rules:Hash, parameters:Hash, pool:Hash, guards:Hash,
              model:Hash, state:Hash, tx_count:u32, tx_root:Hash, witness_root:Hash,
              receipt_root:Hash, item_count:u64, item_root:Hash, gain:u64,
              last_target:u64, improvements:u64, body_id:Hash,
              package_bytes:u64, part_root:Hash, bond:u128,
              score_auth:option<MiningProof>, nonce:u128
MiningProof = grant:Hash, signature:Witness
BlockBody   = v6, registrations:list<Commitment>, transactions:list<SignedTx,65536>,
              transition:option<Hash>, improvement:option<Improvement>,
              items:list<ItemResult>
Improvement = anchor:Hash, start:u64, trial:u64, draw_height:u64, draw_block:Hash,
              seed:Hash, view:Hash, draw:Hash, delay:DelayProof,
              registration_root:Hash, edits:list<Accepted>
Accepted    = opening:Reveal, quality:i64, credit:u64, gain:u64, after:Hash
State       = v2, ledger:Hash, minimum:u128, supply:u128, epoch_supply:u128,
              tail:u8, base_rate:u128, upgrade:Hash
```

Check `body_id = H("block-body", BlockBody)`. The block ID is
`H("block-header", BlockHeader)` including score_auth and nonce. Require
this network's genesis ID, the immediate parent P's ID, h=P.height+1,
the selected 10 Net, active RuleSet and parameter IDs, base Pool ID and
its Suites ID. Producer is the account for BlockPay, the producer cut
and all tips. This exact payout address is covered by work, including
on keyless templates. It may lack installed auth at zero bond. Check all derived fields
and enclosing bounds. Body order commits
every registration, SignedTx, transition reference, opening and result.
Payloads travel by ID. Reject trailing bytes.

In the original block format None for improvement means no regular edits, seed, delay or panel.
Set gain=0 and copy P.improvements and P.last_target. Carry the model
and minimum except on a successful migration. Some requires 1..slots
accepted openings, positive total gain meeting demand, last_target equal
to that demand and improvements=P.improvements+1. A transition and an
improvement cannot coexist. Let n count accepted edits and m be 1 for
an executed migration comparison (even on measured failure), 0 otherwise.

Check tx_count against the list count before reading transactions.
Before allocating rows require `item_count = len(items) = 1544 × (m+n)`
under policy 0 or use the applicable policy count below.
At that step also check PayloadBudget and
`package_bytes = len(BlockBody) + sum(opening.length)` counting every
occurrence, without waiting for detached bytes.
Use numeric comparison then position order under 05. Comparison 0 is
migration alone, 1..n are regular edits. Bind item_root to the ordered
raw 32-byte exam-result IDs. Each pair takes 54856..70984 bytes under
05 Committed item results, including the two histories per guard. At n=4
there are 6176 rows (at most 283938 bytes including count). At n=32
there are 49408 (at most 2271491 bytes). Apply 00 empty roots.
No rows requires bond=0, score_auth=None and a 591-byte header.
An empty body is `06 00 00 00 00 00 00`. Such a block charges 598 bytes.

Form the availability stream by concatenating the exact BlockBody
and then the exact NBE EditPayload bytes for each Accepted in order,
including repetitions. Require package_bytes equal to its positive
total length. Split independently of transport boundaries from offset
zero into 1048576-byte parts, last possibly short.
Require part_root equal to the 00 ordered root with
**raw part content** as each item. Count = ceil(package_bytes/1048576).
Even the empty body above has one part. Require both the root and all
individual owner IDs, order and lengths. No circular header reference.
11 carries proofs. Other dependencies including any sibling package,
migration and historical draws require their own availability checks.
Lists of registrations, edits and rows and the entire body stream
under the derived bounds in Charges, overriding ListLimit and ObjectLimit.

**Policy 2.** Use 8:u16 for header, body, training records, hiding,
registration order, delegation, signature and work preimages. Keep
the header fields, the 574 bytes through bond followed by the raw
grant ID for score-attest, and the complete header for work. Use
the following body in field order, with Page embedded without a version.

```text
BlockBody = 8:u16, registrations:list<Commitment>, transactions:list<SignedTx,65536>,
            transition:option<Hash>, improvement:option<Improvement>,
            repair:option<Improvement>, items:list<ItemResult>, coverage:option<Page>
Page      = model:Hash, from:u64, manifest_bytes:u64, chunk_count:u64, chunk_bytes:u64
```

Allow at most one of transition, improvement and repair. Only a
scheduled block has transition and then neither registrations nor
coverage. Ordinary blocks may carry coverage with or without edits.
The empty body is `08 00 00 00 00 00 00 00 00`. Count a standalone
repair as n=1. Before allocation require item_count=len(items)=
R×(m+n) in u64 with R=1552 under policy 2 and R=1008 under policy 3, including migration comparison 0 even on measured
failure. Use ordered 05 result IDs of version 4. With no comparison
require an empty list and root, zero bond and absent score_auth.
Append the coverage supplement below after all ordered edit payloads,
counting repeated payloads. Add manifest_bytes+chunk_bytes to
package_bytes and commit the complete stream under the same part rule.

### Policy 1 blocks and proofs

On successful enablement start with that transition block. Use
7:u16 in place of v6 throughout block and training records, hiding,
delegation, registration order, mining and signature preimages.
Use Tx and SignedTx 2. Keep field order, widths, header lengths and
the 574-byte prefix through bond. The work input now starts `07 00`.
Even on activation apply P's work function to the selected header
bytes. The empty body is `07 00 00 00 00 00 00`. Recompute every ID, key
binding, stamp, signature and work result. Use TxProof and
ReceiptProof 3 and Ancestry 7 under 12. State remains 2.

Use the 05 wide ItemResult grammar. Derive R=1544+N_total from
the landing anchor's Plan and registry by 05. Use R=1544 for
an executed migration, no regular draw. Before allocation require
`item_count=len(items)=R × (m+n)`, checked to u64, zero on no
comparisons. Verify each comparison's positions 0..R−1 exactly
once in order, kinds, original ordinals, both endpoints and the
root of the ordered raw exam-result IDs. Check minimal list counts,
exact history lengths and total byte bounds below while streaming.
Use the same availability stream, package length and part tree.
Plan belongs in Draw and reaches the block through draw IDs.

Take R and m+n from the checked landing context, never from header
fields. R is the frozen Plan's rows per comparison, 1544 under policy
0, for an executed migration and on a block without a landing. Check
`item_count = R × (m+n)` in u128 and within u64 in score shape,
signing, verification and settlement. A score attestation binds the R
under which it was verified. Reject settlement under another R.
Version 7 settles exactly under terms with OutcomeEnabled=1, and the
block and score-attest core versions follow those terms. Version 6
settlement and score checks reject active terms. Decode each signed
opening, and order registrations, under the training version frozen
with its trial on A: 7 exactly when that start holds policy 1 terms,
never the live version of the parent. Require that leading u16. On a
checked branch both agree, since an executed transition cancels the
trial.

### Direct proofs and state

Require tx_count=len(transactions)=number of replayed receipts ≤ BlockTx.
Use these 00 leaves in execution order, including any 08 filing at index 0.

| Root | Item before leaf hashing |
|---|---|
| tx_root | raw 08 Tx ID |
| witness_root | raw `H("tx-witness", WitnessBundle)` using the exact SignedTx proofs |
| receipt_root | full NBE Receipt including status and events |

Derive receipts by replay. Do not copy receipts into the body. Under 12 use
`TxProof = v2, block_id:Hash, tx:SignedTx, tx_path:ListProof, witness_path:ListProof`
and `ReceiptProof = v2, inclusion:TxProof, receipt:Receipt, receipt_path:ListProof`.
Check Net, block ID, receipt.tx_id, all roots, common zero-based index
and count against the checked header. Prove balances separately.
Use v2 BalanceProof and v6 Ancestry with the same field order and the
new State and BlockHeader. SnapshotIndex with this State also uses v2.

For policy 2 use Tx and SignedTx 3, WitnessBundle 1, Receipt 2,
TxProof and ReceiptProof 4 including the nested TxProof, Ancestry 8,
State, BalanceProof and SnapshotIndex 2. Include failed transactions.
Commit Receipt.safety as the final option, present only for completed
action 59 with status 0 and value 0 negative, 1 first win, 2 additional
association or 3 duplicate. Actions 58 and 59 emit no receipt events.
Preserve the same common index and direct roots. Include class E
spaces 27..39 and space 21 events 5..7 under [16 Money](16-safety.md#money).

Check model against the resulting 02 manifest. Header.state and
Genesis.initial_state are `H("state", State)` over 131 bytes. Ledger
is the final 08 root. Minimum is the historical low under 04. Use 07
supply, epoch opening, tail flag (0 or 1) and next base rate. Upgrade
is `H("upgrade-state", UpgradeState)` with active rules and proposals
in bit order. At genesis use ledger Z and UpgradeState(v, Genesis.rules,
empty list). No current block ID enters its own state, receipts or keys.

### Ledger index

Use 08 §2.1 for all keys, values and deposits. The following is an index
of spaces 17..26. Always reserve 19 and 40..63. Reserve 27..39 only
outside policy 2. Under policy 2 those spaces hold the class E holdings
and facts of [16 Money](16-safety.md#holdings-and-indices). Hash keys as `H("state-key", NBE(space:u8,id))`.
Amounts are u128, heights u64, IDs raw hashes unless typed otherwise.

| Space | Typed id | Committed fact or holding |
|---|---|---|
| 17 | unlock:u64, account:Hash | BlockPay, cut, tips, reporter awards and author awards outside policy 2 after coalescing, or locked return |
| 18 | schedule_id:Hash | schedule and payments |
| 20 | dispute_id:Hash | verdict, reporter and disposition |
| 21 | due:u64, subject_space:u8, subject_key:Hash | scheduled event, amount and recipient, keyed by full subject state key |
| 22 | commit:Hash | height, zero-based accepted position, author, G and optional bounty |
| 23 | height:u64 | block gain and model hash |
| 24 | bounty_id:Hash | settled result, payouts and refund |
| 25 | contract:Hash | contract instance (disabled under 08 §9) |
| 26 | account:Hash | 08 §6.7 mining grant, free and locked principal |

Use the full signed commitment ID for 22. Post 22 once per accepted edit,
23 at every h from 1, including zero gain, and 24 at bounty settlement.
Keep 22–24 permanent. Resolve genesis facts from Genesis. In 21 use event
0 for 17, 1 for return within 26, 2 for 20 expiry at filing+17, 3 for proposal
refund and 4 for proposal burn. Under policy 2 also use events 5..7
for author lots, pledges and reporter reservations under
[16 vesting and due events](16-safety.md#vesting-and-due-events).
Ordinary producer credits remain in 17. Founding author lots belong in
27 and never in 17. Keep principal on its subject through
posting. Neither the index nor historical facts duplicate holdings.

For balances use the 08 §2 LedgerProof with key, optional encoded
value and embedded StateProof. Only the envelope has v. StateProof
carries siblings then a terminal with no value bytes.
Verify under ledger, key byte 0 MSB first with zero left, siblings root
down, checking canonical singleton compression and membership or absence.
Require the exact requested key and full 08 verification including
prefix, terminal and length checks.
Authenticate the complete State preimage against the chosen header
under the 12 trust model before trusting the proof.

## Work and time

### Work definition

Use the RandomX v2 algorithm from tevador/RandomX (BSD-3-Clause, the
RandomX family used by Monero), with the fixed changes below. The reference source is
`https://github.com/tevador/RandomX.git`. These fields in the raw 06
definition are mandatory for a freeze.

| Field | Value |
|---|---|
| RandomXRelease | v2.0.1 |
| RandomXCommit | aaafe71322df6602c21a5c72937ac284724ae561 |

The pin is v2.0.1 (published 2026-05-10; lightweight tag resolving to
the commit above). Recheck at freeze whether a later v2 release fixes an
issue that affects Nacre and repin only through this table. Require a clean source tree at that commit, verify the tag resolves
to it and retain the source and license with the build inputs. Require the
v2 algorithm and reference settings below at that revision,
except for the two explicit overrides to salt and iteration count.
Reject an absent, moving, inconsistent or unsupported pin for a frozen
network. Commit these bytes through 10's file 06 definition. A binary
version, pool setting or host CPU cannot select rules.
Only a 10 Rules upgrade can change the function or pin.

| Compile-time setting | Fixed value | Reason and risk |
|---|---:|---|
| RANDOMX_ARGON_SALT | `NacreRX1` | Separate cache and dataset from stock RandomX. Adapted miners can regenerate both. |
| RANDOMX_ARGON_MEMORY / RANDOMX_ARGON_ITERATIONS / RANDOMX_ARGON_LANES | 262144 KiB / 3 / 1 | Keep reference initialization costs. Key changes can stall cache builders. |
| RANDOMX_DATASET_BASE_SIZE / RANDOMX_DATASET_EXTRA_SIZE | 2147483648 / 33554368 bytes | Keep memory pressure and item addressing. Full search needs resident memory. |
| RANDOMX_SCRATCHPAD_L1 / RANDOMX_SCRATCHPAD_L2 / RANDOMX_SCRATCHPAD_L3 | 16384 / 262144 / 2097152 bytes | Keep reference cache geometry. Small shared caches can limit concurrency. |
| RANDOMX_PROGRAM_SIZE_V2 / RANDOMX_PROGRAM_COUNT | 384 instructions / 8 programs | Keep the v2 generator and chain (v1 used 256; v2 also changes CFROUND, the group E/F register mix and dataset prefetch). Dedicated v1 hardware does not compute v2. Optimized engines still benefit. |
| RANDOMX_PROGRAM_ITERATIONS | 2304 per program | Replace 2048 to require a different execution schedule. More memory accesses can slow light checks and favor faster memory. |

Salt bytes are hex `4e 61 63 72 65 52 58 31`, exactly eight bytes,
no terminator. Keep every other constant and operation of the pin,
including Argon2d, dataset generation, instruction frequencies and
floating-point semantics. The reference is single-input
`randomx_calculate_hash`. Allocate the cache with `RANDOMX_FLAG_DEFAULT`
(0), run `randomx_init_cache(cache, key, 32)` and create the light
interpreter VM with `RANDOMX_FLAG_V2` (128), the cache and no dataset.
Every VM, light or full, MUST set `RANDOMX_FLAG_V2`; a VM without it
computes v1 and gives no verdict. Start each
hash with the reference rounding mode reset. Reproduce its binary64
operations, VM rounding changes, subnormal handling and integer wraps.
Isolate and restore the host floating-point environment. No fast math.
Use the same cache for full mode, initialize all dataset items, then use
`RANDOMX_FLAG_FULL_MEM` (4) together with `RANDOMX_FLAG_V2` (128) with that dataset. The only optional flag
bits, with prefix `RANDOMX_FLAG_`, are LARGE_PAGES (1), HARD_AES (2),
JIT (8), SECURE (16), ARGON2_SSSE3 (32) and ARGON2_AVX2 (64). Use only
combinations supported by the pin and only with bit-identical output.
`RANDOMX_FLAG_V2` is mandatory; no other variant flag or semantic switch.
Cross-check light, full, interpreter and accelerated outputs on all
supported CPUs, including repeated calls in different orders. A local
allocation or engine failure gives no verdict.

### Key and input

For h ≥ 1 on this candidate's parent branch use fixed epoch length 2048
blocks and preparation lag 64 blocks. Calculate in widened integers.

```text
e = (h - 1) div 2048
boundary = 2048 * e
k = 0 if e == 0 else boundary - 64
key = Genesis.id if k == 0 else ancestor(P,k).id
X = NBE(BlockHeader)
randomx_calculate_hash(VM(key), X, len(X), Y)
```

Supply the 32 raw ID bytes in output order as the entire cache key.
Y is the 32-byte output buffer. VM(key) uses the definition active on P.
Heights 1..2048 use genesis. Heights 2049..4096 use ID 1984, then
4097..6144 use ID 4032. Prepare after checking k while the last 64
blocks under the old key are built. No genesis puzzle. Keep the epoch
origin through trials, model changes, delays and rule transitions.
On reorganization rederive k and its ID on the replacement branch,
including for any prepared next key. Drop stale templates and bindings.
Reuse a cache or dataset only for identical work definition and key.
Recheck every new header. A missing ancestor is pending. Apply the same
rule to a mined sibling in a filing. For example, at 2049 branches
that agree through 1984 use the same key even if their parents differ.
Different IDs at 1984 require separate keys. A fork contradicting a
pinned checkpoint still invokes Finality and recovery.

X starts at the two version bytes (`06 00`, `07 00` or `08 00`
under policies 0, 1 or 2 respectively) and ends after the 16 LE
nonce bytes. Include every intervening field exactly once. At zero
bond encode None as 00, length 591. At positive bond encode 01,
the 32-byte grant ID and exactly one 3374-byte tag 0 Hybrid Witness
under 08. Length 3997. No Authority wrapper, outer length, prehash,
result field or suffix.

The block ID remains the 00 hash of X for links, ties, draws and keys.
Only Y tests work. Computing Y requires neither weights nor a scorer.
Commitment stamps and draw delays retain their separate 00 definitions.

### Difficulty and verification

At height i let t[i] be the header timestamp, with t[0] from Genesis.
For med(i) sort the last min(i+1,Median) timestamps through i,
including genesis in range. Take zero-based index count div 2.
For every child h of p=h−1 use the checked parent branch alone to
set W. The child's timestamp first enters the calculation for its
own child. Forks, filings, key changes and 10 transitions use the
same calculation on their respective histories, without a reset.

Put T=BlockMillis. To compare three timestamps at height i, advance
each older one by T per missing height. Limit the newest to half an
interval on either side of their middle value. This lets one slow
block move work immediately and two confirm a longer delay. Use the
following filtered time only for the adjustment. Check header time
against the original median of **raw** timestamps.

```text
F(0) = t[0]
F(i) for i >= 1:
    b = t[i-1] + T
    c = b if i == 1 else t[i-2] + 2*T
    m = middle(t[i], b, c)
    return clamp(t[i], m - T div 2, m + T div 2)

near(a,b) = (a + b div 2) div b
S = 2^56
D = 2^17 * WorkMemory * T
```

Here middle sorts three values and takes index 1. Use checked i128
for time differences, signed clamps, x and D±x. Widen **before**
adding offsets or subtracting. A filtered time may exceed u64. Use
checked u128 for positive factors, work and products. In this rule
near takes a nonnegative dividend and positive divisor and rounds
ties up. Round at each indicated operation, including every square.

```text
require med(p) < time_ms <= med(p) + BlockDrift
if p == 0:
    W = InitialWork
else:
    require WorkMin <= W[p] <= WorkMax
    s = clamp(F(p) - F(p-1), -BlockDrift, BlockDrift)
    x = T - s
    f = near(S * (D + x), D - x)
    repeat 16 times:
        f = near(f * f, S)
    v = near(W[p] * f, S)
    if v == W[p] and 2 * W[p] * abs(x) > max(s,0):
        v = W[p] + 1 if x > 0 else W[p] - 1
    W = clamp(v, WorkMin, WorkMax)
require header.work == W
require u64_le(Y[0..8]) < (2^64 div W)
chainwork[h] = chainwork[p] + W
```

Recompute starting at height 2, even for an empty block. If rounding
would leave work unchanged, take one step when the rate inferred
from a positive s puts target work W[p]*T/s more than half a unit
away. Equality holds work steady. A nonpositive s always calls for
an increase. This avoids getting stuck at small work. Use the integer
comparison above even at s=0. Apply the bounds before narrowing.
At the fixed settings −13800000 ≤ x ≤ 15000000 and D=865075200000.
Both D±x are positive. The factor increases with x and every rounded
iterate lies between 0 and 10S (check the two endpoints). Thus even
the largest square is below 2^119 and the work product below 2^123.
There is no fractional state to store. If required history is missing,
the check is pending. Never pad a page boundary as genesis.

Read only bytes 0 through 7 of the 32-byte Y as LE u64. Widen before
comparing. Compute the threshold in u128. Equality fails. W=1 accepts every
output. For W=6000000 the largest passing word is 3074457345617.
Check linkage, domain, median and expected W before running the
VM. Credit W in the branch index only after full block validation.
Only these work rules use timestamps. No local clock check.
Every other period, including trials, maturity, finality, delivery
windows and voting, counts blocks.

A search worker normally uses the full 2181038016-byte dataset (about
2 GiB). A validator, producer or auditor can instead use the 256 MiB
cache and derive items on demand at greater CPU cost. Either mode is
valid for any role. Allow 2 MiB scratchpad per VM, cache and build
space, and overlap on key changes. Producers still validate P and
reproduce every proposed row. All validating nodes check every puzzle,
even when sampling scores. From genesis a single branch of n blocks
under the launch definition requires n VM calls and ceil(n/2048)
cache builds with retention, plus optional dataset builds. Count a
fresh build on a change of work definition even within an epoch.
Competing branches, replacements and filings can add both costs.
A light client skipping work trusts its chosen checked checkpoint or
serving validator for fork choice and validation under 12. Light
RandomX is full puzzle verification.

### Work test vectors

Use the 06 defaults and t[0]=0. For a first block at 300000 ms,
W[1]=6000000, b=c=600000 and F(1)=300000. For its child x=300000.
The first division gives 72057644015746530, the sixteenth square
after rounding gives 75408519692552727 and W[2]=6279021.
Chainwork through height 2 is 12279021. Reject either adjacent W
even with a passing puzzle. At p=1 the legal child time range is
300001..14700000 inclusive. Both endpoints require that same W.

For each row start again and set t[i]=i times the spacing in ms.

| Spacing | F(1), F(2) | W[2], W[3], W[4] | Chainwork through 4 |
|---:|---|---|---:|
| 300000 | 300000, 600000 | 6279021, 6571017, 6876592 | 25726630 |
| 600000 | 600000, 1200000 | 6000000, 6000000, 6000000 | 24000000 |
| 1200000 | 900000, 2100000 | 5733378, 5235152, 4780221 | 21748751 |

With the tiny overrides, eight blocks at 300000 have W=8 through 15
and sum 92. Nine at 1200000 have W=8,7,6,5,4,3,2,1,1 and sum 37.
Given eligible branches from the same genesis, choose the shorter.
Undo to genesis and reproduce each sum independently.

For a reversal take t[i]=i*T through 10, then 17T,18T,13T,14T.
All four pass the raw median check. At 11..14 the filtered times are
6900000,10800000,11100000,8400000. W[12..15] is
5733378,3477470,3639184,6000000. For the last update s=−2700000.
Repeat with only the required authenticated tail at the page start.

These are arithmetic tests with supplied s, independent of reachability.
The first and last exercise the signed clamp endpoints. Also pass
differences one ms outside and require the respective endpoint result.

| s (ms) | Final f | Child W for parent 6000000 |
|---:|---:|---:|
| −14400000 | 699379133552540783 | 58235011 |
| 0 | 78915274901199434 | 6571017 |
| 599999 | 72057604955767588 | 6000001 |
| 600000 | 72057594037927936 | 6000000 |
| 600001 | 72057583120089892 | 5999999 |
| 14400000 | 8904498739349408 | 741448 |

At s=300000 a parent at WorkMax stays there and a tiny parent at 1
rises to 2. For tiny W[p]=8, s=640000 leaves 8 (exactly half a unit)
and s=640001 gives 7. At s=900000 a parent at WorkMin stays there. With
WorkMax=2^63 and W[p]=2^63, s=14400000 gives 1139775838636724224.
For t[0]=2^64−2 and t[1]=2^64−1 the timestamp is valid and
F(1)=t[0]+300000. No u64 child time exceeds med(1).

### Work response and timestamp skew

The following analysis explains the settings. Only the integer steps
above determine validity. Write H=WorkMemory*T=6600000 ms. The factor
approximates exp(x/H) by raising (D+x)/(D−x) to 65536. A short time
constant lets work follow departures. With s=T the result is
exactly f=S, so there is no rounding drift. Near the target with
regular arrivals the filter passes the current time. For
mean spacing r times T, the continuous approximation to the next
ratio is r exp((1−r)/11). Its slope at 1 is 10/11, giving a
non-oscillating return. Integer rounding can leave a small steady error.

For a reproducible integer simulation begin with 20 blocks at T,
W=6000000 and elapsed clock equal to the last timestamp. For each of
1000 further blocks at R hashes/s, advance that clock by
`near(1000 * 2^64, R * (2^64 div W))` ms. This uses the exact success
threshold. Set the timestamp to the clock plus any skew, clamped to
[med(p)+1,med(p)+BlockDrift]. Keep elapsed time independent of the
clamp. Recompute W after every block. Each recovery column gives the
first interval that stays in band through the run, its start time
since the rate change and its duration, all times in ms.

| R | First three intervals | 300000..1200000 (index, start, duration) | 540000..660000 (index, start, duration) | Steady interval, W |
|---:|---|---|---|---|
| 10000 | 600000, 600000, 600000 | 1, 0, 600000 | 1, 0, 600000 | 600000, 6000000 |
| 1000 | 6000000, 5733378, 2529757 | 4, 14263135, 1168120 | 9, 20051827, 614858 | 600000, 600000 |
| 100000 | 60000, 62790, 68144 | 25, 3691662, 303422 | 49, 14242618, 544577 | 600000, 59999952 |
| 1600 | 3750000, 3583361, 2223380 | 5, 10971564, 1106318 | 21, 23507997, 655813 | 600000, 960000 |

The tenfold drop returns to the factor-two band in 238 minutes
and to 10% in 334 minutes, rounded to minutes. The rise takes 62
and 237 minutes respectively. At 1000/s the third timestamp is limited
to 12600000 ms past the change, even though 14263135 ms have elapsed.
The duration reaches
593704 ms at interval 10 and then rises monotonically to its steady
value at 88. At 100000/s the steady value holds from 171. At 1600/s
starting with 960000 instead gives 600000 ms from the first block.
These are mean-spacing paths. Random solves can take arbitrarily long.
The first solve after a departure still costs the old W. No change
occurs without a block, and rates outside the work bounds need not
give the target spacing.

**Skew bound.** A producer cannot change its own W by dating the block.
After target spacing, the two advanced prior times agree. Any legal
stamp can then move F by at most T/2 from schedule. Even the latest
stamp leaves the next W at least
`W[p] * 68855573345056758 / S − 1/2` before an upper clamp.
At the default work bounds this raises the next success probability
per hash by less than 4.8% relative to staying on time. Divide the
reciprocal of `68855573345056758 / S − 1/2048` by `1 − 2^−16` to
cover both rounding and threshold truncation. All producers face
that same threshold. With independent uniform trials and a fixed
fraction of attempts on one published parent, the fraction of wins
in expectation stays that fraction.

Two skewed blocks together can move work further. With irregular
arrivals the advanced prior times can also disagree. For any fixed
prior history their separation plus T bounds the range of F(p)
over **all** choices of t[p]. The signed differences preserve the
correction when clocks return to normal. Indeed med(i−1) ≤ med(i)
≤ t[i] for i≥1, so adjacent raw times differ by at most BlockDrift
in either direction. The filter is monotone in each input and adding
a common offset adds it to the result. Hence filtered steps satisfy
the same bound (extend the start at spacing T for this argument).
Over n=b−a updates, the x values sum to n*T−(F(b)−F(a)). A changed
interior stamp leaves this sum unchanged once it leaves both endpoints.

More precisely, without work saturation and with every W at least
1024, the absolute value of
`ln(W[b+1]/W[a+1]) − (n*T−F(b)+F(a))/H` is at most
`n * (10^−8 + 1/(M−1))`, where M is the least resulting W.
For z=x/D, |z| < 1/57000. After the linear term in
ln((1+z)/(1−z)), the tail is bounded by
`2*|z|^3/(3*(1−z^2))`. Scaling by 65536 and including fixed-point
rounding gives less than 10^−8 per update (each rounded factor
exceeds S/9 and the sum of rounding weights is 131071). Rounding
and the one-unit correction together err by less than one work unit,
at most 1/(M−1) in log units. Thus with matching work and clock endpoints even
clustered skew contributes no cumulative schedule error beyond these
rounding terms. A minority share alone gives no bound on run length,
withholding or the accuracy of the chain's clock against real time.

Repeat the 10000/s simulation for 1440 blocks. Skew the first of
each five or the first two of each ten by the indicated amount
before applying the legal range. At −1 hour the first proposed
timestamp equals the median and must be raised by one ms.

| Stamp pattern (20% of blocks) | Shortest ms | Longest ms | Mean ms, nearest |
|---|---:|---:|---:|
| One in five, +1 hour | 573338 | 606351 | 599964 |
| One in five, −1 hour | 593481 | 627902 | 600038 |
| Two in ten, +1 hour | 349155 | 682172 | 599678 |
| Two in ten, −1 hour | 503961 | 1030868 | 600470 |

As a variability check, use 10080 intervals at 10000/s. Start u=24301.
For each interval count draws k through the first u < 2^24, updating
`u = (1664525*u + 1013904223) mod 2^32` before each test and
carrying u across intervals. Multiply the elapsed-time numerator by
k and denominator by 256 before rounding. This approximates random
arrivals in integer ticks. The mean is 599764 ms and the 70 successive
144-block means span 575378..630798 ms. Reusing the sequence with
one in five stamps skewed +1 hour or −1 hour gives overall means
599752 and 599771 ms respectively. These samples illustrate variability
and do not bound individual solves.

## Trials

Start a separate trial at **each** non-transition height a. At its
opening A is the checked ancestor at a−1. Let r(X) be the latest
improvement or scheduled activation height through X, default 0.
Freeze registration terms on A.

```
j = (A.height - r(A)) div TrialBlocks
c = a + RegisterBlocks - 1
s = c + 1 + ExamDelay
f = s + K + 1
b = a + TrialBlocks - 1
```

A.id, a and j together identify the trial on this Net. A fixes the
base versions (A.height even for new addresses), rules, Pool, enrollment
capacity and fee class. P at h fixes live values, minimum, demand,
obligations and funds. The first schedule and the next are

| Event | First | Next |
|---|---:|---:|
| Registration a..c | 1–2 | 2–3 |
| Open assigned seals c+1..s−1 | 3–4 | 4–5 |
| Draw input s | 5 | 6 |
| K checked descendants | 6–7 | 7–8 |
| Earliest publication after checking s+K and delay | before 8 | before 9 |
| Sole landing b | 18 | 19 |

For each ordinary h only the trial with b=h may land. Derive a by
subtraction after checking h≥TrialBlocks. Require a later than the
last scheduled transition and f≤h. Otherwise require None. No choice
among ready seeds. A producer may omit the entire batch. Expire this
trial after b whether successful or empty. No later retry with this
commitment. A success leaves all other starts intact, subject to the
04 stale rules and any signed expected parent below. If a scheduled
activation intervenes, cancel all
outstanding trials, even on failure. Start anew on its child. Check
height headroom for every assigned deadline at trial opening. Require
b+07.Maturity to fit u64 even without seals. For policy 2 also
require b+28315 to fit. Under the original defaults the last possible a is
2^64−1−17−100 = 18446744073709551498.
Never advance time or reuse an observation because an exam is delayed.

On a branch with no switch the first H blocks can therefore carry at
most max(0,H−17) successes at defaults. In steady state up to 144
per nominal day can land, one per work block. Committing on two
successive anchors does not guarantee two fresh gradients. For example
an ordinary write at 18 touching a trial-2 destination prevents strict
landing at 19, even on equal bits. With prior rebase permission and no
structural change, reapply to P=18 and rescore on the seed from 6.
Strict global growth at 118 on A=100 needs a quiet 101..117.
04's signed neutral mode tolerates disjoint live writes there. Any
structural win at 18 forces the next usable anchor to be at least
18 and its landing at least 36. Rebuild all affected trials on reorg.

Groups may exchange any number of provisional results before registering
one net 04 edit. They may also build on a provisional result of the
preceding start. At defaults a result first seen at landing 18 can
anchor a fresh start at 19 for 36. Predicting that result instead lets
start 2 commit to it by 3 for 19. A new success can follow at every
height while predictions and all other checks hold. Neither handoffs
nor the length of a run of successes enter consensus.

### Policy 1 trial terms

Freeze checked levels, scale, generator versions and weights on A
with the Pool, rule version, fees and four capacity terms. Derive
the Plan from them and verify bounds before registration. No
future seed or outcome in Commitment. Use the same c, assigned
openings, s, checked burial, delay and sole b. At release bind the
05 Draw including Plan, seed and View. Preserve the signed expected
model condition at accepted position zero, registration order,
burns, conflict, staleness and rebase checks. Recompute on the
actual P and every selected prefix. Omission changes all subsequent
baselines. Never substitute a cheaper panel, new generator, smaller
quota, different parent prediction or another landing. A cut or
grant loss can cost a trial its only chance. Empty landings do
no regular scoring and provide no outcome observation. Scheduled
transitions cancel all old attempts even on failure.

Open every ordinary version 7 start a=P.height+1 on its parent P from
the checked outcome clock's registry and Plan through P.height, k(P),
r(P) and the last transition. Freeze one immutable value per live
start: Net, A.id, a, j, the heights c, s, s+K, f and b, the effective
rules ID, the raw Pool ID as base of every View of this start, the
registry with generator versions, classes and enabled flags, the
Plan, k(A) and A's enrollment, fee class and stamp terms. Every branch
shares that value. An update at X, even at X=a, reaches only starts
anchored at or after X. A frozen context, calendar or capacity that
differs from the branch's opening is invalid. An active parent whose
outcome clock has no checked Plan is pending. Never derive a Plan from
the registry alone.

Check a release in this order: claimed context and draw height s,
burial through s+K, the checked block at s, the View (this start,
frozen base, claimed ID), the complete delay proof under A's Segments
and Steps, the seed, then the exam-items ID of the derived Draw 2. Run
no delay work before these binding checks. Before s+K is checked the
release is pending. An idle landing at b derives no View, seed, draw
or job and carries no rows. A listed improvement has 1..slots distinct
registrations under the exact registration root. Each version 7
Reveal binds the derived Draw 2 ID, never the policy 0 Draw ID of the
same selections.

### Delay

```text
DelayProof = v, ends:list<Hash>
x[0]       = H("draw-input", NBE(v, Net, s:u64, block_id_at_s:Hash))
x[t+1]     = H("draw-step", NBE(v, x[t]:Hash))
seed       = H("seed", NBE(v, Net, s:u64, x[Segments*Steps]:Hash))
```

Require exactly Segments ends. End i (one-based) equals `x[i*Steps]`.
Check every segment from its preceding end, beginning with x[0].

Require the complete proof only for a used trial. Derive and check
the seed. At defaults this takes 1024 × 16777216 = 17179869184
steps. A verifier may check segments independently. Cache only for the
same input, rules and verified ends. Require the exact Improvement
fields A.id, a, j, s, ID at s, seed, 05 View ID, Draw ID, DelayProof and
registration_root below, in that order. Use the same seed for priority
and draw(seed, view ID) on every prefix. No salt, subset, opening,
later block or accepting nonce is another draw input. A producer can
withhold a solution at s. K and delay security depend on the launch tests.

## Commitment and reveal

```text
Commitment = v6, Net, anchor:Hash, start:u64, trial:u64, rules:Hash,
             pool:Hash, author:Hash, payer:Hash, hidden:Hash, bounty:option<Hash>,
             expected:option<Hash>,
             declared:Declaration, fee:u128, stamp:u64,
             author_auth:Authority, sponsor:option<Authority>
Reveal     = v6, Net, anchor:Hash, start:u64, trial:u64, commit:Hash,
             author:Hash, draw:Hash, salt:Hash, payload:Hash, length:u64, signals:u32,
             author_auth:Authority
```

Use `commit` and `reveal` on complete signed bytes. Cores stop before
author_auth. Require active Net, anchor=A.id, start=a, trial=j and
matching author. Bind the base rules and Pool. For each attempt choose a fresh
secret 32-byte salt. With payload the 04 EditPayload ID including
recipe and flags, require at opening

```
hidden = H("commit-hide", NBE(v6, Net, anchor:Hash, start:u64, trial:u64,
                              author:Hash, salt:Hash, payload:Hash))
```

Take context from the signed registration and salt and payload from
the signed Reveal. Require identical context. Keep salt and bytes
private until release. Declarations and predictions are public and
can leak the work. Never include a future block ID, seed, View,
draw or observed landing state in Commitment.
The optional model is a prediction signed now. Use 08 §3.2 for offsets.

Use 09 commit-sign and reveal-sign. Authorize the exact registration
burn. If payer=author require no sponsor. Otherwise require payer Master
under commit-pay on the same core. At b match the full registered signed
Commitment ID, payload ID, exact encoded length, declaration and available
content. Require Reveal.draw equal to both Improvement.draw and the
independently derived 05 `H("exam-items", NBE(Draw))` including seed,
View ID and ordered rows. Only the signed bounty and signals apply.
Submit 48 and 49 directly through 11. No second charge on reveal.

**Policy 2.** Use the trial's version 8 throughout. In Commitment
insert `deposit:u128, repair_only:bool` between fee and stamp and
append `risk_auth:Authority` after sponsor. Keep Reveal fields.
Stamp and hash the full core through stamp. Count each authority
independently under AuthorityBytes, even for skipped records.
Require deposit=AuthorPledge and a separate author Master signature
under `safety-pledge` on the same commit-core digest, with the
matching initial or installed rule. Require it also for a Master
commit-sign, a delegate, work-only and repair. No sponsor, delegate,
session or mining proof authorizes this debit.

After framing, at the common start snapshot after due events and
again at the actual pre-Tx visit require all terms, author spendable
principal plus any self-paid fee, a distinct payer's fee if applicable
and ordinary session capacity. Skip a semantic miss atomically.
On registration move the principal to 29 with landed=false and
schedule event 6 for b+1. Burn the fee separately. Only that fee
enters an applicable session ring. Work-only waives just the fee.
Neither current mint, immature awards, grants nor escrow fund a pledge.
At landing recheck commitment, pledge, sponsor, opening, leaf and
event on the frozen pre-Tx view without another affordability test
or debit. For repair require repair_only=true, expected=Some(M),
bounty=None and opening signals=0. No open finding is required at
registration. Require repair_only=false for an ordinary improvement.

### Expected parent

Sign either None (no condition) or Some(M), one raw predicted 02
manifest hash. Include the option in stamp, priority core, author and
any payer proof. The Reveal signs this child's complete registered ID.
At enrollment check the encoding and proofs only for this option.
Allow either form even on the first start. Do not look up a parent
submission, walk registrations, test a prediction or request its bytes.

At b, before applying or scoring a listed Some, require zero-based
Accepted position 0 (comparison 1) and M=P.model on the checked
branch. Use exact hash equality, no wildcard. This is the final
model of b−1, including an unchanged carry or the same result from
another author. An intermediate match alone fails. Missing required
history stays pending. Omit a miss entirely. Listing it invalidates
the block. Both forms keep ordinary priority. At most one Some can
land. A compatible None may follow it. The next block tests the
result of the whole batch. No prediction forces inclusion in P.

This condition does not grant 04 rebase consent. Keep A, versions,
preflight and the full intervening history. Even on a match repeat
all live checks including structure, minimum, prices, conflicts,
authority, the child's own exam, applicable demand and grant. Score
only the selected sequence. In particular neither replay of private
steps nor another scoring of P on its old exam is required.

### Registration and admission

1. Require one strictly increasing full-NBE list. Every start must be
   active with a≤h≤c on this branch. Group by start. Freeze the four
   06 multipliers on A. In registration limits alone write kA=k_R(A).
   Per **(height,start)** limit count to Registrations×kA, bytes to
   RegistrationBytes×kA including a minimal group count as if separately
   encoded, and each signed record to CommitBytes×kA. Enforce type,
   declaration encoding and outer bounds even on skipped records.
   Neither AuthorityBytes nor RevealBytes scales with kA.
   Framing, ordering, inactive start and encoded size or count errors
   invalidate the block. For Declaration enforce only 04 framing here.
   Check its value predicates and inferred operation bound at step 2.
   Failures there, including a forbidden rebase source or change
   sequence, skip under step 3. Check initial rule and witness framing
   here. An unsatisfiable threshold
   in a well-framed initial rule skips the candidate.
   For example, a v2 declaration with rebase=false, layout_version=A.height
   and two empty lists is well framed (13 bytes). It has no destination
   or exempt change under 04, so skip that candidate without a burn.
   At defaults two groups can coexist. There is no four-entry limit
   across a start.
2. Check each candidate separately at its start snapshot (Settlement
   step 1 at a before registrations or Tx). Check signed terms, author,
   sponsor, spendable, 08 allowance, stamp, bounty, 04 shape preflight and 06
   forward capacity there. For each first-use training rule check the
   filled paths under 08 §3. With bounty require it open with fewer than
   two tags and b ≤ open_until. Use work-only exactly if a ≤ Maturity
   or j ≥ FreeTrial. Fee is zero then, otherwise 07's paid rate. Require
   leading zero bits of `H("commit-stamp", core)`, high bit first,
   StampBits plus StructureBits if structural plus FreeBits if work-only
   (20, +4 and +4). No weight initialization or hidden value checks.
3. At actual registration height h visit in body order before Tx.
   Skip any failing candidate or one whose **author** is already
   registered in any live start, including earlier this block.
   Equal hiding fields or payloads across authors reserve nothing.
   Recheck commit and sponsor authority, spendable and session capacity
   at h after preceding burns. On success register, burn the fee and
   post any positive session debit immediately, atomically. Skips have
   no effects. First success wins even between proofs of the same
   core. A skipped record confers no right and cannot revive by itself.
   Keep the signed ID and reserve the author through the end of b
   even on early disclosure, revocation, conflict, staleness or failure.
   A scheduled transition closes all such entries. Undo on rollback.
4. Every registration is for **one** assigned exam. Land the exact
   authorized opening at b or forfeit this attempt, including its
   stamp, fee, priority and any right to pay or vote. No fee refund on
   silence, failed trial, producer omission or cancellation. Work-only
   consumes the same exclusive turn and stamp with zero fee. Under
   policy 2 the pledge remains due for return under settlement step 6.
   Relay alone cannot prove opening. No producer must include a loser
   or prove an absence. Retry only after expiry with a fresh commitment.
   Reconstruct the live index from branch history, outside State.
5. For the sole landing trial sort the registered records by increasing
   registration height, then
   `H("registration-order", NBE(v6, Net, anchor:Hash, trial:u64, seed:Hash, core_id:Hash))`,
   then `core_id = H("commit-core", core)`. Require the actual Accepted
   list to be a strictly increasing subsequence. Only these entries
   acquire region reservations. Enforce Expected parent landing.
   Recheck commitment, sponsor and reveal proofs
   (including delegate, current epoch, scope and expiry) at b after
   registrations before Tx. Check no fee balance or ring amount a
   second time. Reject an ineligible listed entry. Omission, including
   of a stale or silent earlier entry, leaves the next compatible entry
   available. No relay priority or mandatory inclusion.
6. Across that start require unique authors, pairwise 04 compatibility,
   at most Winners×kA listed commitments and no separate Use allowance.
   The 04 aggregate already requires Uses ≤ 131072×x_R ≤ 131072×kA.
   Apply cumulative 04 resources, slots, actual work, landing budgets,
   tags and gain only to the accepted sequence. On Some require
   registration_root equal to the 00 ordered root of **exactly those
   raw signed Commitment IDs**, in Accepted order. On None there is no
   such field. Body IDs at enrollment commit even skipped bytes.

After checking through s+K and verifying delay and draw, release via
11. Recheck against P and every preceding accepted edit. Changing
P or an omission requires new dependent scores and fresh template work.
A different draw requires fresh author approval even on identical rows.
Reversal cannot restore secrecy. The operation bytes are fixed. With
None the endpoint can depend on earlier selections, including ordinary
overlaps with permission. Some fixes the exact input on success.
Different authors can register identical work, even across overlapping
starts. Test copying, retries, selective posters and producers under 15.

### Registration vectors

* At kA=1 register four distinct paid one-use entries at a and four
  more at a+1, in separate legal groups of the same start. Burn 4400
  at each height. A fifth in either group fails even if ineligible.
  With only the second and fifth in priority order selected (assume two
  available slots at launch by raising x_S alone and all live checks),
  expect root([ID2,ID5]). With one slot and only ID5 selected
  expect root([ID5]). Never root all eight by default. Exercise Winners separately with three registration
  heights and nine otherwise eligible entries at sufficient slots.
* At launch with x_R=1 take 32 of the 36 main convolution tensors
  [512,1,4]. In tensor and coordinate order rotate their 65536
  values one step with one-cell Copies, wrapping the last to the
  first. Read the common frozen snapshot and use rebase=false.
  Every cell has both a read and a write Use. This realizes 65536
  operations, 131072 Uses and 64 charged positions including reads.
  Each legal rank-three Use takes 43 bytes (slot=None). The largest
  legal Use with a slot takes 39. Declaration size is
  12+3+43×131072=5636111 bytes. Test one extra operation and aggregate
  overflow across two otherwise admissible entries. Test early byte
  rejection separately. A declaration using all 8 MiB cannot pass 04.
* Fill a 16777216-byte group at kA=1 on the same layout. Use four
  installed Single(Hybrid) authors, no sponsor, bounty or prediction,
  with enough funds and separate stamps. Use the same one-cell Copy
  rotation on the first 48724 cells in each of three records. In
  the fourth rotate the first 48723 cells, then use 21 one-cell
  Copies within a routed matrix (two 39-byte Uses each) and one single-cell
  convolution Replace (43-byte Use). Keep destinations disjoint
  within each edit. Each declaration adds 15 framing bytes. The
  total is 1+3×4193905+4195500. Overlap between registrations is
  legal. Selecting all four violates the conflict rule. Test a
  one-byte excess separately as a parser input.
* On 320B with all multipliers one, A1 and A2 each declare 72 different
  disjoint 4096×2048 expert matrices. Each uses 603979776 cells, 9216
  positions and 72 Uses. Both register, burn 8200 each. Their sum
  exceeds 2^30 cells. With only A2 qualifying require root([A2]), no
  new debit. Listing both also exceeds one slot. With neither, None,
  same prior 16400 burned. Here names in roots stand for signed IDs.
* Place a paid one-write AddLayer first at a, then a different author's
  conflicting ordinary repair at a+1. Burn 101100 and 1100. Withhold
  the first, revoke it or let it go stale. Permit the second alone,
  singleton root, even if the first payer spent its remainder. Reject
  both together. Test producer omission in either direction. Put both
  at the same registration height to test reversed seeded order and
  recompute every affected prefix. Undo both debits and
  ring writes on rollback through a.
* Register at 1. Skip the same author with a new recipe at 2 or 18.
  Free it at 19. Admit another eligible author at 2 even with the
  same payload. A first silent record copying another author's hidden
  field cannot exclude that author or open with the other's preimage.
  Test both orders with group room, distinct salts, identical payloads,
  wrong salt, swapped author, start or signed ID, changed recipe and
  sponsor substitution. Check burns independently. Repeat with
  work-only stamps, a switch, different proofs of one core, repeated
  records (invalid ordering), a depleted sponsor and rollback.
* Keep 1..4 and change 5. Even with the same signed registration,
  checked 7, delay and successful new scores, the old Reveal fails at
  18. Repeat changing the View, and changing only the parent after
  the draw. Only the last case permits reuse subject to live checks.
* The v6 Reveal core is 230 bytes. Draw, salt and payload start at
  122, 154 and 186. Installed Single(Hybrid) Master gives AuthorityContent
  3379, Reveal 3611. Add 1986 for initial auth to get 5597.
  Commitment core with bounty=None takes 244 plus Declaration length
  with expected=None, 276 plus it with Some. Test truncation, old
  versions including v5 and the old two-hash encoding.

**Isolated NBE checks.** Use v6, Net hex `4e54310000000000`, start
1, trial 0. For each of the following hashes repeat the stated hex
byte 32 times. Use anchor 11, author and payer 22, salt 33, payload
44, signed commitment ID 55 for Reveal, draw 66, expected Some(77),
rules 88, pool 99 and seed aa. Set bounty=None, fee and stamp zero.
Use a 48-byte Declaration v2 with rebase=false, layout_version=0,
no changes and one mode 1 Use on tensor 0 with slot=None, two spans
[0,1) and expected=0. Derive hidden and core_id per 00. In Reveal
use length 76 and signals zero. For header checks only, zero every
byte after Net, including the None tag and nonce. For score-core
append grant bb to that header's prefix through bond. These check
serialization only. The inputs need not meet stamp, proof or work
requirements and the IDs stand for independent test inputs.

| H tag | Input bytes | Digest |
|---|---:|---|
| commit-hide | 154 | `777f69e8e36d3ac4b14cdd00e897dc7632c1299c9e7d20dd37c6074c58c558a5` |
| commit-core | 324 | `6e006592ffb9c98247baa91ec338c767b680b2188d395014b4b212db43570037` |
| commit-stamp | 324 | `9e3b3f684352edbd0043761a7fbc556e14f236ebb2105917e1376ff78d5ee833` |
| registration-order | 114 | `a99a196eed7c4d5a82e498a08a9f95490afb9228aeddd35a73d6be4db6639b9b` |
| reveal-core | 230 | `90bf126a715dca822e9f8acd45c49d64a8906a5788fb31146ad9f3076f93af42` |
| block-body (empty) | 7 | `a2bda5f4a36876ec904abd957665354b88f1c5a9ff6313cc9b160ebfda2108f1` |
| block-header | 591 | `8ab4f8b67aa00697f4edf8dba2cbe92530ca25c6ae9f40c1b0ea176febb01276` |
| score-core | 606 | `ce527d9f08416b6b3386813f968acf9cc6dddac25a47b21381704cab19fc0a50` |

### Chaining vectors

These are branch tests with symbolic signed IDs and distinct manifest
hashes. Unless varied, assume valid declarations, grants where needed,
distinct authors, fixed layout, signed ordinary rebase for
overlaps, available bytes, passing guards, D=18000, se=0 and C=K=0 per
comparison. Use the actual 05 values in integration. At one unit the
single launch comparison can use the full-check route. For variants
requiring multiple slots or paid entries shift this schedule to a mature,
funded history with sufficient slots and balances. Keep all offsets.

| Signed ID | Start and registration | A.height | c / s / first f / b | expected | Result when selected alone |
|---|---:|---:|---|---|---|
| U | 1 | 0 | 2 / 5 / 8 / 18 | None | X |
| V | 2 | 1 | 3 / 6 / 9 / 19 | X | Y |
| W | 3 | 2 | 4 / 7 / 10 / 20 | Y | Z1 |

1. Land U, then V, then W. Require singleton roots [U], [V], [W],
   1544 rows on each separate draw and accepted models X, Y, Z1. The
   second pair starts at X and the third at Y. Recheck X on the panel from 6
   even if all scores from 5 were audited. Repeat without W.
   Reject V with U's Reveal. Skip enrollment on a live author.
   Permit a first start predicting the unchanged genesis model.
   Move U's registration to 2. V can register at 2 in either order,
   even if U skips. W may register at 3. Rotate 18 authors for a
   continuous path. At 18 U's author is still occupied, free at 19.
2. Omit U or let it miss demand. With no alternatives and a carry
   different from X and Y, no improvements at 18..20. V and W
   expire at their own b. Listing either fails before scoring. No
   roots, rows, tags, awards, signals or points from them. Instead
   test a variant of V signed for the carry and permit it at 19.
   Also register an independent fallback by 3. Let it yield Y at
   19 when V misses. W can then land.
3. Put a disjoint accepted edit before U at 18 so the final model
   differs from X. V fails `parent-result`. Reverse priority and
   put it after U, leaving U.after=X but changing the final model.
   Same failure. Recompute the actual parent scores in both cases.
4. Keep 1..17. Replace 18 before pinning with a winning branch ending
   in U2, also registered by 2, giving X under another signed ID. Undo V and W if
   landed. Earlier burns stand. Recheck V on the new P and allow its
   unchanged Reveal on the unchanged draw. Redo template work. Repeat
   changing just the mined ID, then changing the final model (mismatch).
   Change 6 instead and require fresh draw approval. Replace an enrollment
   block and rederive A, registrations, exclusions and burns.
5. Register V2 expecting X at 2 with a disjoint write. Either alone
   may follow U. Reject [V,V2] and [V2,V] even with slots to spare.
   For an independent J ordered after V allow [V,J] if compatible.
   W qualifies on its input exactly when the final model is Y. Test
   a separate child predicting the combined result. Reject [J,V]
   even if J has earlier priority.
6. Make U a successful AddLayer. On the production starting layout
   this adds 27258526 cells, costing 5320 ticks. At demand 17180 use
   D=22500 for G=17180. The default D=18000 would miss demand.
   Even a correct X prediction cannot rescue V. Use a V declaration
   valid on its old A so it registers and forfeits. A declaration using only a new layer absent on A
   without declaring its creation fails preflight and skips instead.
   Apply 04's flush through 35. Separately let V itself
   append neutrally across U's disjoint write under signed permission.
   Require V to cover its own 04 charge as well as demand. On success
   at 19 reject W and restart on anchor 19 for 37.
   Interrupt the chain at a scheduled transition even on Failed.
7. Extend the single path through start 18. Register its last link
   before settlement at 18. Omit U. At 19 admit otherwise eligible
   late entries for start 18 and new entries for start 19 even on
   predictions now considered unlikely. They burn on registration.
   Roll back, restore U and replay. A fresh start at 19 on checked
   18 can land at 36. Never shorten or retarget the original attempts.
8. Shift U,V,W to paid starts, one ordinary Use each, one distinct
   eligible payer each. Omit U. Require 3300 total burned, no refund
   and no extra debit at the three deadlines. Repeat with V sponsored.
   Charge V's 1100 only to its sponsor. Restore W's 1100 on undo of
   its enrollment and burn it only on successful replay. Repeat at
   work-only starts for zero debits with the same exclusions.

## Gain demand

Test demand only on a regular improvement. Sum the positive net gains
`G = D + C − K` from [04](04-edits.md#price-before-quality), priced
separately on successive accepted prefixes. Here K is the growth
charge, distinct from the delay parameter 06.K. Let I=P.improvements and
Q=P.last_target, the last successful demand **after** retries. L[0]=0.
L[i] is the actual height of the i-th carrying block on this branch,
once per block. M(i) takes the upper median of its last min(i+1,Median)
L values, including L[i]. Since heights increase, use
`L[i−((min(i+1,Median)−1) div 2)]`.

```text
d = (P.height - r(P)) div TrialBlocks
if I == 0:                   T = InitialTarget
else if I < Window+Median:   T = Q
else:
    goal = Window * ImprovementBlocks
    span = M(I) - M(I-Window)
    raw = (Q * goal) div min(span,2*goal)
    T = max(raw, Floor, Q-Q div 8)
demand = max(Floor, T div (1_u128 << min(d,63)))
require sum(G) fits u64 and sum(G) == header.gain and sum(G) >= demand
require header.last_target == demand
```

Use ImprovementBlocks=1. With full median history these indices are
Window successes apart, hence span ≥ goal. Demand can only stay level
or fall under unchanged settings. At Floor even uninterrupted success
cannot restore InitialTarget. TargetMax remains a compatibility check. The old goal of 12 would compound upward even under constant
delivery and eventually exceed the whole utility range. At I=155 and
Q=8000, goal=144. Spans 144 and 288 give T=8000 and 7000. No span can
beat one success per height. Keep the floor, per-edit uncertainty and
all guards. At h=18,36,54,72 without any win or switch, d=0,1,2,3
gives 17180,8590,4295,4295. After a success at 8590 the next short
history base is 8590. The fee class uses frozen j at A, demand uses d
at P. An intervening success removes the drought discount. Never count
each empty overlapping start as a separate halving or change Q on None.

## Activation and migration

Require BlockBody.transition=Some(`H("transition", Transition)`)
exactly at scheduled 10 activation. Require Transition version 2 with
proposal, artifact, outcome (0 Active, 1 Failed, 3 Rejected), resulting
rules, baseline manifest and minimum. Outcome 2 is historical only.
Recompute the decision against actual P before due events. Require
complete rule preimages, compatibility, bounded staging and its exact
completion commitment. Missing data stays pending. Unknown required
semantics stop validation. A node then stops following with reason
`missing-rules`. Only a software update, or a restart with a recorded
rejection under 10, resumes it. At proposal and activation require the incoming
base rate within successor bounds and Floor' ≤ Q ≤ TargetMax' even on
retry. At I=0 also check the successor's InitialTarget against that range.
Check live deposits, old contracts, outstanding claims and capacity on
both paths. Check the first new landing plus maturity and each retained
origin deadline under 10 §4. Known preflight drift gives Failed under
10, with predecessor rules and no migration charge.

At **every** scheduled transition including failure and rejection require
empty registrations and no ordinary improvement. End all incomplete
trials without further charges or reversing registration burns. Start j=0 on the child. Keep I, Q and
L. Preserve original liabilities and 05 dispositions. Check the resulting
rules in the header and UpgradeState. Use P's work definition for this
height. A work function changed by a supported 10 Rules upgrade first
applies to the child of a successful activation. Preserve
difficulty history, bounds and timing through every switch. Resolve explicit split choice and Net before
signatures. The accepting fork keeps its ID. The rejecting fork takes
10's derived ID and prior rules. Compare work within the selected
domain. Discard stale transactions and training. Only historical
evidence may use ancestor domains under a fresh outer submission.

For migration require the committed transformation, candidate manifest,
inventory, state mapping and common comparison contract. Use
`H("migration-draw", NBE(v, Net, proposal_id:Hash, parent_id:Hash))`
with P.id and the pinned predecessor **base** Pool on both sides.
Require a 05 bridge before lock-in for a simultaneous measurement change.
Use comparison 0 exactly when scored. Require all guards and D ≥ 8×se,
allowing equality at zero, without shrink credit or growth charge. Failure preserves rules,
layout and minimum. Success installs the candidate and the lesser of
old minimum and candidate size. Use the installed model's C(X) for
subsequent delivery calculations even if its layout is unchanged.
Both scored outcomes require the rows and checks below. Neither earns
gain, votes or R. Pay BlockPay and tips.

At posting reserve both worst migration panels, at activation the
exact two prescribed charges. Apply the one-unit migration test in
Score attestation on either outcome even with funding. Add forward
room separately per outcome at live terms as specified in 10 §6.
Use the staging closure there for prepublished data. No EditPayload
is detached. At settlement charge only performed jobs including the
positions and bytes of a scored loss. Apply both sets of ceilings on
a switch. See 10 for 4095 and 16983 position vectors.

For policies 2 and 3 keep version 8 and the predecessor base draw with
all 1552 or 1008 rows on both measured paths. Preflight parent coverage and
the entire permanent roster under 10 §6. A measured test failure
costs the full attempted work and retains the old status. Only a
passing installation records coverage and clears outstanding tests,
before any new findings. Every scheduled outcome interrupts the
trials, keeps the original pledge dates, permits transactions and
excludes repair and coverage pages. No migration earns repair pay.

## Settlement at every height

Run on private state. Check framing, linkage, work, body, availability,
roots and independent caps as soon as inputs permit. Preflight jobs
before expensive kernels. No provisional effect earns work. A private
preview uses the same snapshots and posts no additional effects.

**Policy 2 settlement.** Apply these rules at the indicated steps.
The ordinary gain, demand, bounty and voting rules apply only to
improvements. Both edit modes require the same registration order,
expected-parent check at position zero, fresh draw, 04 checks,
prefix reconstruction, backing checks and availability.

* At step 1 resolve any migration on the parent roster. Apply all
  due events before registrations. At step 2 freeze landing authority
  after registration for both improvements and repairs. In transaction
  order allow up to four attempts at 58 and one at 59 per block,
  including reverts. A target must
  have landed by P. Apply each completed opening's evidence, financial
  effects and eligibility cut in place under [16 Evidence](16-safety.md#evidence).
* For a positive association derive the canonical Test under
  [16 Permanent tests](16-safety.md#permanent-tests) and compare
  its bytes on a digest match. Preserve each distinct (commit,test)
  in 36 and append a novel test once at ordinal N in 32 and 33. Run
  it on the installed baseline before edits, record unsafe_on_arrival
  and increment N. Initialize open_since to the filing height on
  the first unsafe arrival. While open keep g=cleared_through fixed.
  Otherwise set g=N. Exactly the unsafe arrivals in [g,N) are
  outstanding. Keep all
  tests permanently, including cleared tests. Existing tests retain
  their status. Duplicates change neither the roster nor eligibility.
* Before step 3 check any page, then each actual child in order.
  Use the post-Tx roster and **parent** coverage for each. Require
  U=0 for every permanent test on each child, including new arrivals.
  Check all uncovered tests on every validator. Omit a shortfall or
  failed edit and rebuild all dependent prefixes and comparisons.
  A listed failure invalidates the block. The first passing accepted
  child clears all outstanding behavior together. Set g=N and clear
  open_since. Retain the prior episode for the award.
* At step 4 an improvement requires every repair_only bit false and
  all ordinary tests. A standalone repair requires one repair_only
  opening, a matching predicted parent, outstanding behavior after
  Tx, a changed manifest, every old and fresh guard and margin, all
  permanent tests and D≥0. Reject size growth at application.
  Require zero credit at application and after scoring even on a
  record reduction that would earn C as an improvement. Use actual
  D and se. Waive strict shrink, positive credit and gain, quality_pass,
  the gain threshold and demand only here. Use comparison 1 with full
  replay and every guard. Require quality=D and credit=gain=0.
  Unchanged size with D=0 qualifies. Lower the minimum on a new low.
  Set header and 23 gain zero and bind the installed model.
  Only here allow zero gain in 22. Keep I, Q, success heights, reward
  epoch and tail. R=0. No bounty tag, signal or useful delivery.
* At step 6 post facts 22 and 23. Mark each accepted pledge landed
  and move event 6 to b+2017. Retain b+1 for others including on
  interruption. Merge verified coverage by maximum. For the first
  clearing edit, ordinary or standalone, write 37 with episode, pair,
  height, count, D, author and funding status and enqueue one repair
  payment after any finder order. A clean baseline earns no repair
  order. Post producer and ordinary author awards under 07.
  At **every** height visit up to two queue entries
  against the prior fund balance before adding this block's levy.
  Compute the next base rate once. Apply only ordinary gain votes,
  reconcile supply and holdings and derive end-of-height eligibility
  under 02 before atomic publication.

1. Snapshot P.supply **before** events and BlockPay. On Some compute provisional
   07 reward(I+1, parent monetary state) using that opening at boundaries.
   Otherwise R=0 and carry epoch_supply and tail. Resolve transitions
   above. Apply 08 space 21 events in numeric due, numeric subject space,
   then subject key byte order. Process 05 non-opening burns at b.
   Start scheduled proposals. Remember the resulting Started set for h.
2. Register and burn in body order on every ordinary block. On Some
   freeze pre-Tx authority after those debits for the landing checks.
   Execute the single list of SignedTx at B=P.base_rate. Allow at most
   one 08 §6.5 filing, first, sole action 55, tip=0 and valid_until=h.
   All other transactions strictly increase by (sender bytes, numeric
   lane, numeric nonce, raw Tx ID). Require unique Tx IDs throughout.
   The producer chooses which transactions to include, never their order.
   Check sponsor nonces and affordability at actual execution positions.
   Model facts visible to calls stop at P. Tag 50 preflight uses
   the baseline and active staging terms after step 1 under 10.
   Inclusion errors invalidate the block. On execution failure keep
   inclusion effects, fee and failed receipt, discarding action changes
   under 08. Check all three direct roots.
3. On Some check the frozen subsequence, including every expected
   parent and its position before scoring, openings and one complete
   regular draw. Starting at M0=P.model, rederive each declaration, stale reads,
   structure and implicit writes under 04 against actual prefix M[i−1].
   Apply each edit atomically. Price C and K under 04 on that prefix
   and its historical minimum. Match after and credit at application,
   using zero credit and forbidding growth for standalone repair.
   On omission rebuild all later baselines, prices and comparisons.
   For all comparisons including migration check 05 row domains, draw
   indices, shared endpoints, model IDs, item_root and every statistic.
4. From each regular pair of committed columns in order compute
   (D,se,guards_pass,quality_pass) by 05 paired_test. One gain
   tick = 2^−32 nat per scored target in combined utility. Use the signed
   difference of rounded endpoints and **ceilroot of the sum of individually
   upward-rounded stratum variances**. Require guards_pass and D ≥ 0.
   Apply the corresponding [04 test](04-edits.md#price-before-quality).
   * For standalone repair require quality=D and credit=gain=0 as above.
   * For improvements at D=0 require strict size reduction and C>0.
     For every improvement check D+C > K before subtraction and require
     a positive u64 `G = D + C − K`. Require `G >= Floor + ZScore × se`
     with ZScore fixed at 8. Use widened checked arithmetic and inclusive
     comparison. Keep C and K outside the uncertainty and report
     quality_pass without requiring it. Match quality=D, credit=C and
     gain=G exactly.

   Install the new minimum at every accepted prefix.
5. For a tagged opening require 08 eligibility and at most two tags per
   bounty including earlier accepted positions. Require h ≤ open_until
   and compatible historical evaluation terms through reveal_by under
   08 §6.2. Use binding schedules in P regardless of local support.
   Check the combined worst-case
   05 bounty-test work including loads at tagging against the signed
   ceiling ≤ opening ScoreBudget div 10. Count shared endpoints twice.
   Do not reapply the divisor at tagging. Append 08 Tag in accepted order
   (height:u64, position:u64, commit:Hash, author:Hash, before:Hash,
   after:Hash, rules:Hash), using zero-based accepted position, signed
   commitment ID and exact consecutive model IDs. Preserve these inputs
   through reveal_by plus rollback. Reserve and charge the actual prescribed
   evaluations on 08 test publication even on revert. Bounties do not
   add regular gain.
6. Check gain and, on Some for improvements, demand. Check the resulting model and minimum.
   For scored rows check the mode and move any grant principal into lock
   after Tx and before awards. Post facts 22 and 23. Only a settled
   bounty writes 24 under 08. Pay BlockPay, R div ProducerDivisor and all
   tips to the producer. Apportion the 07 author pool by verified G.
   Use 07 maturity including reporter credits. Compute
   one next base rate on total billed units, even at zero.
7. After step 6 postings, for every Started proposal at h add each
   accepted G to its denominator and to its numerator iff the
   corresponding Reveal.signals bit is set.
   Permit a set bit only for the **same proposal ID** Started in A and
   still Started on that bit at h. Authors may sign a fresh zero mask.
   No other votes. Close 10 half-open windows after awards every 2016
   work blocks, even with no improvements. Zero total cannot lock or
   earn a threshold refund. Evaluate the final window before timeout.
   Schedule each due posting once for the next height. An earlier private
   calculation must leave all observable effects identical, including
   lock eligibility and the timing of storage returns.
8. Check all budgets, obligations, final ledger and upgrade commitments.
   For total burns X require X ≤ P.supply and supply=P.supply−X+BlockPay+R.
   Reconcile once under 07, including live exam escrow. Require private
   checks below and resolve admitted evidence before crediting work.
   Install all effects together or none.
   Always check bounty, dispute and other auxiliary jobs in full.

A failing edit cannot be listed with a zero share. For a payout arithmetic
check assume two available slots and a funded producer. One illustrative
loss unit is 1600 ticks, with fixed size and all guards passing. A takes
100 to 94. B would improve the original by five units but takes 94 to
96 after A, so A,B fails. Omit B. C takes 94 to 89. At se=640 and
450 respectively A and C earn 9600 and 8000, clearing 9415 and 7895.
A alone falls short of 17180. A,C earns 17600. For illustrative
R=385802 with zero tips pay 25048225 to the producer and split 337577
in ratio 6 to 5 as 184133 and 153444. Under policy 2 the fund levy
d=3858 leaves an author pool of 333719, split as 182029 and 151690. At se=2 the boundary is 4311 inclusive. This checks
arithmetic separately from an integrated network trace.

### Policy 1 settlement

Use the preceding settlement order. In steps 3–4 every validating
node checks the full ordered draw and result list. Regenerate all
05 answer jobs and check data after preflight. Verify shared endpoints
including histories, all typed verdicts from claimed histories,
and every utility, variance, veto and margin by 05. Use one D from
rounded endpoints, one se and one net G per edit with both 04 size
terms and the original prune boundary. Compare the sum of G to live demand.
Preserve the header total, payout, maturity and signaling rules. Require exact
results from the producer before mining. Keep the small migration
on the predecessor base with its own seed, zero scale, D≥8se and
all original guards. No shrink credit, growth charge, reward R, signal or delivery
for it. Charge both sides on either scored result.

## Score attestation and private checks

**Policy 2.** Producers, full audits, zero bond and standalone
repairs replay every row on both sides. Include the actual uncovered
tail in the one-comparison, one-unit zero-bond tests. On every other
backed pair, including measured migration failure, check every causal
ID at positions 1546 and 1547 on both sides even outside the sample.
Reserve K+2C per side for all pairs and all mandatory auxiliary work
before drawing. For each pair sum its two 03 sample prices, including
C on each side and no sharing. Take the largest q≤min(m+n,SamplePairs)
whose q costliest pairs plus fixed work fit CheckBudget. With pairs,
reserve at least the fixed work plus the costliest pair or wait.

After complete inputs, mined ID, capacity reservation and durable
intent, draw q offsets without replacement using the private method
below. In increasing offset order draw 30, 2, 16, 1 and 1 from
0..939, 940..999, 1000..1511, 1512..1543 and
{1544,1545,1548,1549,1550,1551} respectively. Under policy 3 draw 30,
3, 0, 0 and 1 from 0..931, 932..999, the two empty strata and
{1000,1001,1004,1005,1006,1007}. An empty stratum draws nothing. Persist strictly
increasing flat indices privately by mined ID before checks. Verify
q, groups, sizes, membership and capacity on reuse. Never reroll
or disclose choices through retrieval. Interrupted intent, unusable
state or randomness failure requires full replay or waiting.

Use ItemDispute 4 at index `R×(comparison+m−1)+position` (R as above), adding
before subtracting. Limit to 64 siblings and 2654 bytes. Verify mined
ancestry, selectors, trial or migration, delay, View, draw, endpoint
IDs, bytes and path before replay of the exact job on both layouts.
Any wrong ID suffices even at equal verdict. Equality defeats that
complaint. Preserve exclusion independently of compact Filing 1 for
collection against a backed sibling. A behavioral finding alone
cannot establish a false score.

Run unattended. Fix producer in the template. Reproduce every proposed
row on both endpoints and replay all other effects before mining.
Discard stale templates on parent or work-key change. At **zero** bond
require score_auth=None. No wallet key, grant, balance or operator
confirmation. With no rows require this mode and skip panel checks.
With rows check 07 exposure and required even at zero bond.

For rows at zero allow exactly one comparison. Require both full
panels including loads and manifest hashing plus 1073741824 per
charged position ≤ UnbondedBudget (300000000000000). Use prescribed
production work, with no discount for sampling or caching. Require
positions ≤ PositionUnit (32768) and 02 raw bytes ≤ 2×262144×PositionUnit
(17179869184). In addition to ordinary live checks:

* For one regular edit repeat all applicable 04 and 06 edit, admission,
  data, work and forward checks at x_S=x_D=x_P=x_R=1, including its
  signed record, declaration, operations, Uses, rank, source and
  destination sizes, structural cells, products, values and full encoded
  payload. Include its opening, rows and improvement framing under the
  one-slot allowance. Do not reprice past registration groups, burns,
  unrelated registrations or transactions. Test an otherwise admissible
  rank 65 operation at x_D=2. It fails this route even on a tiny region.
* For mapping 0 use 10 §6. Count |D|+Cfg and old-plus-new D bytes,
  no Copy reads or detached payloads. Apply the staging caps alone to
  the prepublished closure. No 04 edit exists. Require the job test
  even at positive bond, worst at posting and actual at activation.
  Keep the separate live forward sum on each path.

Every validating node re-scores both endpoints of every row before
acceptance at zero. No collection. A qualifying regular comparison
earns the same delivery credit with or without funding. An owner with a grant may
still receive keyless payouts. A larger regular job needs positive
backing or omission.

With rows and positive bond require exactly 07 required for actual R
and total tips T. Require score_auth=Some with one MiningProof, never
a Master, Session or training proof. Check the same grant, owner, epoch,
key, 09 signature and sufficient free principal in P and again after
Tx before awards. Apply 08 §6.7 lock and return. A new signature is
automatic on each changed template. Sign `score-attest` over the 09
digest of the first 574 header bytes (v6 through bond) followed by
the raw grant ID. Only nonce search can reuse that proof. Include
grant, proof and nonce in work. A pool can distribute that fixed
template without sharing the key. An absent, revoked, stale, short or
wrong grant cannot back any positive bond. Rebuild an eligible zero
template or omit the job. Never charge the main wallet automatically.

With positive collateral a validating operator chooses q comparisons
uniformly without replacement. Let N=m+n. Use these checks even for
a measured migration failure. For each chosen comparison sample
independently within short loss, long loss, graded and generation
(940,60,512,32) without replacement. For stratum size z draw

```
min(z,max(SampleMin,ceil(z × SampleNumerator / SampleDenominator)))
```

At defaults this gives 30,2,16,1, and 30,3,0,0 for the policy 3
strata (932,68,0,0). An empty stratum has no draw and no requirement. Compute pair reservations by 03
before sampling. Sum the q **largest** reservations plus the local
price of every mandatory auxiliary job including reverts. Choose the
largest q≤min(N,SamplePairs) fitting CheckBudget. A full validator
must still check at least one pair when N>0 and every auxiliary job.
If these exceed the ordinary budget, full validation needs a larger
operator. Never skip a job or reject a valid block for this reason.
At zero lock count full production work for the comparison instead.
The fixed-budget 12 sampler has separate, explicitly partial checks
and never credits validated work. Full validators always have the
entire package and both models before sampling. Count one participant
per independent choice, irrespective of how many machines it took.

Use independent private cryptographic randomness after fixing the mined
block and inputs, fresh per candidate, pair and stratum. Use unbiased
bounded draws (partial Fisher–Yates with rejection suffices). Never
seed from public data, reveal selection by downloads, share choices or
reroll. Persist choices privately by mined block ID through restart.
Reuse them on replay. On local reload verify q distinct comparisons
and the prescribed count of distinct positions per stratum in each.
Keep a full check separate. For a missing or unusable journal recheck
all rows before relying on the result. On randomness failure check all or wait.
Additional private checks, 15's independent audits
and `--check all` are encouraged. No choice changes the block charge.

Price before any entropy or job. Each pair costs both endpoint sample
prices with their own packed loads, never discounted for a shared
endpoint. Keep only the SamplePairs costliest prices. The draw stays
uniform over all N comparisons. If no pair fits, even with auxiliary
work alone above the budget, the one mandatory pair needs a local
reservation beyond CheckBudget of at least the costliest pair plus
every auxiliary job. Without it wait before drawing. Never force one
pair silently. A recorded plan for that case has exactly one pair and
waits again whenever the reservation is not held. It is never
redrawn. At zero bond the price is the full production of all
comparisons, which must fit with the auxiliary jobs, be reserved or
wait. A `--check all` audit is not priced and leaves a saved sample
untouched.

Draw each population as a sparse partial Fisher–Yates over its
implicit range with memory proportional to the sample: comparisons
first, then for each chosen comparison its four stored strata and
each nonempty band (family, e) in position order. Every bounded draw
rejects words below 2^64 mod bound. Reserve the output indices and
the largest population before drawing. Unknown or short memory waits.
Record choices as flat indices R × (comparison + m − 1) + position.
On reload require exactly the priced pair count, strictly increasing
indices, one comparison per group and the exact count per stratum.
Any failure makes the record unusable. Then check every row and never
draw again.

Run 03 score_item on **both** exact endpoints per chosen position.
On any unequal value or check, reject immediately and relay the following
proof under 11. Anyone may do this without a balance or permission.

```text
ItemDispute = v2, block:Hash, item:ItemResult, path:ListProof
```

1. Resolve block as the complete mined target ID, on its own Net,
   parent, height, work, rules and trial. Authenticate the
   score mode, any required proof and body, View where applicable, draw and endpoint manifests
   as above. Use the historical 10 comparison contract for migration.
   For an 08 §6.5 filing check the bounds decidable from the evidence
   before fetching the target. Missing required data is pending.
   A malformed proof, unknown comparison, mismatched item context or
   bad path proves nothing.
2. Check 05 domains and draw row, and require the disputed bytes at that
   exact location. Verify the 00 path of its exam-result ID to item_root
   with count=item_count and index
   `1544 × (comparison + m − 1) + position` (add before subtracting).
   At most 64 siblings and 2648 proof bytes (34 + 547 + 19 + 64×32).
   Require exact consumption. Reject bad evidence before scoring.
3. Preflight and run exactly one 03 single-item job on each side under
   those rules. No other row, whole-panel rescore or reporter-supplied
   answer. Equality of both ScoreRows and histories rejects the dispute (`item-correct`).
   Any difference proves `item-mismatch`, even if rounding hides it or
   the verdict is unchanged. An objective 03 arithmetic invalidity also
   disproves a claimed result. A local backend failure does not.

While the target is reversible, a proven mismatch removes the entire
block and all descendants from fork choice, regardless of gain. Record
a mismatch learned from action 55 before selection, even if the filing
branch loses. Undoing the receipt cannot undo the proof. Persist
the proof, undo to the common ancestor, rerun selection and relay even
if the local sample passed. If the target was never installed, leave
unaffected state intact. Never patch a row or keep other edits from
the block. Apply 07 forfeiture and reporter payment on replacement via
08 §6.5. Neither transaction inclusion nor a cooperative producer is a
precondition for rejection. Reject repeated payouts. A failed dispute
does not validate the rest of the block. The two reason strings above
are replay diagnostics.

Keep verdicts and proof inputs across restarts. A verdict scored but
not yet recorded keeps its score and charge. Every retry of its write,
from the same proof, another dispute, follow, staging, flush or a
switch, first reserves the proof buffers, two journal record buffers
and the verdict record's disk space in the shared ledger. On a wait
keep the verdict cached and write nothing. A retry never scores or
charges again. The first write after scoring uses the dispute's own
record phase.

At replay, failure to restore the local dispute accounting (the
admitted work debit) keeps its own local error and leaves the record's
slot intact. It is no replay result of the record. Failure to reverify
a journaled verdict, including a recomputed verdict that differs,
leaves that slot missing and pending. Persist a pending verdict before
its pending Stop, and both before any unrelated journal append,
checkpoint advance or ordinary work. A capacity wait preserves both
obligations. A recorded mismatch whose target has left
selection stays verifiable on the checked head against the target's
retained header and rows in the same domain. A replacement at the
same h, P and Net may collect once on a different mined sibling with
positive exact signed collateral backed in P. Require only the closed
checks in 08 §6.5. Authenticate the entire bounded sibling stream,
its puzzle and mining grant in P, and reconstruct through the named
comparison. Skip transaction execution, nested filings and any
execution-dependent suffix totals. Public proof validity and
branch exclusion are independent of collection. Work proves no time
of circulation. Censorship, another filing or loss of P can prevent
payment. The filing itself is charged in full on either completed verdict.

### Policy 1 replay, samples and disputes

At zero bond repeat all one-unit restrictions including slots and
bytes with the **actual frozen schedule**, never a replanned scale.
Require one comparison when there are rows and full replay of both
sides of every row by every validator. No collection. With positive
backing use the preceding private comparison draw. Keep the four
original samples and apply the same stratum formula independently
to **each** nonempty outcome (family, e). Under this profile fix
the fraction at 1/32 and minimum at 1, so take max(1,ceil(z/32))
of z without replacement. Keep independent fresh private choices,
persist across restart, never signal choices by fetching and check
all or wait if randomness fails. For each chosen row check both
endpoints by 03 including the causal choice of every ID.

Reserve the 03 sum with one packed load per endpoint, and choose
the largest q≤min(m+n,SamplePairs) fitting CheckBudget for the q
most expensive pairs plus all mandatory auxiliary work even on
revert. With rows require at least one pair. If necessary use a
larger validator or wait. Local shortage never changes validity.
At r=1 with all 32 enabled add 31+2 positions to 49. On launch
layouts add 15728783763456 to 9745555992576 for 25474339756032
local check units per pair.
At r=2 with every high factor 2 add 66 positions for a total of
57163609810944. On the 320B layouts at r=1 add 1261575987534336
to 1094192613478384 for 2355768601012720, above the ordinary
1120000000000000 even alone.

```text
ItemDispute = 3:u16, block:Hash, item:ItemResult, path:ListProof
index       = R × (comparison + m − 1) + position
```

Apply the full public proof procedure above, adding before subtracting
in widened arithmetic and checking the index against item_count.
Authenticate the mined target and branch, exact historical rules,
trial or migration, frozen Plan, delay, View where applicable,
seed, Draw, row bytes, context, endpoints and exact list path
before expensive scoring. A proof takes 34 + row bytes + 19 +
32 per sibling, at most 64 siblings. Envelopes are 2654 bytes for
old kinds, 3168 for factor 1 outcomes and 131168 overall. For an 08
filing recover the same proof from the authenticated sibling under
its closed predicates. Replay only the named job on **both** layouts.
Regenerate from the seed and row coordinates under the original
generator after preflight. Never accept supplied reference data.
Any wrong history ID suffices even with the same verdict. Equality
rejects only this complaint. Charge both performed jobs in full.
Retain public relay, exclusion, grant and collection rules.

Select the proof format by pin. When the pin's child rules are policy
0, every reachable target is policy 0. Keep ItemDispute 2 and its
2648-byte bound there. Under policy 1 admit up to 131168 bytes and
select the format from the target's checked header. Check a proof at
its target's own pin. A checked ancestor seen from a later pin is
`wrong-branch`, an unknown target `missing-data`. Bound ItemDispute 3
before any target lookup: at most 131168 bytes, the stored kind fixed
by the position (kind 25 from 1544), score domains, history counts
1..64 or 1..16128 with IDs below 154880, an exact version 1 path and
coordinates that fit the index for some R with 1544 ≤ R, position < R
and R dividing the path count into at least the named comparison
count. Migration comparison 0 requires a 1544-row path and index equal
to position. Refuse a malformed complaint whatever target it names.
A well-formed complaint about a target that is not installed is
pending. Reach an uninstalled sibling only through the 08 compact
filing. Deduplicate by (block, flat index) after binding to the
retained row.

Hold one local reservation per dispute through selection, check and
record. The ledger holds its largest phase, never two amounts. It
covers both endpoint models and, at a generated position,
the named job's scratch, sized from the band alone without the seed
or generating the job. A staged target's selection holds only the
proof buffers. For an unstaged retained sibling target take the
reservation before reading the record. Hold the retained input's load
bytes, then grow in place for the history clone and the manifest read,
then for the larger of the replay plan and the sibling decode
workspace, each before use. Retain the claim from selection into the
check, where the reservation grows once more for the endpoint loads.
Admit each growth against the dispute's one host sample less every
other live reservation. A short or contended host is a local wait reported before
any record is touched, never a verdict.

Process timely evidence through descendant 24 before pinning.
On mismatch remove the reversible block and descendants irrespective
of filing. A proven fault after pinning stops advancement. Undo the
associated levels, observations, capacity, frozen schedules,
attempts and awards together. Preserve proof knowledge across undo.
Rebuild from the selected branch as under Finality and recovery.

## Delivered capacity

Training intake follows delivered compute. No fixed position, byte or
edit cap, staged ceiling or capacity vote applies. Registration,
scoring, edit, growth and byte allowances derive from timely useful
deliveries on the checked branch and retarget by at most one step per
delivery window, independently of per-block work. Work-only blocks continue
through a drought.

Keep four independent u64 exponents on the checked branch, initially
zero. For resource i use k_i(X)=2^e_i through X. S governs score work
and slots, D changed data and application, P positions, R registration.
Subscript P denotes positions, bare P still denotes the parent. There
is no last rung. These powers have no relation to the RandomX key
height. Use exact mathematical bounds per 00, including for thresholds
and ratios. Never store a shifted limit in a narrow counter.

For t=144,288,... at defaults take disjoint DeliveryWindow heights
ending at t, including idle and transition blocks. Apply the update
once after checking t+Finality and processing timely exclusions, before
the next start. Thus 144 closes at 168, first new start 169 and first
landing on those start terms 186. Record one observation per checked
height. Keep its original denominators when a preceding window closes.
Use heights independent of local pin timing. Keep window origin,
observations, settings DeliveryWindow,
DeliveryUp, DeliveryDown, Finality and all four histories across switches
and splits. Rollback restores them and all starts. Derive from replay,
outside State, including at initial sync.

For each i freeze its start multiplier on A. At regular landing use
u_i=k_i(P), x_i=min(u_i,k_i(A)). Otherwise x_i=u_i. Preflight each
registration with P=A and x_i=k_i(A). Registration group and admission
counters alone keep kA=k_R(A) even after a cut. Recheck actual payloads
and totals at landing under x_i. In the following price formulas
u=u_S and x=x_S. Let panel(X) be 03's worst price at that model,
with 05's fixed loss and generation reservations and 512 packed graded
jobs of length 256. The following limits are derived, never signed hints.

```
unit          = ScoreUnit
base(x)       = unit × x
slots         = min(x, max(1, (base(x) div panel(P)) − 1))
keep(P)       = 2 × panel(P) + 1073741824 + service(P)
budget(x,P)   = max(base(x), keep(P), promised(P))
ScoreBudget   = budget(u,P)
```

In slots use signed subtraction or return 1 for a quotient below 2.
service(P) is the maximum price of one 32767-input 14 job including
load over all 16 heights ending at P, or the whole history including
genesis if shorter. Use each original layout and rules even when
there is no live claim. A missing height leaves the check pending.
This maximum already covers the 10 §4 protected subset
in this catalog. Preserve its separate rights and proof checks.
promised(P) is the greatest 08 bounty test_cost_units among unsettled,
unrevealed records in P with P.height+1 ≤ reveal_by, zero if none.
A successful reveal releases that reserve for the next block.
Preserve the historical inputs
and their contracts. This floor keeps existing claims and a minimal
comparison serviceable after decay. It never grants extra slots. Require
regular work plus regular position costs ≤ budget(x,P) and the total
block charge ≤ ScoreBudget. Enforce the separate forward test below.
All inputs to the block ceiling are frozen in P. Check the historical
contracts still exercisable in its child before
any child debits, transactions or new quotes. A new bounty uses the
opening ScoreBudget only and first enters promised for the next
height. A sibling filing uses the same common-parent envelope.
Never count an unused reservation as delivery.

**Policy 2.** Preserve all four clocks, frozen registration limits
and landing minima. Track branch maxima from genesis, including
source coordinates and layouts. V is the largest L+J(32767) over
installed releases. B here is the largest L+A over installed and
accepted intermediate endpoints. Exclude unelected page candidates.
Retain both across switches, undo on rollback and rebuild on restart.
Use 03 prices and p(X)=panel(X)+8A(X) with panel the stored maximum
including load. Apply these limits at registration and landing.

```text
E           = 84672 + RevealBytes + 56
T(P)        = p(P) + 4 A(P)
slots       = min(x_S, max(1,(base(x_S) div T(P))−1), (1048576 × x_S) div E)
keep(P)     = 2 p(P) + 4 A(P) + 1073741824 + V
budget(x,P) = max(base(x), keep(P), promised(P), 3 B)
ScoreBudget = budget(u_S,P)
```

Use signed subtraction. The byte limit can yield zero. No auxiliary
reserve increases slots or useful delivery. Pages and standalone
repairs earn no delivery points. Continue all work-height clocks.

### Policy 1 difficulty and evidence

Keep a level d[k] for each registered family and one evidence
scale r. On first activation initialize levels and scale to zero,
with no answer observations. Keep the delivery clock and all
existing windows. Use 10 on registry changes. On a switch hold
the prescribed initial Plan through that height. Thereafter at
X=t+Finality after all timely exclusions and the four ordinary
updates derive the next Plan. Use the resulting checked layout
and rules through X. Freeze on each anchor for starts
X+1..X+DeliveryWindow. Keep the initial Plan until the first
update. No author, grant, registration, opening or later parent
can change it for a live trial.

Run the four ordinary delivery updates at every X, transition or not,
then the Plan update on X's installed layout, rules, service history
and updated k_S(X). A successful enablement or registry change at h
installs the prescribed Plan (levels carried by family ID, new IDs and
scale zero, everything zero on first enablement) and clears the answer
records. If h is itself a boundary X it consumes that update. The next
one is the following window's X. A transition at X−1 still has its
update at X on the new terms. Every other scheduled outcome leaves the
clock unchanged: membership-only rule data, a failed or rejected
activation, a failed preflight and a lost migration. A due update at
X is then processed once on the installed path. A successful migration
that changes the layout keeps the clock and its evidence. Only the
price of a later update reads the new layout. A policy downgrade is
invalid. Under policy 0 there is no clock.

Use one observation at most **per family per surviving height**.
On a positive-scale regular landing at the level being tested
for k, use only M[0]. Count successes in jobs i=0..15 in
that family's band at e=d[k], the only band at zero and the
higher one thereafter. Require at least OutcomePass=12 of
OutcomeProbes=16 to qualify for k. Use committed verdicts checked
by 05 and the ordinary validation route. No estimate from private samples.
Extra edits and prefixes add nothing. Idle heights, wrong levels
for k, absent or disabled panels, migrations and transitions
cannot qualify. Missing required history suspends validation.

Probes and useful delivery are separate series. A surviving, credited,
positive-scale regular landing with D=0 still supplies its checked
M[0] record, while its useful delivery stays zero. A record holds
exactly one observation per enabled family in increasing ID order,
each at a level below 8, failures included. Any other record is
invalid. A landing whose evidence is locally unavailable stops
validation as unsupported. It never counts as idle.

For each enabled k test the two complete consecutive delivery
windows ending at t and t−DeliveryWindow. Require at least
OutcomeHeights=96 distinct qualifying heights **in each** at
its current d[k]. Require active policy 1 and identical registry,
scoring, tokenizer, step rules and limits throughout both windows
through X. Ignore changes in base membership, View, model, scale,
author and levels of other families. On a break wait for two new
comparable windows. Never reuse heights from a lower step.

For a proposed level vector l set Kₛ=k_S(X) and B=ScoreUnit×Kₛ.
Test positive powers of two y through
min(OutcomeMaxScale,max(2r,m)), where m=2 if any enabled level
is positive, 1 otherwise. Exclude y<m. Derive 05's exact bands
at y and l. Write P(y,X) for 03 Pᵣ on X and E(y) for Eᵣ below
on that schedule. Require representable Plan, counts, lengths,
jobs and totals, all enclosing limits and

```text
Kₛ ≥ y+1
(y+2) P(y,X) + 1073741824 + service(X) ≤ B
(y+1) E(y) ≤ 1048576 Kₛ
```

Representable includes the reserved stream: with R(y) the rows per
comparison at y, require (y+1)×R(y) items and (y+1)×E(y) bytes each
to fit u64, equality allowed. A candidate exceeding either does not
fit, so the search continues at the next lower power of two.
Return the largest fitting y, zero if none fits. Evaluate as
in 00 even for large exponents. This reserves in principle the
baseline and y+1 children. Other resources and actual work bind.

Start l=d. Visit enabled entries in cyclic registry order starting
at zero-based enabled index (t div DeliveryWindow) mod M. For
each qualifying entry below 7 try raising just its level in l
by one. Keep the change iff a positive scale fits with all
changes kept so far. Continue after a miss. Finally install l
and its largest feasible scale. Use per-class factor totals and
update by the changed entry only. At most 14 scale checks per
visit plus the final search, no generated jobs. A tentative
unrepresentable schedule does not fit.

A cut can set r=0 immediately. Neither failures, inactivity,
capacity cuts nor an upgrade lower an earned level. Weights do
not track levels. Common capacity can still delay a step or
reduce everyone's sample. Demand and work difficulty retain
their separate rules. Derive outside State. Restore the selected
branch's exact observations, levels, scale and frozen Plans
on undo. Undo discards a branch, never demotes a surviving step.

**Timing check.** With all 32 enabled in shadow from origin,
unchanged launch layout and successive doublings, Kₛ reaches
2,4,8 at 168,312,456. First positive start 457 lands at 474.
Heights 474..576 give 103 possible observations. With 96 for a
family there and 96 in the window ending 720, and room at Kₛ=32,
advance it at 744 for start 745 and landing 762. Start 744 keeps
its old level. With only 95 in either window hold that family
even if all others advance. Use the existing clock on activation.

### Policy 1 live limits

In the original capacity formulas **panel always means P₀** for
keep, promised protection, recovery and the post-decay minimum.
Do not enlarge those floors for optional work. For a regular
trial replace only the slots calculation as follows. Price its
frozen schedule on P. At registration preflight with P=A.

```text
rows_bytes = 80248 + sum_b quota[b] (43+1024 f[b])
Eᵣ         = rows_bytes + RevealBytes + 56
slots      = min(x_S, max(1, (base(x_S) div Pᵣ(P)) − 1),
                 (1048576 x_S) div Eᵣ)
```

Sum the derived bands b at their own factors, empty at zero
scale. Use signed subtraction. The byte term can give zero slots.
Use the full Reveal maximum (65536 at defaults) and fixed
quality, credit, gain and after fields.
Keep list prefixes, delay and transactions in BodyBase, registration
groups separate. Check actual BodyBytes, BlockBytes, payloads, part
counts and all individual limits independently.

Keep k_R(A) for enrollment rights. At landing x_i=min(k_i(A),k_i(P))
for each resource. Require actual regular work plus regular positions
within budget(x_S,P), all work within ScoreBudget at u_S. Sum actual
small-panel work plus the full 03 outcome increment once per
evaluated endpoint on its own layout, n+1 for n>0. Include all
auxiliary work even on revert. Keep D, P and R restrictions
independent. On each growing prefix at registration and settlement
also require two worst passes of the frozen schedule on the result,
one position and the higher protected service charge within the
same forward ceiling. Preserve the original separate one-unit
post-decay test on P₀. Repeat compatible forward checks at posting
and transition under 10. A stalled schedule can leave only payment
blocks until replanning or recovery.

### Useful delivery

Derive observations from the checked sequence at b. Apply them only
after the window's checking lag. Use the same rule for fully replayed
zero-bond regular work and for funded regular work under the sampling
and dispute assumptions. Take only comparisons with strictly positive
05 **quality** D. Neither the growth charge nor the shrink credit
changes D. A credit-only win earns no delivery.
Use the following exact inactivity tests for all meters.

Use 03 effective coefficients (signed q×s for dots, rounded direct
reads for the other weights). Zero means integer zero after that
conversion. Exclude MTP, bypassed layers, disabled experts and their
router and bias rows. If the entire embedding, final gain vector or
output matrix is zero, all logits are identically zero under 01. Count
no words on that model. For each remaining main layer:

* If all effective post_attention_layernorm gains are zero, omit the
  entire feed-forward including dense, shared and routed matrices,
  router and correction bias. RMS gives zero for every input. Both
  bias-free input projections, their product and the down projection
  give zero, irrespective of routing. In any layer omit an individual
  dense, shared or routed network if any one of its three matrices is
  entirely zero. Keep enabled slots in the eight-way selection with
  zero count for each such expert. Omit the router and bias when
  all enabled routed networks are thus zero. With exactly eight
  enabled slots always omit correction biases. They can only reorder
  the same eight, with uncorrected weights and exact sums in 03.
* Similarly omit self_attn on all-zero input_layernorm gains. The
  value path is zero from empty state in both attention kinds, even
  with biased gates or index selection. For either zero-gain case omit
  the associated hc pre and post rows (0..7 of fn and base, 0..1 of
  scale). Keep the Cmix part, which can still mix residuals.

Apply the tests separately to each actual S endpoint. For ordinary
changes use the final model's mask before counting words, addresses
or registrations. Recompute affected masks including unchanged tensors
when gains, flags or other dependencies change. Never decide inactivity
by the routes or prompts sampled, a trainer's claim or an implementation
heuristic. These are sufficient tests. They do not detect every
equivalent computation. They never reduce gross charges or validation.

* S. Take the union of endpoint **indices** of those comparisons.
  Count the baseline once if used and a shared prefix once. For each
  such model multiply the number of loss and graded forward positions
  prescribed by the actual draw (sum actual job lengths under 03,
  no packing) by the following conservative count per position.
  Call the count C(X) on model X. Use the 03 Pactive list without
  the input lookup. Count only nonzero effective coefficients that
  survive the masks above, including the output head. For
  routed feed-forwards take the sum of the eight smallest such expert
  counts among enabled slots in that layer, plus the shared network
  once. Include surviving enabled router rows. Sum over endpoints. This subset
  of regular work excludes zero extensions, loads, generation reserves,
  speculative passes, repeated baselines and auxiliary jobs. It needs
  no private routing trace. Cache only with all mask inputs.
* D. Take the ordinary destinations of those positive-quality edits.
  For each, compare the live parent word carried through this block's
  structural maps (positive zero for a fresh word) with the final word.
  For this observation only, quantize two snapshots on the final layout:
  the mapped parent without any ordinary writes, and the final model
  with all writes. This avoids dependence on who changed a neighboring
  scale first. Never substitute these snapshots for live B or score
  endpoints. Require a changed 03 decoded integer x **and** a changed
  effective coefficient after complete group requantization. Use signed
  q×s for dots and the exact 03 rounded direct read for direct weights.
  Call each surviving logical word a productive word. Include enabled experts
  here regardless of which eight win. No credit for movement, deletion,
  allocation, flags, recipes, sources, unchanged neighbors of a changed
  scale, signed zero or changes lost to rounding. For **each ordinary
  operation** let w be its number of productive words and v its actual
  encoded F bytes. Replace has four per supplied value. LowRankAdd
  has four per left and right element plus four for scale. Copy and
  Zero have none. Sum min(4w,v) for D. Exclude counts, framing and
  recipes. No unused bytes from one operation can support another.
* P. Count the union of final 02 (logical tensor, local chunk index)
  addresses containing a productive word, before the encoded-byte
  minimum. A productive Copy or Zero can earn P and R but no D.
  No extra count for old fields, reads, Config, repeated use, tile
  aliases or separate authors. Conflicts preserve these bindings.
* R. Count contributing signed registrations with a productive word.
  Separately count productive destinations. In accepted then operation
  order take the first productive word in 04 traversal per productive destination
  and count distinct resulting P addresses among those first words.
  This discounts fragmentation inside one field. Use the larger of
  the two normalized fractions below. Never credit mere enrollments.
  R measures registration workload. Splitting at field boundaries
  can increase it without adding authors or improving the result.

All other contributions are zero. No amount paid, burned, tipped,
locked, returned or paid to oneself enters any numerator. Common
control cannot be inferred from keys. A pool's actual qualifying work
counts once. No test establishes causal value per coefficient, private
training cost, elapsed hardware time or unseen gain. Test effective
padding and routing concentration under 15.

An expected model changes none of the four formulas. Count only the
landed net edit under the existing tests, including its baseline on
the new draw. Never add the previous delivery again. No units for
the link, private handoffs, failures or the number of group members.
Faster private training at the same net delivery may leave capacity
unchanged or allow decay.

At each height use that height's **live** u_i as denominator multiplier,
even for an older start. With B=2^32 here only, define
`points(n,c,i) = min(B, floor(B × n / (c × u_i)))`.
Compute exactly before rounding down. Use PayloadUnit for D and
PositionUnit for P. For R take max of points on contributing entries
against Registrations and on productive destinations against
04.Operations, both at u_R. For S use the following denominator in
place of c × u_i. Freeze it from the checked parent **before** the
block, independent of the selected edits, bond, draw and old start.

```
loss = 940 × 160 + 60 × 2048 = 273280
recovery = base(u) < keep(P) + panel(P)
denS = min(base(u), 2 × DeliveryUp × loss × max(1,C(P))) if recovery
       else base(u)
pointsS = min(B, floor(B × n_S / denS))
```

This proposed rule restores room for growth when the base cannot
cover ordinary forward service plus one more worst panel. Including
that panel avoids stopping at exact coverage or negligible headroom.
No extra slot, work budget or numerator is granted. Once covered,
ordinary pricing resumes. Check live u even if x is smaller.

At the proposed settings a positive-quality comparison from P
includes at least loss × C(P) in actual S. If C(P)=0 and the other
endpoint also has zero count, both have zero logits and cannot
improve quality. Thus a single qualifying comparison in recovery
from P earns at least B/16 even with sparse coefficients and the shortest
graded jobs. 128 such heights suffice to double, 144 supply at
least nine equivalent heights. This holds at every representable
size. For a fixed layout and steady service, sustained delivery
can therefore raise the base past the forward requirement after
any cut. Allow the lag and new starts. It does not guarantee a
qualifying edit or enough D, P, R, data, funding or hardware.

Accumulate each meter separately, including partial deliveries, at
most B per height. Update each resource independently as follows.

* total ≥ DeliveryUp × B increases its exponent by one.
* total < DeliveryDown × B decreases it by one unless zero.
* Otherwise leave it alone.

The proposed settings are 144 heights, eight equivalent full heights
to double and four to hold. This counts reachable fractions across
heights without making a tiny model fill an arbitrarily large unit.
Where sustained useful activity cannot use 1/18 of its denominator,
that resource cannot double on this workload. Grow in smaller useful
steps or change the workload. No votes, timings, fees or hardware
claims. After nine empty windows from an aligned 512 with no pending
update allow 1320 heights including finality to reach one.

### Policy 1 useful delivery

On the same union of endpoint indices of positive-quality regular
comparisons, add exactly 8192h obligatory input positions per
retrieval outcome of factor h to that endpoint's actual loss and
graded positions before multiplying by C(X). Require real complete
prompts even on early stops. Keep every mask, original denominator,
cap, lag and D, P, R rule. No other outcome input, padding, output,
thinking, scripted reply, generator or checker charge, serial multiplier or
reserved slack earns points. No extra credit for repeated endpoints,
credit-only comparisons, migration or auxiliary jobs.

At launch with all 32 enabled, r=4, every high factor 4 and
u_S=128 take six positive comparisons, seven
endpoint indices each with C(X)=197897824 and 404352 original
positions. The added 128×(8192+32768) gives 5647232 positions
per endpoint. With the ordinary denominator, per-height S points
go from 26104540 to 364579364. Over 144 such heights this is
0.87522 versus 12.22348 equivalent heights rounded for display,
a cut versus a rise.

With only retrieval off use 31 shares of 1/496 and add zero
positions. For example take r=2, all high factors 2 and u_S=x_S=32.
R=2536, Pᵣ=2912993241005056, Eᵣ=1712208. Even six positive
comparisons using all six slots give 104418161 points per
height at those same position and coefficient counts, only
3.50089 equivalent heights per window. S halves. Test stalled
growth, repeated content, selective omission and oscillation
on the actual approved mix.

### Delivery vectors

* In isolation eight unit heights double only their resource. Seven
  hold, four hold, four minus one point halve above one. Sixteen
  half units double. Check truncation per height, overfull clipping,
  distinct R denominators and rollback through 168. Switches, None,
  size-only gains, reverted jobs and late inputs give zero. Compare
  the same eligible regular edit at zero and positive bond for equality.
  On 10B with k_S(A)=32 and u_S=16 use three slots at x_S=16.
  In reverse keep three slots and price the observation against 32.
  Change each other exponent independently, including a cut in R.
* For an arithmetic input take two launch endpoints, every counted
  coefficient nonzero, no bypass or disabled rows, actual loss plus
  graded lengths 273280+131072. The scoring numerator is
  2×(197898336−512)×404352 = 160040761860096. At u_S=1 this gives
  954680330 points. With the rest idle, 35 such heights hold, 36
  double. One productive registration with one destination at u_R=1
  gives max(1073741824,65536) points. One effective Replace word in one
  position at u_D=u_P=1 gives four and 131072 points respectively.
  The same positions with twice u_P give half the position points
  without changing any other fraction.
* Add a disjoint 98304 by 512 vocabulary LowRankAdd with rank 64x_D
  (when representable), zero factors and scale on +0 beside a qualifying
  repair. Charge 50331648 cells, 768 tiles, 3221225472x_D products,
  25296896x_D+4 value bytes and one extra Use. Paid fee rises by 100.
  All four observations stay identical. Repeat with unchanged Replace,
  signed zero, sub-quantum change, unchanged Copy, dormant extension,
  disabled and draft writes, self tips and a larger unused reserve.
  Test a scale change affecting unwritten neighbors. Split two writes
  within one quantizer group. If the second leaves the first value
  quantized to its original zero, credit only the effective second word.
* Two distinct effective Replace words in one chunk give eight D bytes and
  one P address, whether pooled or split (all quality gains positive). Two eligible authors can
  supply two R entries. Two improving comparisons on one draw count
  three S endpoints versus two for one pooled comparison. A duplicate
  source or a second registration alone adds nothing.

* On all 13 launch main MoEs set every post-attention gain to
  effective zero. Alongside a separate qualifying repair alternate
  constant 1 and 2 in all 33 networks per layer by unit rank-one
  deltas. Charge 1287 operations, 337379328 cells and products,
  5148 positions and 5276700 factor and scale bytes before framing.
  Add zero to all observations compared with leaving the networks
  zero. In particular omit 92012544 coefficients per endpoint even
  before the router, and never award 1349517312 D bytes. Repeat on
  dense layers, with gains 2^−18 (x=64, direct read zero), and
  after one gain becomes 2^−16 (x=256, direct read one). Also
  test changing only correction biases beside the repair with eight
  and nine enabled slots. Test stale mask caches in both directions.
* On an active 4096×2048 matrix change every effective word with a
  rank-two update. Award at most 49156 D bytes versus 33554432 for
  Replace. With only one productive word award four. Add a large
  unchanged Replace or a no-op rank update and require no increase.
  Test productive Copy and Zero separately. Invalidate an attempted
  overrun of the gross limits even if delivery would be zero.
* At 10B take x=u componentwise, (S,D,P,R)=(16,8,2,1). Replace
  2340 entire routed gate or up matrices (896×2048), plus 16 fields
  of the next. Use consecutive 32-row groups and one productive
  Replace per rectangle. With all words productive, both 2341
  rectangles and a split into 65536 field writes give 17179869184
  D bytes and 65536 P addresses. Each uses one author. The first
  gives B/4 R points, the split gives B. Eight such heights give
  two versus eight equivalent heights. Check the different fees.
  At paid rates the two fees are 235100 and 6554600. The first
  stays at one and the second doubles R.

### Charges

For policy 2 use the 16 [coverage rules](16-safety.md#coverage-and-availability).
For each exact (manifest,tokenizer,scorer,generator 1) let k be
the parent's contiguous checked passing prefix in 34, zero if absent.
Require k≤N. At landing require N−k≤4 independently of any simultaneous
page and execute that tail on the loaded child at A per test. Record
through N on acceptance, omitting zero. Never reuse orphan coverage.

Allow one optional ordinary page only for N>4, from=k<N. Supply the
complete canonical 02 Manifest and exactly the target-minus-P
nonsynthetic Chunks once each by increasing digest. Verify lengths,
hashes, layout, fields, bounds and synthesized zeros without external
retrieval. Count complete encoded Chunks in chunk_bytes. Independently
limit the supplement to one live PayloadBudget and add that allowance
to BlockBytes only with a page. Charge the structural replacement
against P including removed, reshaped and remapped addresses, config
and old and new bytes, no vocabulary exemption or Copy reads. Fit
the aggregate position and raw-byte caps. Every validator executes
min(4,N−k) consecutive tests from k. Require U=0 on each and advance
by exactly that count. A page grants no installation or edit rights.

For n>0 sum actual common panels over endpoints 0..n, A per
uncovered test on each accepted child and all regular position
charges. Otherwise regular work is zero. Require this sum within
budget(x_S,P). Add page work (one cold L, A per executed test and
its replacement positions), each migration with its candidate tail,
both historical L+A jobs of each 59 comparison plus its live baseline
job exactly when run, 53 causal checks, 55, bounties and other
auxiliary work exactly once including on failure. Reserve all three
59 jobs before comparison. Count simultaneous page and landing work
separately and each position charge once. Require the total within
ScoreBudget and both applicable switch ceilings. This is the policy 2
sum. The displays below apply to policy 0 and 1.

Under policy 1 apply the scheduled 03 charges and the additional
byte test in [live limits](#policy-1-live-limits) before admission.
Keep the aggregate bounds below even if some slots go unused.

Every per-unit coefficient below comes from the 04 and 06 tables.
For intake use these effective bounds, evaluated before decoding
large bodies as well as after reconstruction.

```
04 per-unit limits       = 04 coefficients × x_D except
                           Operations, Uses, DeclarationBytes × x_R
ChangedChunks            = PositionUnit × x_P
ChunkBytes               = 2 × 262144 × ChangedChunks
BlockProducts            = ProductUnit × x_D
PayloadBudget            = PayloadUnit × x_D
BodyBytes                = BodyBase + 1048576 × x_S
                           + sum(RegistrationBytes × kA for registering starts a≤h≤c)
BlockBytes               = HeaderBytes + BodyBytes + PayloadBudget
```

Derive each x_i for the maximum possible landing at h from ancestry, using
u_i if there is none. For the header-only preflight use u_i in place of
x_i as upper bounds for landing only. Include the original allowances
of all active registration groups even when larger than u_R. On None use u_S for body allowance. At activation
there are no registration groups. The 1 MiB per unit allows each
slot's Reveal, row list and fixed Accepted fields, with ordinary
transaction, delay and framing space in BodyBase. Apply each distinct
registration group's own limits irrespective of who lands. Enforce
the framing and streaming rules on the sum too. 04 bounds apply to
each opening and the selected aggregate. Use checked aggregate counts
including each occurrence of reused bytes. Limits are inclusive.

Preflight dimensions, deterministic job allowances, operation footprints,
bytes and limits before scoring. Reject a profile without a deterministic
bound. Use checked u128 raw 03 work, one unit priced as a multiply-accumulate.
Under policy 0 and 1, for n selected edits and their common panel require

```text
positions = sum over regular edits and attempted migration of (|D| + |R| + Cfg) from 02
regular = 0 if n=0 else sum_{i=0..n} cost(panel, M[i])
work = regular + 1073741824 × positions
       + sum cost(each migration, bounty and dispute evaluation)
work <= ScoreBudget
```

This display omits the policy 2 uncovered child executions, coverage
page and evidence jobs and could give zero work on a page-only block.
Under policy 2 use the regular and total sums at the start of this
section with both ceilings.

For n>0 include the regular baseline once, one complete evaluation per accepted
child, loads and manifest hashing per evaluation, full per-kind guard
maxima, causal contexts and simulated continuations. Sum W(l) exactly
with 03's 64× output reservation. Use the 256-position packing bound
only where 05 permits it. Include both migration sides, all 08 bounty
pairs and each 14 dispute prefix as one causal job, no serial generation
surcharge on that job, and each adjudicated 08 §6.5 pair at 03 item cost.
Charge prescribed work even on revert. A cache hit,
early stop or branch outcome cannot discount it. No scoring debit for
an unused reservation. No reference-token conversion or per-call ceiling.
A scoring transaction must independently fit transaction and scoring caps.
Before a local proof check require the pair to fit the target ScoreBudget.
Bound unsolicited proof work separately under 08 §6.5.

- Apply 02's charge sets. D includes every declared ordinary destination and every
  address on either side of added, removed, reshaped or remapped tensors,
  even unchanged zeros, plus any other changed address. Apply only
  the 02 global H exception for proven unchanged vocabulary tiles.
  Merge by logical name and local index. Count distinct Copy sources R
  separately even in D, plus differing BlockCfg entries and one for
  changed global H. Reject undeclared ordinary changes.
  Apply ChangedChunks per candidate and sum selected transitions
  including migration without cancellation against the same block limit.
  Bound raw old+new D bytes (zero on an absent side) plus one length per R
  and none for Cfg by ChunkBytes per block. 04 StructuralCells
  exemptions do not reduce these charges. Under the 02 256×256 vocabulary
  tiles one production vocabulary column touches 605 tiles, 1210 for both
  matrices. Fetch 02 patches by verified target
  digest difference, exchanging tiles as ordinary Chunk records under 11.
- Check every 04 cap per payload and sum low-rank products against
  BlockProducts. Sum encoded EditPayload lengths against PayloadBudget
  even if cached. BlockBytes bounds header + body + payloads + required
  detached non-model action witnesses, counting each occurrence. Count
  SignedTx and proofs in the body once. Earlier registration lists were
  charged at their own heights. No detached action witness is enabled
  in this format. For 08 §6.5 retain at most one sibling
  and its ancestor context independently bounded by the original caps.
  Apply 10's staging limits to the union of attempted transactions.
- Require count ≤ BlockTx and each declared limit ≤ 08.TxUnits.
  Enforce 07.FeeLimit, action and VM limits independently.
  Check the complete delay only for a used trial, including when needed
  by the bounded sibling. No discount for sampling.

At launch one maximum panel costs 131437182843904. A full fixed-shape
Replace touches 8666 positions. Two panels plus that work cost
272179412334592 raw units (check 2×panel + 8666×2^30). Five panels
plus 4096 positions cost 661583960730624, requiring four slots even
though the work alone fits one price unit. Reprice each growing prefix.
RandomX is independent of ScoreBudget.

### Cost of chaining

For **one** group landing and no other edit use n=1 at any multiplier.
Every full validator checks the complete package, applies one net
payload and checks all 1544 rows (at most 70984 bytes before count).
At two launch endpoints with no auxiliary work a positive bond gives
q=1, 49 sampled positions on both models. Using 03's F at 160, 2048,
256 and 8256 gives respectively 33728728320, 440682823680,
54022883328 and 1811370734080. With 607627264 packed bytes per
side reserve **9745555992576 local check units** for the pair.
At zero bond replay both full panels. For a dense launch Replace
the production bound above is **272179412334592 raw units**, within
UnbondedBudget. Producers and complete audits always check it all.
In both modes include one used delay (17179869184 steps), the
work puzzle check, hashes, signatures, state and availability.
None of these figures includes a second sibling or auxiliary jobs.

As a byte check, take a steady launch layout, one new conditional dense
registration, one earlier conditional dense landing, installed Single(Hybrid)
authors, no sponsors, bounties, Tx or transition. Use 04's minimum
Recipe example with signed rebase=true (same lengths). At maximum
history lengths the body bound is
`2+1+101802+1+1+1+32989+3667+2+70984 = 209450` bytes.
Here 32989 includes six hashes, three u64s, the delay and edit count.
Add 2199737025 payload bytes for a package of at most 2199946475
bytes (2099 parts at that bound), then 591 or 3997 header bytes.
No component depends on how many private steps produced the edit.
The 12 sampler retains its partial check and archive trust boundary.

At equal, steady multipliers k the following **separate ceilings**
show competing load. They do not all have to be attainable together.
At defaults the two registration groups allow 4k candidates each,
even on a rowless block. Each option takes one or 33 bytes inside
the existing bounds. No registration lookup for a prediction.
At landing compare at most one expected hash to P.model in a valid
block. Keep original group rights through cuts. Bound actual bytes
before allocating.

| k | Registration entries | Body MiB | Detached GiB | Launch slots | Rows at slots |
|---:|---:|---:|---:|---:|---:|
| 1 | 8 | 65 | 4 | 1 | 1544 |
| 64 | 512 | 2144 | 256 | 64 | 98816 |
| 4096 | 32768 | 135200 | 16384 | 4096 | 6324224 |

With n selected regular edits apply all n, check 1544n rows and
charge n+1 endpoint panels plus positions. At most one can have
expected=Some. At launch with no auxiliary jobs a bonded validator
samples min(n,4) comparisons, up to 38982223970304 local units.
Reprice for other layouts and jobs. At 320B and x_S=4096, slots
are 194. A full validator has no constant byte or total work bound
independent of capacity and model growth.

### Packing checks

These are computed cases under one formula. They confer no eligibility
by size. Write x=u for equal multipliers on all four resources, fixed uniform layouts from 02, disjoint whole
owners across authors, one Replace per destination region across the
model, no auxiliary work. Charge each position once and all worst
panels. A pool can instead sign the whole change as a single edit,
paying for just two panels plus the same positions. All tests on
actual positions, prefixes, scores and obligations still apply.

| Layout | x | slots | Full panel and position work at slots | base(x) |
|---|---:|---:|---:|---:|
| Start | 1 | 1 | 272179412334592 | 720000000000000 |
| 10B | 32 | 8 | 22763479443670272 | 23040000000000000 |
| 320B | 512 | 23 | 367369383862036480 | 368640000000000000 |
| Same model | 8192 | 389 | 5889600296364235264 | 5898240000000000000 |

At 320B, x=256 permits 274877906944 ordinary destination cells,
too few for a full Replace. The capacity limits allow growth from
start in one edit with a sparse useful write. Adding 320209490910
cells costs K=62492095, so at se=0 and floor demand the edit needs
D≥62496390. Grow H, grow the 17 existing local
widths, append 29 layers, widen 46 feed-forwards, grow both axes
in 34 linear layers and seven in 12 sparse blocks including MTP.
Allocate 256 more slots in each of 43 MoEs. Then enable all 11008
and clear 29 bypasses. This gives 22290 structural operations from the
unaltered starting shape. The direct map charges at most 321309317854
structural cells and 1285237271416 field bytes. Without Copy the
position union is at most 8666+4894921+47=4903634 including Config,
hence at most 20484736700697344 work with both worst endpoints.
For this child W(l)=16897805118 + 11 × (4176p + 33792s).
Through 32767 sum p=134201344 and s=65056768. Including load
5255972160524288 gives service=5840009595110594. Forward reserve
is 2×15088062602465024 + 1073741824 + service = 36016135873782466.
Both fit separately. Test exact equality and one below. At x=512
the same list plus 63105 full destination writes fits all size
allowances. Opening a batch proves neither utility nor routing health.

After decay to one on that layout, unchanged for 16 heights without a
larger promise, ScoreBudget=36016135873782466 versus base(1) of
720000000000000. A sparse backed comparison can fit. A whole Replace
needs at least x_D=512, x_P=256, x_R=1 and space for two panels and
4894921 positions. At worst this costs 35432006607805952 raw units. Test all limits after auxiliary jobs.

For a fixed-layout dense Replace changing every effective coefficient
with all main owners active and no zero-path exclusions, subtract MTP. At launch omit 27350304
words in 431 fields, leaving 522563168 words in 8235 fields. At
320B omit 7432592416 in 113423, leaving 313326811966 in 4781498.
With defaults these are the minimum **qualifying** heights to double
or hold in one window, all other observations zero. Assume identical
live multipliers throughout. Compare pooled and split routes to the
same endpoint with the same effective words all supplied by Replace.
Data and positions give identical totals. Fees, admissions and scoring can differ.

| Layout and u_D=u_P | Data double / hold | Positions double / hold |
|---|---:|---:|
| Start, 2 | 33 / 17 | 64 / 32 |
| 320B, 512 | 15 / 8 | 29 / 15 |
| 320B, 1024 | 29 / 15 | 57 / 29 |

These are arithmetic tests conditional on gains, checking, funding
where required and enough distinct live authors. They do not predict
continuous dense wins.

**Keyless launch.** At fixed launch size take one fully replayed dense
Replace per height with one author per edit, every eligible main word
effectively changed and no masked main networks. Use the maximum loss
and graded counts above and nonzero counted coefficients on both sides.
At most 272179412334592 work including 8666 positions fits 300000000000000.
Use no grant, bond or score proof. Replay all 1544 pairs. At live units
one, the S,D,P,R numerators are 160040761860096, 2090252672, 8235
and one registration (the destination fraction is smaller). The points
per height are 954680330, 2090252672, 1079377920 and 1073741824.
A filled 144-height window at these terms gives 137473967520,
300996384768, 155430420480 and 154618822656 points. All four double.
A funded copy of the sequence gives exactly the same observations.

From genesis, heights 18..144 offer 127 landings. Test the first
100 work-only starts landing at 18..117, all other observations zero.
With the same ideal inputs except the zero first baseline, first S
is 477340165. Totals are 94990692835, 209025267200, 107937792000
and 107374182400. All exceed 34359738368. Check the update at 168,
new terms at 169 and first possible landing on them at 186. Do not
assume 127 consecutive dense wins. At the start-101 snapshot only
100000 can have matured, below the 268800 paid fee on 2678 Uses.
Recheck actual gains, lengths, funding and inclusion in a chain run.
At constant higher terms, 144 such deliveries hold S,D,P,R at
8,16,8,8 respectively (each total at least four and below eight
equivalent heights). Growing allowances never
enlarge the zero-bond exception. Measure both modes separately.

The paid edit count also depends on evidence. On one draw the
quality differences D telescope. Ignoring the nonnegative growth charges
only raises the bound. At default Floor the 05 utility range plus even
the whole initial pruning allowance permits at most
floor((525.25×2^32 + floor(549913472/1281))/4295) = 525246100
individually paid gains, before uncertainty and practical limits.
This bound follows from retaining the test. It puts no step count on
a pool run, growth list or the number of weights represented by a gain.

### Policy 1 packing checks

Use all 32 enabled, a common high factor h for this table,
sufficient prior scale and windows, steady service and the
indicated layouts. k is the smallest eligible score power
with x_S=k. Slots are ceilings before positions, other
resources and auxiliary jobs.

| Layout | r | k | R | h | Pᵣ | Eᵣ bytes | Slots |
|---|---:|---:|---:|---:|---:|---:|---:|
| Launch | 0 | 1 | 1544 | 1 | 131437182843904 | 145840 | 1 |
| Launch | 1 | 8 | 2104 | 1 | 1282446778629120 | 743360 | 3 |
| Launch | 2 | 16 | 2664 | 1 | 2433456374414336 | 1340880 | 3 |
| Launch | 2 | 32 | 2664 | 2 | 3610961153686528 | 1914320 | 5 |
| Launch | 4 | 128 | 3784 | 4 | 11919893527919616 | 5976560 | 6 |
| Launch | 8 | 1024 | 6024 | 8 | 43019998952946688 | 20982320 | 16 |
| Launch | 32 | 32768 | 19464 | 32 | 661903366334970880 | 303692720 | 34 |
| Launch | 8192 | 17179869184 | 4589064 | 126 | 773921170243569843200 | 298496309680 | 15981 |
| 320B | 1 | 512 | 2104 | 1 | 107503534384910080 | 743360 | 2 |
| 320B | 2 | 2048 | 2664 | 2 | 294376662773796608 | 1914320 | 4 |

For a mixed launch case at r=2 keep retrieval at 1 and every
other high factor at 2. Pᵣ=3375497683467264, Eᵣ=1848784.
At k=32 five slots remain. Recompute the full schedule on any
change of enabled set. No slot calculation can replace the
actual work check.

At launch r=1, two worst endpoints and 8666 positions charge
2574198603905024. At k=8 four passes leave 630212885483520
before positions or auxiliary charges. At 320B and k=512 the
old 23 slots become 2. For the one-edit conditional dense byte
example in Cost of chaining, r=1 gives 2104 rows, at most
677768 row bytes plus a two-byte count. Hence body ≤816234 and
package ≤2200553259 bytes (2099 parts at the bound). Use positive
backing. The maximum row still needs only the two factor-126
histories. Even a generated row in a large registry resolves by
position with no additional family bytes in the proof.

At positive scale the telescoping quality span is at most 525.3125 nats.
Including all initial pruning credit and setting growth charges to zero
for the upper bound, the default packing bound is
`floor((525.3125 × 2^32 + 429284)/4295) = 525308599` gains.
This limits payments on one draw. At the context limit extra
capacity can still buy breadth and slots. The scale cap bounds a draw,
never the delivered resource multipliers.

### Forward capacity

For policy 2 at every growing prefix X at registration, landing,
posting and activation take V′=max(V,L(X)+J_X(32767)) and
B′=max(B,L(X)+A(X)), retaining larger earlier prefixes. Require
2p(X)+4A(X)+1073741824+V′ within the live parent ceiling. Repeat
the minimal change below after decay to one unit on X with enlarged
maxima. Preserve standalone 3B′ in the resulting budget. Check 58
and 59 filing room, all 14 protected 53 rights, bounties and other
historical guarantees independently. Use 10 §6 for migration.

Under policy 1 also test the scheduled panel on each resulting
layout as specified in live limits and 10. The post-decay test
below always uses the small panel.

For each growing prefix at registration and landing, and at 10 posting
and activation, require two worst panels on the resulting layout plus
one position and the greater of service(P) and the same job there
to fit budget(x_S,P). For 10 include migration
work and check each path under §6 there. Each surviving bounty ceiling
must fit individually under its historical terms even after decay.
Never reapply the opening divisor. Keep the largest historical
single-item proof verifiable under its originating rules. Check each
protected filing's signed bytes and billed units alone under 10 §4.
An adjudicated sibling consumes its actual pair charge in the replacement.
The pair fits the original panels and hence the common-parent budget.
Other jobs can displace an improvement or each other. Check the actual combined sum
at settlement even on revert.

Require a minimal regular change to fit also after decay of every multiplier to one at
the resulting layout. The price floor then uses that new layout.
Reserve one charged position, both lengths of the shortest field of
an allocated slot=None rank-one tensor (at launch 24 bytes total),
and a 76-byte one-cell Replace (5 bytes outer framing including
rebase, 24 for Op, 47 for minimum Script Recipe with one-byte names
and optimizer `none`). Require TextBytes≥4 and room for declaration,
authority, proofs and rows. A vote cannot supply missing intake
capacity. A panel reservation cannot supply an improving edit,
hardware, availability, an auditor or funding.

### Recovery vectors

**Large fixed layout.** Use 02's 1T dimensions but 8192 allocated,
enabled slots in each of 43 mixtures including MTP. The extra 171097
slots cost 5507073 words each. This gives 1942344662718 words,
29638383 fields and 1006143023 manifest bytes. For a conditional
growth test from E=4213 use one quiet strict start with (x_S,x_D,x_P,x_R)
=(256,2048,1024,8). Allocate in order, enable, then make one useful
one-cell write. 342195 operations fit 524288. Even old plus new
2942445656355 cells fit 4398046511104. The union is bounded by the
new field count plus 43 configurations, below 33554432 positions.
With panels 18941522008744960 and 34578259289173248 the total work
bound is 85343798891647232. Assume steady old service, no larger
claims or other jobs. The child forward price below fits the same
base separately. From S=1000100993637 the addition of 942243669081
cells costs K=8284, requiring D≥12579 at se=0 and floor demand.

Now hold the new layout steady for 16 heights without a larger promise.
With service=31990194031442242, keep=101146713683530562 and
keep+panel=135724972972703810. At full density C(P)=4649055934−2048.
A pair over 404352 positions gives n_S=3759708473823744. With x_S=u,
compare the following per-height calculations.

| u | base | slots | denS | pointsS |
|---:|---:|---:|---:|---:|
| 1 | 720000000000000 | 1 | 720000000000000 | 4294967296 |
| 64 | 46080000000000000 | 1 | 20327895135457280 | 794367780 |
| 128 | 92160000000000000 | 1 | 20327895135457280 | 794367780 |
| 256 | 184320000000000000 | 4 | 184320000000000000 | 87607557 |

Without recovery 128 gives only 175215114 points, about 5.87454
equivalent heights in 144. With recovery even just the loss portion
on two such endpoints gives 536870912 points at 64 or 128. Test
sparse parents down to one counted word as arithmetic inputs, zero
parent with a productive child, shorter graded draws, equality at
keep+panel, one below it, old starts and undo. From one with steady
qualifying single comparisons and no pending cut, eight consecutive
doublings reach 256, enough for score headroom. From an aligned
window beginning at height 1 of this exercise, process the eighth
at 1176, register on new terms at 1177 and land at 1194. At 256
this single-pair
workload alone then earns less than four equivalent heights and can
fall back. Test the actual interval for new registrations and landings,
including any quiet run and the 17-start flush after growth.

For an actual size test at that start, leave D,P,R at one. On the
steady 8192 layout allocate and enable slot 8192 in main layer 3,
then change one main norm.weight cell by Replace. Require a strict
quiet interval, a real gain and backing. With the minimum recipe
these three operations take 96 payload bytes and a 60-byte declaration.
The append adds 5507073 cells at K=1. Require D≥4296 at se=0 and
floor demand. Charge 84 new matrix fields, 257 router
fields, one bias, one norm and one configuration, in all 344 positions
and 156327940 raw field bytes. The manifest grows to 1006145905 bytes.
The new worst panel is 34578350707774592 and service 31990284338270529.
Work is at most 69156979364135296. Forward reserve 101146986827561537
fails at 128 by 273144030975 and fits at 256. Test both boundaries.

**Funding.**

Separate payment liveness from training. After decay check the 76-byte
envelope only for representation. From zero, 01 requires three tensors
even to change a logit. At 10B two loads alone cost 328472471240704
above UnbondedBudget=300000000000000. No cheaper draw fixes this.
On the unchanged 320B example the floor remains about 50.02 ScoreUnits.
After growth report the post-decay price, next dense limits, grant
requirement and independent hardware and coverage needs before signing.

Remove the last funded scorer at 10B. Even with work-only author fees,
require continued rowless payment blocks if remaining operators can
check history and due work. Reject keyless 10B scoring. At peak without
tips accumulate 10050000000 free principal for one lock plus separate
08 funding and fees. At 25000000 per BlockPay the principal alone takes
402 matured payments to that owner. For a fresh payout with
no installed auth use 08 §6.7's 404096 first-use limit and reserve,
B=1 and no tip. With 2172000 storage the total is 10052576096.
403 matured payments leave 22423904. One fewer is short by 2576096.
Test a final payment still immature, its unlock, a funded grant
included then, and earliest use in its child. Check zero or insufficient backing on either snapshot
and later return, independently of actually finding an improving edit.

## Availability, fork choice and rollback

Fetch the header, body, ancestor registrations, payloads with recipes and
operations, witnesses, relevant seals, openings, receipts and novelty
history, active and activating rules, scorer, base catalogs and guards,
model inputs, state and dispute preimages. Rebuild reproducible outputs
locally. Fetch larger objects in bounded 11 parts. Optional 04 optimizer
inputs are never required. For each requested header, body or payload
check the hash of the supplied bytes against the requested ID before
relying on any fields or errors. Discard a wrong copy and retry,
even if oversized. A matching payload digest with a false signed
length invalidates the opening.
Missing required bytes are pending, including during an 08 §6.5 filing.
An authenticated package that contradicts its header's individual
object commitments proves a defect. Reject authenticated malformed data
or a result that disagrees with replay. A scheduled transition can validly record
Failed. Headers alone schedule fetching. Neither invalid nor pending
blocks contribute work. Reconsider delayed bytes.

Among fully available checked tips for this genesis, Net and split choice
extending the local checkpoint, choose greatest **chainwork**, then least
raw tip ID. Sum each fully checked block's own W once, from zero at
genesis. A shorter heavier chain can win.
Gain is a local statistic with no fork weight. Reapply the same order on
arrival of new data and on exclusion of an invalid suffix.
Rank eligible checked tips before checking the winner against the
local checkpoint. A stopped candidate supplies no eligible tip. A
winner that does not extend the checkpoint stops advancement under
Finality and recovery and keeps the published history.

Use replay reasons `wrong-branch` for a different parent, `changed-draw`
for a different View or panel and `missing-data` for pending bytes.
Use `invalid-registration` or `live-author` for skips.
Use `parent-result` for an unequal P.model and `parent-position`
for a dependent opening after position zero. Use
`conflicting-write` or `capacity` for invalid selections. Use
`expired-unopened` for a trial ending without acceptance and `missing-stop`
for guard exhaustion. Diagnostics are outside NBE.

### Finality and recovery

Under policy 2 a later behavior opening at any age is a new
transaction. It leaves the target pinned if already final, preserves
prior votes, tags and unlocked pay and cannot collect producer
backing. Apply ordinary finality separately to its verdict, repair,
funding and each release of funds. A false score still follows
the exclusion and stop rules below.

Genesis starts pinned. At selected tips h..h+Finality−1 an origin h is
reversible. Process admitted proofs before moving the checkpoint, including
on arrival of descendant 24 at defaults. An unverified announcement cannot extend
the window. After Finality checked descendants pin the block, payments
and edits. Honor each origin's window in order. Never skip an unfinalized
ancestor. A fork may replace all descendants of the checkpoint. A superior
checked history contradicting it or a proven error at or below it stops
advancement. Preserve evidence and report the conflict for explicit
recovery. No automatic deep reversal or late debit. This local finality
assumes timely propagation. First sync compares complete available
histories from genesis before pinning depth. A trusted snapshot imports
that trust boundary.

Select no new tip while an admitted proof is unprocessed. Process
queued proofs in admission order, then replace an excluded selected
tip once with the best remaining checked tip. Under a finality
conflict select nothing. Exclude a proven mismatch as soon as its
comparison completes. A verdict waiting on a local journal stays
queued and is persisted before another head is published. A late
verdict preserves the checkpoint and restores the same stop on
replay. A filing records proof knowledge, while settlement stays with
the filing's branch.

Explicit recovery offers these choices. Keeping the selected history
keeps the checkpoint. The alternative's first block after the shared
block and all its descendants leave selection for good, and a child
of the declined history is refused when staged. A different
contradicting history is a new stop. Choosing the superior history
moves the checkpoint down to the shared block and declines the
stopped suffix. Selection then publishes the best remaining checked
tip as an ordinary replacement, and the checkpoint advances along it
under Finality. Undo restores everything listed below. Payments,
edits and rewards in declined blocks are never applied again. After a
proven error at or below the checkpoint only the verified prefix is a
checked history, so keeping the selected history is refused as
unverified. Choosing the prefix moves the checkpoint to the parent of
the disproven block. That block stays excluded with its evidence, and
selection follows the best checked tip without it. Record the choice
durably and apply it at the next start before following any peer.
Without a recorded choice the stop persists across restarts.

For a funded lock at 509 the last reversible tip before pinning is
532. A mismatch processed with the 533rd block before pinning removes
509 through that tip. Only a replacement at 509 can collect. A fault
after pinning stops advancement. An honest lock returns at 534 and
awards unlock at 609. At startup a first success at 18 has no
collectible bond and requires full checking.

If scoring hardware leaves, omit registrations and improvements.
Empty ordinary blocks remain valid, with payment, due events, BlockPay
and difficulty unaffected by capacity. This assumes remaining operators
can validate history and service any unavoidable transition. For d
empty-window halvings allow d×144+24 heights from a boundary with
no earlier pending adjustment. For each resource separately at an arbitrary tip with exponent e,
a window pending finality and the partial window can each still raise
it once. Thus (e+3)×144+24 further heights suffice in a total drought.
Use the tighter actual history on replay. The smaller model does not
return. One large panel may remain unaffordable. RandomX departures
can stretch wall time independently or halt discoveries entirely.

Undo to the common ancestor. Restore model, minimum, rules, votes,
all trial contexts, signed model conditions, live author
indexes, delivery windows and all exponents, score checks, deposits, novelty, views, due events,
receipts, nonces, facts, locks, balances, awards, rates and issuance
state together. Preserve fraud evidence. Recompute affected windows
and work, revalidate orphaned transactions and publish the selected
suffix atomically. Never reuse eligibility across anchors. Read a
detached block's body under its own checked envelope version and
settled rules, the successor grammar for a successful activation's
own body, with its edit list bounded by its recorded slots. Then try
each of its transactions at the winning branch's next height.

```text
Checkpoint = v2, Net, genesis:Hash, height:u64, block_id:Hash, chainwork:u128,
             lookback_start:u64, lookback_root:Hash
```

For 12 use the 00 ordered root of NBE (height:u64, block_id:Hash)
from lookback_start through the anchor inclusive. Start at or before
the earliest required ancestor for work, median, gain, r, A, live
trials, views, unprocessed delivery windows and reversible windows. Verify consecutive links and
recompute from authenticated prior context, falling back to genesis.
Store the last Window+Median success heights (or all available), Q
and r even through a long drought. Authenticate the last processed
delivery index and every exponent by replay (from genesis if needed), or explicitly
trust them at the 12 boundary. The bare model or State cannot prove them.
No State leaf holds a policy 1 level, scale, Plan, record, comparability
boundary or frozen trial, so rebuild them by replay and start the
lookback of an active branch at genesis. For the next work check retain
the parent work and at least max(Median,4) recent timestamps through
the parent, or all back to genesis if shorter. Keep the corresponding
headers for each required branch and rollback point. Also authenticate
and retain the ID at key height k for each puzzle needed in that lookback, on a reversible
branch or for the next prepared key when known. Extend the lookback
through the earliest such k. A retained ID alone does not authenticate
its ancestry.

Keep undo and full original inputs for at least
max(Retain, Maturity, Finality+1, TrialBlocks+Finality) blocks. Extend
through old liabilities, live seals, all dependent exams, claims,
bounties through reveal_by, service and 14 disputes, each plus rollback.
Pin migrations and active readers. Rebuild novelty, proposal and provider
key indexes from authenticated history including failed receipts. Archives
retain full replay inputs. Pruned nodes must reacquire missing data before
child validation, undo or replay. Bind snapshots and model requests to
height and ID. A puzzle and a path alone cannot establish settlement.

## Network measurements

The founding network started without devnet or public testnet results,
so these measurements are open and are made on the running network.
Before each test publish network and hardware assumptions, tail percentiles,
stale rate, backlog, independent participation, coverage, inclusion,
profitability and storage criteria. Report distributions including failures
and measure without project operators. An unmeasured or failed measurement
is an open risk, and any change it calls for goes through 10 within the
parameter ranges. No measurement changes block validity.

1. Test the first block, every subsequent adjustment, key changes,
   tenfold rate changes in either direction, bursts, droughts and peak
   rewards. Include drift saturation and skewed timestamps both isolated
   and in runs. Report elapsed time and blocks to recover. Group
   miners and pools by actual control. Count one independent operator
   per distinct nonproject controller of template selection and payout.
   Report shared control of these roles separately. Measure work shares
   (sum W by class divided by total W), concentration, stales and
   convergence without project operators. Count as outside dedicated
   hardware any specialized mining equipment or dedicated mining fleet
   available from other networks, including rented capacity. Inventory
   equipment able to switch and measure sustained complete hashes per
   second on this configuration. Compare its credible redirectable
   capacity with the independently controlled honest rate excluding
   those same machines. Count unknown control and equipment
   adversely in upper bounds. Report a dominance risk if outside dedicated hardware
   reaches half the work in any measured window, could match independent
   honest capacity on redirection, or evidence cannot exclude dominance.
   Require independent production, contribution, checking and drought
   profitability under the published 15 assumptions. Compare payment,
   registration, proof, opening and improvement inclusion against attempts
   under contention, withholding, rebates and collusion.
   Measure sustained complete hashes per second on the 03 laptop,
   the Apple silicon machine and a consumer gaming desktop. Divide
   each rate by the desktop rate on identical templates in each mode,
   separately per VM mode at thermal equilibrium, alone and with
   scoring. Report exact machine configurations and power limits.
   Include light and full checks, peak memory, energy,
   cache and dataset rebuilds, reorgs across keys and cold sync. Publish
   minimum independent participation and laptop/desktop ratio thresholds
   before tests and report whether both pass.
   InitialWork, WorkMin and WorkMax are set at genesis. For a new
   founding measure the sustained aggregate rate of participating
   miners on this puzzle. Size InitialWork for BlockMillis at that
   rate (960000 at 1600/s, 6000000 at 10000/s). Check exact success
   probability `floor(2^64/W)/2^64`. Test the floor after departures and
   the ceiling on influx. Require recovery with the actual retarget lag.
   Publish final settings and pins before open mining with no privileged
   window, allocation or producer list.
2. Require earliest credible private delay completion after a head start
   to follow common-prefix convergence at s. Separately require the slower
   of burial and honest delay, plus full scoring, assembly, propagation,
   retries and mining, to fit through b with measured margin. Here b−s=13
   nominal intervals (7800 s), burial 2 (1200 s). At 17179869184 steps,
   14.32 million/s beats nominal burial. Reserving 600 s to mine, 480 s
   for cold scoring and 120 s for transfer leaves 6600 s before other
   overhead (about 2.60 million/s needed). That estimate counts from s.
   It does not supply time on the final P. With a changing parent
   the final application, baseline and all dependent prefixes, automatic
   grant check and signing where needed, and nonce search can have only one random interblock gap.
   At one draw per block sustain at least 28.64 million aggregate delay
   steps/s on average, with independent serial chains. Test unattended operation, grant exhaustion, keyless fallback,
   competing pool templates, restart, wrong payout and revocation as well
   as overlap and the fraction of hash time lost to preparation. Measure competing
   templates and live-parent readiness separately from the delay. Cold parallel verification
   alone in 120 s needs about 143.17 million/s aggregate. Test actual
   gaps, private leads, speculative work and a distinct or malformed
   sibling. Two such proofs in that allowance need about 286.34 million/s.
   Delay and ScoreUnit are set at genesis. Run 03's complete
   cold replay on every class of producing machine.
3. Test sampled, full and auditor paths, migration, maximal auxiliary
   jobs, late failures and proof relay before pinning. Measure effective
   independent checkers c and collection probability q conditional on
   detection. Use 15's miss rate by comparison count, check budget
   and stratum, including all competing candidates. Test 96 independent
   quarter audits of every comparison and bursts through 24 descendants.
   Require measured assumptions supporting
   p×V < (1−p)×q×L for escape p, fraud value V including side profits
   and net loss L. Test 05 leakage, novelty, poisoning and unseen panels.
4. Measure sustained storage, availability after publisher exit, replay,
   rollback, missing bytes, partitions and conflicting checkpoints.
   Test sustained full-width changes, hostile sparse writes, simultaneous
   registrations, recovery after withholding and a sibling, including
   concurrent delay generation for new starts. At 16 MiB/s even the
   4 GiB single-unit payload allowance takes 256 s per copy. At 320B a
   1.283 TB dense change every 600 s needs over 2.13 GB/s per replica
   before overhead. Test the fixed-cost sampling path independently.
   Require timely availability and audit coverage under 12 and 15.
   Publish measured degradation if delivery outruns independent replay.

### Backlog and recovery matrix

Require a separate pass on each 03 launch machine at all multipliers
one. Publish reproducible blocks, competing inputs, stock hardware,
SSD, network, offered rate, deadlines and measured margins per role.
Test these cases separately, including five cold replays each within
480 s and steady arrival every 600 s without growing backlog. Require
proof processing before pinning under the 15 reaction test, successful
exact undo and recovery, and no skipped checks. Record any failure.
Treat the 64 GiB pruned exercise as a separate storage test. Publish
the larger disk actually required for saturation. Do not claim that a
64 GiB machine sustains it.

* Fill both registration groups, four entries and 16 MiB per start
  (include the exact group fill in Registration vectors), 65 MiB
  body envelope, 4 GiB detached ceiling, 32768 positions, gross product
  and legal declaration maxima, worst legal authorization and late failures.
  Test the launch convolution rotation separately for maximum declaration size.
  Include cold and steady dense launch changes on each height, maximum
  compatible Tx, events and auxiliary calls, publication and scoring
  as producer, contributed edits and independent full validation.
  In a separate case use conditional entries including skips in both groups. Test
  uninterrupted predictions beyond retention, a miss, an identical
  replacement, competing children and rollback. Compare restored
  admission to replay from genesis without fetching
  any provisional objects. Test the one-gap final check on P.
* Retain a second independently bounded package for a first-position
  filing, with its own ancestry, work, prefix and delay. Exercise
  both outcomes, a proof delayed until descendant 24, reorg and
  reacquisition of the oldest required input under the full 12 pins.
* Remove scoring and storage operators. Check the first rowless
  block including maximum registration traffic and skips, outstanding
  pre-cut starts, mandatory activation and all delayed events after
  contraction outside FeeLimit. Test maximum origin fan-out and
  coincident maturities, locks and refunds. With 389 paid authors
  retain 389 facts and up to 389 separate author credits and matching
  events, even at smaller later capacity. Test both a remaining
  producer and the loss and later recapitalization of the last grant.

Repeat as a separate qualification at each reported higher load on
scaled validators, producers and archives. At equal multipliers 8192
two registration groups permit 65536 entries and 256 GiB even without
rows, body envelope 270368 MiB, detached allowance 32 TiB on a landing.
Exercise unequal peaks, old terms during a cut and simultaneous sibling
retrieval. A cut cannot erase old obligations. Require measured recovery
of service at the stated load and report any inability to keep up.
Run the bounded sampler and archive-disagreement tests independently.
These are deployment measurements. No measured result sets a chain cap.

## Parameters

### Shared parameter table

For policies 2 and 3 start from the 176-row inventory below with all fourteen
answer rows inactive and applicable tiny overrides. Set the single
06.Version triple to (8,8,8). Require Pool.policy=3 on production or 2 on
tiny and test networks, in each case with OutcomeEnabled=0. Fix SampleNumerator=1,
SampleDenominator=32 and SampleMin=1. Add exactly seventeen fixed
rows with value=low=high. Bind the six monetary values under 07
before publication. Require 193 distinct entries in complete encoded
order (13287 bytes with prefix `01 00 c1 01`) and verify all joint predicates.
The tiny founding profile, for test networks only, binds
UpgradeBootstrap=0 and UpgradeStreak=1 instead of the two 10 values.
AuthorVesting and the other sixteen rows occur only in this founding
table, never as an optional row. The optional 175-row AuthorVesting
variant and its `author_vesting` definition flag are superseded by
founding safety and retired. No prepared or earlier table carries the
row, and no upgrade adds, drops or changes it.

| File | Keys and values | Unit |
|---|---|---|
| 06 | CoveragePage=4 | entries |
| 07 | AuthorVesting=1 | flag |
| 07 | ReviewBlocks=2016, VestStep=4383 | blocks |
| 07 | VestSteps=6 | entries |
| 07 | SafetyFundBps, SafetyFinderBps | basis-points |
| 07 | FinderMinimum, RepairPayment, AuthorPledge, ReporterPrincipal | units |
| 08 | SafetyCommits=4, SafetyOpens=1 | transactions |
| 08 | SafetyLifetime=32 | blocks |
| 10 | UpgradeBootstrap=52560 | blocks |
| 10 | UpgradeStreak=3 | windows |
| 14 | StableMax=4032 | blocks |

On prepared networks include the [additional rows](#policy-1-registry-delta)
below before sorting and hashing, even while disabled.

This appendix defines the format-1 ParameterTable as the sole numeric
settings inventory.
Keys are (decimal file number, case-sensitive name). Expand exactly the
enumerated rows below and the owner rows designated for import. Each
key occurs once. Check references against their owner, without serializing
aliases. Reject missing, unknown, duplicate, inconsistent, unexpanded or
unsupported entries and failed joint constraints. No implementation selects
its own value within a range.

```text
ParameterTable = v, rows:list<Row>
Row            = file:u8, name:string, value:u128, low:u128, high:u128,
                 unit:string
```

Hash as `H("parameters", NBE(ParameterTable))`. Name and unit are
nonempty case-sensitive ASCII tokens of at most Label bytes each. Do
not encode file prefixes in name. Use plain integers (no separators,
expressions or annotations). Use the exact unit tokens in the inventory.
Here ms means milliseconds, units means NACRE base units, 07 and 08 work means
08 transaction units, units-per-million-work means base units per
1000000 transaction units, work-per-byte means transaction units per
byte, raw-work means 03 units, ticks05 means 05 raw gain ticks, percent
means integer hundredths of one whole. Only 06 InitialWork, WorkMin and
WorkMax use work for block puzzle difficulty. Neither is 03 raw-work.
08 work-per-byte and fuel-per-work also refer to transaction units.
Sort the row set by complete NBE bytes and reject a repeated key regardless
of other fields. Use unsigned magnitudes. For signed settings in other
files encode value and both endpoints with the same bias of `2^63` after
checking each lies in the i64 domain, using `signed-` before the unit.
Represent rational settings by separately named numerator and denominator
rows. Digests, enums, algorithm definitions, shape tables, distribution
vectors and other structured rule data are committed by their owning
formats under 10. Type widths, fixed enum codes, domain tags, structural
arities and constants intrinsic to those algorithms are part of the format.
Ranges are inclusive. `fixed` means low = high = value. On mainnet 07's
issuance rows and reward object are immutable. Changes to other consensus
values require 10. The wire caps on ParameterTable itself are fixed.

Expand the 06 table below one row per Name, including its fixed registry
caps. Expand every Name in 04 and 07 Parameters using the unit indices
below. A numeric singleton is fixed. Include the four 05 entries below.
00–03 supply no independent tunables. Their format, algorithm and object
bounds and the rest of policy 0 bind through RuleSet.formats and typed
rule data. Use the actual 01 and 02 profile including tiny for trace
networks. No shape, per-object maximum, illustrative count or engineering
target generates a row through inference.

| File | Name | Value | Low | High | Unit |
|---|---|---:|---:|---:|---|
| 05 | ExamDelay | 2 | 2 | 2 | blocks |
| 05 | LossMargin | 42949673 | 0 | 4294967296 | ticks05 |
| 05 | GradedMargin | 21474836 | 0 | 4294967296 | ticks05 |
| 05 | StrictMargin | 0 | 0 | 4294967296 | ticks05 |

Import all rows of 08 §10, 09 Parameters, 10 Parameters and 14 Parameters
with their ASCII tokens, numeric values and inclusive endpoints.
11, 12 and 13 contribute zero rows. In particular require 08.TxUnits=8000000,
10.lock_in_threshold=90 percent fixed and 14.dispute_window=16 blocks.
Never import aliases for Finality, Retain, Floor, ZScore, ChangedChunks,
ScoreBudget, BaseMin, FeeLimit, FeeTarget or ScoreBond. Maintain separate
11 transport and 13 API inventories outside block validity. 15 defines
no independent settings. Compare counts, digest and the full genesis
preimage independently before freezing.

The [format-1 fixture](parameters-v1.hex) holds an earlier, superseded
row set (160 rows). Every profile using [04 Size](04-edits.md#size)
binds GrowthCells and GrowthCellsPerTick as fixed rows alongside
CellsPerTick. These add 67 and 83 bytes respectively. Require both
in the activated rules. Replay historical blocks under their own
pinned rules and prices. The base inventory in file order 04,05,06,07,08,09,10,14
has 20,4,56,29,29,3,11,10 rows (162, prefix `01 00 a2 01`, 11061 bytes).
The old fixture MUST NOT be used with these selectors. Retain the same
ParameterTable codec. Regenerate all rows, source pins, RuleSet,
digests, both genesis records and traces together before freeze. For
tiny traces change only 06 values InitialWork=8, WorkMin=1,
Segments=4, Steps=32, StampBits=8 and FreeBits=1. Never serialize
a subset as a network table. Derived allowances are never rows.
The computed `parameters` IDs with the proposed rows are
`c9d16319da2a598b241be7194657d2c438121086d4c9aa565d041c39834f6897`
and, with just those six tiny overrides,
`1ee6abafa7785c77444ae4f53f248116c3ea282996f05f58293286b45f691223`.
Check the bytes as well as the count. The per-block rule applies to
genesis definitions that commit this rule and WorkMemory. Retain
earlier definitions and their work checks for historical replay.

| File | Incorporated definitions and responsibility |
|---|---|
| 00 | NBE, hash widths, network and fork domains. |
| 01 | Architecture dimensions, admissible growth steps, tensor and tokenizer limits. |
| 02 | Regions, tensor IDs, manifest, chunk, release, patch and position accounting. |
| 03 | Cost coefficients, accumulator limits, quantization and scorer tables. |
| 04 | Payload, declarations, operations, recipe, prune credit and growth charge, indexed below. |
| 05 | Pool and guard bounds, mix, weights, panel size, statistics and draw. |
| 06 | Work, trials, improvements, settlement, finality and registry. |
| 07 | Monetary rule, fees and bonds, indexed below. |
| 08 | Tx encoding, execution units, action, VM, authorization and ledger limits. |
| 09 | Key, signature, witness and transport cryptographic formats. |
| 10 | Rule commitments, migration, voting and activation intervals. |
| 11 | Separate transport inventory for channel, frame, relay, page and bulk part limits. |
| 12 | Proof, snapshot and synchronization limits. |
| 13 | Separate API inventory for request, response and page limits. |
| 14 | Inference tabs, proofs, historical windows and cost limits. |
| 15 | Incentive tests use the originating rows. No independent prices. |

Use the following outer envelopes in addition to the narrower type limits.
Every bounded message includes its embedded objects. Larger logical streams
(model, block history, snapshots and corpora) use independently checked,
bounded pages or parts under their owning specs. Do not equate a page cap
with a limit on the number of stored parameters. No undefined message
type becomes valid through a fallback cap. Implementation-local preferences
and measurements are outside the consensus table. In particular 02
Manifest and Patch, 04 declarations and payloads, and 06 commitments,
registration groups, edit and row lists and bodies stream under their own bounds
even above ListLimit and ObjectLimit. 04 RefBytes inputs are optional
off-chain streams. 06.MessageLimit is the protocol envelope. Smaller
inline, API or IPC limits do not invalidate a block.

### Policy 1 registry delta

The preceding 162-row counts and IDs apply only to the base profile.
In both the prepared and active profiles include the following
**additional** rows unconditionally. Encode fixed rows with equal
value, low and high. Keep ParameterTable 1. In the active profile
also replace the existing fixed 06.Version triple (6,6,6) with
(7,7,7). Require exactly the selected triple. Never add another
Version row. Keep the six tiny overrides and every other key,
unit and range unchanged. Require SampleNumerator=1,
SampleDenominator=32 and SampleMin=1 for policy 1 as a joint check.

| File | Name | Value | Low | High | Unit | Encoded bytes |
|---|---|---:|---:|---:|---|---:|
| 05 | OutcomeEnabled | 0 prepared, 1 active | 0 | 1 | flag | 69 |
| 05 | OutcomeBuild | 134217728 | 134217728 | 134217728 | raw-work | 71 |
| 05 | OutcomeCheck | 134217728 | 134217728 | 134217728 | raw-work | 71 |
| 05 | OutcomeJobs | 16 | 16 | 16 | entries | 69 |
| 05 | OutcomeLongJobs | 64 | 64 | 64 | entries | 73 |
| 05 | OutcomeProbes | 16 | 16 | 16 | entries | 71 |
| 05 | OutcomeMaxScale | 8192 | 8192 | 8192 | ratio | 71 |
| 05 | OutcomeHeights | 96 | 96 | 96 | blocks | 71 |
| 05 | OutcomePass | 12 | 12 | 12 | entries | 69 |
| 05 | OutcomeWindows | 2 | 2 | 2 | windows | 72 |
| 05 | OutcomeWeightNumerator | 1 | 1 | 1 | ratio | 78 |
| 05 | OutcomeWeightDenominator | 16 | 16 | 16 | ratio | 80 |
| 05 | OutcomeMarginNumerator | 1 | 1 | 1 | ratio | 78 |
| 05 | OutcomeMarginDenominator | 64 | 64 | 64 | ratio | 80 |

OutcomeBuild and OutcomeCheck are each per factor unit per
job per endpoint. OutcomeJobs and OutcomeLongJobs count jobs
per scale unit per enabled family in classes 0 and 1. Limit scale
by OutcomeMaxScale. OutcomePass counts required successes in
OutcomeProbes jobs at the current level per family,
OutcomeHeights qualifying blocks per window, OutcomeWindows the
number of consecutive windows.
Weight is the combined outcome allowance in nats per target and
Margin the allowed net loss fraction per stratum. The 05 family
registry, reference tables, length rules and checker grammars are
structured data. No parameter rows per family. Require
OutcomeEnabled=Pool.policy. Only 10 can enable. No derived
level, schedule or local measurement is a parameter row.

Each added row uses 51 bytes plus ASCII name and unit lengths.
Sort by complete encoding. The counts in file order above become
20,18,56,29,29,3,11,10. Both profiles have 176 rows, prefix
`01 00 b0 01`, 11061+1023=12084 bytes. The eight file groups
occupy 1349, 1297, 3768, 1951, 2013, 213, 782 and 707 bytes
respectively, excluding the four-byte table prefix. Recompute the parameters
ID from each complete table. Reject historical fixture IDs and
any prepared/active substitution. Follow 10 for joint regeneration.

### Common inputs from the network definition

The following are compatibility checks on the owning data, not additional
copies in rows. Numbers in this table describe the v0 network. A fixed
architecture value applies to its initial format. It imposes no permanent
parameter-count limit. Check skill shares in the structured pool rules
as exact fractions with common denominator 100.

| Source | Quantity | Value | Range | Unit |
|---|---|---:|---|---|
| 00 | Maximal minimal unsigned LEB128 length | 10 | fixed | bytes |
| 00 | Hash and account width | 32 | fixed | bytes |
| 00 | Main, test, development network IDs respectively | 1, 2, 3 | fixed | network IDs |
| 00 | Initial fork ID | 0 | fixed | fork ID |
| 01 | Context | 1048576 | fixed | tokens |
| 01 | Tokenizer vocabulary | 154880 | fixed | tokens |
| 01 | Selected routed experts per token | 8 | fixed | experts per MoE layer |
| 01 | Shared experts | 1 | fixed | experts per MoE layer |
| 01 | Selected positions in complete pools | 2048 | fixed | positions |
| 03 | Maximum attended including incomplete tail | 2051 | fixed | positions |
| 05 | Text and knowledge | 30 | fixed | percent |
| 05 | Code | 20 | fixed | percent |
| 05 | Math | 12 | fixed | percent |
| 05 | Other languages | 12 | fixed | percent |
| 05 | Instructions and dialogue | 10 | fixed | percent |
| 05 | Tool use | 10 | fixed | percent |
| 05 | Long context | 6 | fixed | percent |
| 10 | Gain signaling threshold | 90 | fixed | percent |

The seven shares sum to 100. A change requires a new 05 policy through
10. The base Pool and policy commit the distribution.

### 06 parameters

The table gives the reference InitialWork. Bind the actual value at
genesis (see Network measurements). At the WorkMin and WorkMax limits the
target interval corresponds to about 1.71 to 469124961184 hashes per
second. These are implied rates at the clamps. Measure actual capacity on the running network.

| Name | Value | Range | Unit | Applies to |
|---|---:|---|---|---|
| Version | 6 | fixed | version | BlockHeader, BlockBody, Commitment and Reveal |
| Rows | 8192 | fixed | rows | ParameterTable |
| Label | 64 | fixed | bytes | each name or unit |
| TableBytes | 2097152 | fixed | bytes | ParameterTable |
| ListLimit | 16777216 | 1024–67108864 | elements | ordinary lists without a tighter cap, except a larger explicit type cap |
| ObjectLimit | 268435456 | 1048576–1073741824 | bytes | single consensus wire object or page unless an explicit larger type cap applies |
| MessageLimit | 16777216 | 65536–268435456 | bytes | P2P message or part, split larger objects under 11 |
| GenesisBytes | 512 | fixed | bytes | Genesis |
| HeaderBytes | 65536 | 16384–262144 | bytes | BlockHeader including score authority if present |
| BodyBase | 33554432 | fixed | bytes | fixed overhead allowance before scaled lists |
| KeyBytes | 4096 | 2048–16384 | bytes | Key content |
| SigBytes | 8192 | 4096–32768 | bytes | Sig content |
| AuthorityBytes | 32768 | 8192–131072 | bytes | Authority content |
| CommitBytes | 9437184 | fixed | bytes | signed commitment per enrollment unit |
| RevealBytes | 65536 | 16384–262144 | bytes | Reveal |
| RegistrationBytes | 16777216 | fixed | bytes | per unit per registering start at one height |
| Registrations | 4 | fixed | entries | per unit per registering start at one height |
| Median | 11 | 3–31 | timestamps | odd width for timestamps and carrying block heights |
| BlockDrift | 14400000 | fixed | ms | upper increment above median |
| WorkMemory | 11 | fixed | blocks | time constant in target intervals for per-block difficulty |
| InitialWork | 6000000 | 1–9223372036854775808 | work | initial block difficulty |
| WorkMin | 1024 | 1–4294967296 | work | lower clamp |
| WorkMax | 281474976710656 | 4294967296–9223372036854775808 | work | upper clamp |
| K | 2 | 2–64 | blocks | checked descendants of the draw block before inclusion |
| TrialBlocks | 18 | 4–1024 | blocks | trial length |
| RegisterBlocks | 2 | 1–32 | blocks | registration length |
| ImprovementBlocks | 1 | fixed | blocks | feedback goal per improvement |
| Segments | 1024 | 1–1024 | hashes | DelayProof ends |
| Steps | 16777216 | 1–16777216 | hashes | sequential calls per segment |
| StampBits | 20 | 8–40 | bits | base work per commitment |
| StructureBits | 4 | 0–16 | bits | additional structural stamp |
| FreeBits | 4 | 1–16 | bits | additional work-only stamp |
| Winners | 8 | fixed | commitments | admitted per trial per unit |
| DeliveryWindow | 144 | fixed | blocks | observation interval |
| DeliveryUp | 8 | fixed | blocks | equivalent full heights to double each resource |
| DeliveryDown | 4 | fixed | blocks | equivalent full heights to avoid halving |
| SamplePairs | 4 | 1–64 | comparisons | local comparison target |
| CheckBudget | 1120000000000000 | fixed | check-work | ordinary scoring allowance per block |
| CheckLoad | 500 | fixed | check-work-per-byte | packed endpoint |
| UnbondedBudget | 300000000000000 | fixed | raw-work | mandatory full comparison and positions |
| SampleNumerator | 1 | 1–1024 | ratio | sampling fraction numerator |
| SampleDenominator | 32 | 1–1024 | ratio | sampling fraction denominator |
| SampleMin | 1 | 1–32 | items | minimum per group per comparison |
| ScoreUnit | 720000000000000 | fixed | raw-work | per delivery unit |
| PayloadUnit | 4294967296 | fixed | bytes | detached payloads per unit |
| PositionUnit | 32768 | fixed | positions | per edit and summed per unit |
| ProductUnit | 4294967296 | fixed | products | LowRankAdd per unit |
| ZScore | 8 | fixed | errors | paired threshold |
| Floor | 4295 | 1–4294967296 | ticks05 | per edit and minimum target |
| InitialTarget | 17180 | 1–4294967296 | ticks05 | starting demand before retries |
| TargetMax | 9223372036854775807 | 1–9223372036854775807 | ticks05 | upper demand bound |
| BlockMillis | 600000 | fixed | ms | work target interval |
| Window | 144 | 12–2016 | improvements | gain feedback median difference |
| BlockTx | 8192 | 1–65536 | transactions | transactions per body including any filing |
| Finality | 24 | fixed | descendants | score dispute window and checkpoint depth |
| Retain | 100 | 32–4096 | blocks | minimum full rollback retention |

DelayProof includes v, the list count and exactly Segments digests
(32772 bytes at 1024, 131 at 4). Genesis, ParameterTable and DelayProof retain v=1. State and
ItemDispute use 2. Use 6 for headers, bodies, commitments and reveals. Check all cross-file bounds and require

```text
WorkMin <= InitialWork <= WorkMax
Median mod 2 = 1
BlockDrift >= (Median div 2 + 1) * BlockMillis
RegisterBlocks + 05.ExamDelay + K + 2 <= TrialBlocks
RegisterBlocks * Registrations >= Winners >= 1
0 < DeliveryDown < DeliveryUp <= DeliveryWindow
UnbondedBudget <= ScoreUnit
Floor <= InitialTarget <= TargetMax
SampleNumerator <= SampleDenominator
Finality < 07.Maturity
Retain >= max(07.Maturity, Finality+1, TrialBlocks+Finality)
08.ExamPosts <= 8
08.ExamPostBytes <= 08.SignedTxBytes
MessageLimit >= 1048646
```

Winners is redundant at two registration heights but binds independently
in longer allowed windows. Keep that test across the start. For an
ordinary group of registrations enforce per-entry **and**
aggregate bytes irrespective of count limits. The last limit covers 11 Data with full content. Keep difficulty parameters
invariant across 10 switches. Check actual authority and witness paths
under 08, including first use, commitment, reveal and the separate fixed MiningProof.
Require space for a minimal improvement with registration at a prior
height, delay, one complete pair, payload and proofs under **all**
enclosing caps. For the one-cell Replace count the full 40-byte
Declaration (13 framing plus one 27-byte Use) under each enclosing
limit. Check the Forward capacity and historical service requirements
before activation. Derived roots cannot exceed their
source counts. Unlock heights and finality windows retain origin terms.

### 04 index

Use the ranges and applications in [04 Parameters](04-edits.md#parameters)
verbatim. Unit tokens and proposed values follow. Names grouped on a row
still represent separate entries.

| Unit | Names and proposed values |
|---|---|
| version | Version 2 |
| bytes | DeclarationBytes 8388608, RecipeBytes 65536, TextBytes 256, LocatorBytes 1024, ConfigBytes 4096, SettingsBytes 16384, RefBytes 1073741824 |
| elements | Operations 65536, Axes 3, Uses 131072, Rank 64, Probes 64, Data 128, Requests 256 |
| cells | Cells 1073741824, StructuralCells 2147483648, GrowthCells 549913472 |
| cells-per-tick | CellsPerTick 1281, GrowthCellsPerTick 5124 |

### 07 index

Use the ranges and applications in [07 Parameters](07-rewards.md#parameters)
verbatim.

| Unit | Names and proposed values |
|---|---|
| version | Version 2 |
| units | BlockPay 25000000, Coin 100000000, Peak 5000000000, CommitBase 1000, CommitUse 100, CommitStructure 100000, ScoreBond 1000000 |
| blocks | Ramp 12960, HalfLife 210000, Epoch 2016, Year 52560, Maturity 100 |
| ratio | ProducerDivisor 8, TailNumerator 1, TailDenominator 100, Adjustment 8, BondFactor 2, ReporterNumerator 1, ReporterDenominator 4 |
| entries | Rates 3358, Checks 7 |
| bytes | TableBytes 65536 |
| units-per-million-work | BaseInitial 1, BaseMin 1, BaseMax 1000000000000 |
| work | FeeTarget 8388608, FeeLimit 16777216 |
| trials | FreeTrial 3 |

The immutable schedule rows with unit blocks count carrying blocks.
Maturity counts all blocks.

## Open

- Verify RandomXRelease and RandomXCommit. Compare known keys, full header
  bytes, all 32 output bytes and boundary verdicts across engines.
  Run the network measurements of work, delay, coverage and economics
  on the running network. Include cold verification, late failure and rollback.
- Independently reproduce the complete table, genesis and traces with
  consecutive payments, success, retry, malformed objects, changed
  views, branch mismatches, missing data and both kinds of proof.
  Rehearse a finality conflict, recovery and a split during a trial.
