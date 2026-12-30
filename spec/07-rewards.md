# 07 Rewards, supply and fees

Status: v8 (conditional exam profile inactive)

Amounts are u128 base units, 100000000 per NACRE. Genesis creates zero.
There is no premine, founder allocation or reserved award. Every unit
enters through the rules below, from height 1 on.
Height h and improvement count I are u64. Every work block settles fees.
Every checked non-genesis block issues BlockPay. Only a regular improvement
advances the improvement schedule. With I=P.improvements call
`reward(I+1, P monetary state)` exactly once on such a block, even with
multiple edits or a zero reward. Otherwise R=0 and copy I, epoch_supply
and tail. This includes all scheduled transitions and interrupted trials.
With T the block's total tips use

```text
cut      = R div ProducerDivisor
producer = BlockPay + cut + T
authors  = R - cut - d
mint     = BlockPay + R
```

Use d=0 except for the founding policy 2 fund allocation below.
Genesis has no awards. A private 06 preview uses the same parent
opening and adds no posting. Take the cut once per carrying block. A remainder
stays with the authors. If R < ProducerDivisor the cut is zero. B in the
fee rules always denotes the transaction base rate.

In all formulas here widen to unsigned `u128` before arithmetic, including
counts and indices. Check inputs, products, sums, subtraction, shifts,
bounds and conversions. Division rounds down. Remainder is nonnegative.
Explicit clamps apply only where stated. Any overflow, underflow, invalid
denominator or unrepresentable result invalidates the transition. There
is no wrapping, partial mint, implicit debt or saturation. The offline
power comparison below specifies its own wider arithmetic.

## `reward(ordinal, supply)`

Supply here is the **branch's monetary state** through the parent. It has
`supply:u128` (outstanding units), `epoch_supply:u128` (opening balance of
the current post-ramp epoch) and `tail:u8` (0 or 1). A call returns the
gross improvement reward R. Carry the updated opening balance and flag from the same
calculation into 06 State. One current balance partway through an epoch
cannot substitute for the opening balance. For random access obtain the
opening from the parent of the epoch's first carrying block and replay the flag
from a checked state.

Count all outstanding NACRE once, including immature awards, collateral,
seal escrow and other locked funds. Exclude burned units, native assets
of other issuers and future rewards. Read P.supply **before** any events
or burns at h and before the current BlockPay. Include all earlier block payments
still outstanding, even those made between improvements. Genesis initializes all three monetary fields to zero.

### Ramp and epoch origin

- At ordinal t=0 return zero without a transition.
- For `1 <= t <= Ramp` pay `R = (Peak * t) div Ramp`. Keep epoch_supply
  and tail at zero. Ordinal 1 pays 385802 units. Ordinal 12960 pays Peak.
  Ramp rewards alone sum to 32402499993600 units before burns.
  Add BlockPay for every work block through that ordinal.
- Thereafter let `i = t - Ramp - 1`, `e = i div Epoch`,
  `offset = i mod Epoch`. Epoch zero covers ordinals 12961..14976.
  All 2016 pay Peak. Ordinal 14977 is the first reduced payment.
  Neither decay nor an epoch boundary occurs inside the ramp.

### Integer decay and tail

The intended real decay at epoch e is Peak times two to the power
`−e * Epoch / HalfLife`. The ratio 2016/210000 reduces to 6/625.
Define the integer rate A[e] as the largest nonnegative integer x with

```text
x^625 * 2^(6*e) <= Peak^625
```

Here ^ denotes exponentiation. This rounds the full expression once.
Generate e = 0 through 3357 inclusive. At 3357 the answer first becomes
zero, so use zero for all larger indices without further exponentiation.
For generation or checking, compare `x^625` to `Peak^625 >> (6*e)` using
exact unsigned 20480-bit scratch (320 little-endian u64 limbs). The right
shift rounds down. Search the closed integer interval [0, Peak] or check
the inequality for x and its failure for x+1. Even (Peak+1)^625 fits.
Reject an out-of-range entry or overflow. Nodes can verify the table once.
There is no consensus floating point, logarithm or recurrence multiplying
a previously rounded rate.

At offset zero take `E = parent.supply`, otherwise take
`E = parent.epoch_supply`. Set `epoch_supply = E`. The rate for a full
tail epoch is

```text
F = (E * TailNumerator) div (TailDenominator * Year)
  = E div 5256000
```

Copy the parent flag. At offset zero set it to 1 if `A[e] < F`. Equality
before the switch leaves it at 0. Once 1, keep it at 1 even if later burns
lower the balance. Return F if the resulting flag is 1, otherwise A[e].
The integer comparison is deliberate. No minimum-unit mint is added if F
rounds to zero. A zero decay rate before the switch still compares with F
at every epoch boundary. Recompute F only from the fixed opening for this
epoch. Changes inside the epoch first affect the next opening.

Year is a divisor of 52560 improvements. No boundary of that count
splits a rate or resets an epoch. There is no calendar catch-up. Total
issuance also depends on the number of work blocks. If the eventual exponential growth exhausts
u128, fail closed before overflow. Preserving this schedule that far
requires a wider amount representation agreed beforehand.

### Genesis reward table

Use this one NBE object, with fields in order. All values use 00. The
formula selector 2 commits to the complete ramp, rounding, epoch indexing,
net opening, comparison, sticky flag, BlockPay and producer split rules. Other values are invalid.

```text
RewardTable = version:u16, formula:u8, coin:u128, peak:u128,
              ramp:u64, half_life:u64, epoch:u64, year:u64,
              tail_numerator:u64, tail_denominator:u64,
              block_pay:u128, producer_divisor:u64,
              rates:list<u128>, checks:list<Check>
Check       = height:u64, reward:u128, closing_supply:u128
```

Check.height encodes the **improvement ordinal**. Require version 2
and the fixed monetary parameters below. The ordered rates have exactly
Rates entries including the zero sentinel. The list
count encodes as hex `9e 1a`. The checks have exactly seven entries
(count byte `07`), in the order below. Use zero tips, no burns and one improvement every twelfth
work block starting at height 12. Check.reward is gross R. For ordinal t
add 11 × BlockPay to the prior closing supply, initially zero. Use this
parent balance in reward(t), then add BlockPay + R for the close at 12t.
The path tests the formula in isolation. Its first payment at 12 cannot
land in the new pipeline. Actual openings use branch history. Keep
this monetary fixture unchanged. A steady 144 successes per nominal day
would consume the ramp in 90 days after filling, versus 1080 at 12/day.
At 52560 work blocks per nominal year the fixed payment still adds
13140 NACRE before burns. Neither cadence is guaranteed.

| height (ordinal) | reward | closing_supply |
|---:|---:|---:|
| 1 | 385802 | 300385802 |
| 12960 | 5000000000 | 36290499993600 |
| 14977 | 4966839386 | 46980566832986 |
| 52560 | 4406178967 | 234387701559024 |
| 841537 | 324599784 | 1706096815870632 |
| 1051200 | 349764749 | 1839673175939808 |
| 5256000 | 1146014682 | 6025535155148928 |

The complete object has 54118 bytes. Genesis MUST commit
`H("reward-table", NBE(RewardTable))` in 00 derive-key mode, context
`nacre/v1/reward-table`. In output byte order its lowercase hex is

```text
69932cb070cb8ddf4b0138e7d831b7dcb4931f97e6451eff7691da60ec65873a
```

Reject a different object, mismatched digest, wrong check or alternate
rate, even if an upgrade proposes it. The finite table includes the
decay curve through zero. The open-ended supply-dependent payments are
computed on the selected history. Require the identical table ID in
Genesis.reward_table and every 10 RuleSet.reward_table. Phase 1 must
reproduce the full digest and all seven checkpoints from reward() in Rust.

### Reproduction checks

On the check path epoch 410 opens with 1704833089408352 units.
A is 326675031 and F is 324359415. Epoch 411 opens with 1706096466270848
at ordinal 841537. A is 324508482 and F is 324599784. This is the first
tail payment. A drought of 52560 blocks alone issues 13140 NACRE and
does not advance the ordinal or reset an opening.
At twelve blocks per improvement the ramp spans 155520 work blocks.
Voting, payment maturity and dispute windows count all work blocks.

For this check path only, one table year counts 52560 improvements
and 630720 work blocks (twelve nominal years at ten minutes per block). The last R is the gross improvement reward
at the end of that count. Closing supply includes BlockPay. Gross
growth divides the change over that single table year by its opening
supply, rounded once to the nearest 0.01 percentage point for display.

| Table year | Last R in NACRE | Closing NACRE | Gross growth |
|---:|---:|---:|---:|
| 1 | 44.06178967 | 2343877.01559024 | undefined |
| 2 | 37.06167524 | 4625682.06890400 | 97.35% |
| 4 | 26.22109792 | 8228248.63439424 | 25.26% |
| 10 | 9.22440713 | 14300902.21691040 | 5.05% |
| 20 | 3.49764749 | 18396731.75939808 | 1.88% |
| 50 | 5.77328555 | 30346912.85723808 | 1.53% |
| 100 | 11.46014682 | 60255351.55148928 | 1.27% |

## Payout split

For policy 2 use the original RewardTable 2, formula 2, parent supply
snapshot, ordinal, epoch, tail, BlockPay, tips and producer cut R div 8.
Define `bp(x,b)=(x div 10000)×b+((x mod 10000)×b div 10000)`.
Set d=bp(R,SafetyFundBps). Deduct it only from the gross improvement
reward, alongside the cut, before the exact apportionment below.
Use gross R in exposure and mint. Never infer the cut from net awards.
Standalone repair has R=cut=d=0, exposure BlockPay+tips and no ordinary
share. An ordinary clearing edit retains its share as well as a separate
repair order. The earlier arithmetic examples use d=0.

On Some use only the ordered accepted improvements in 06. Each
`g[i]:u64` is that record's verified positive net gain `D + C − K`
under [04](04-edits.md#price-before-quality). The credit C for a new
historical minimum and the growth charge K have already been applied.
Use these weights directly in the split, with no second deduction.
Let
`G = sum(g[i])`, checked to fit `u64` and equal header gain.
Require G>0 on Some. On None require header gain zero and skip the split.
One gain tick is 2^−32 nat per scored target in 05 combined utility.
At the 04.CellsPerTick price of 1281 cells per tick an initial record-low nacre
expert release including its packed router row and bias earns
floor(786945/1281)=614 ticks. At zero SE it needs at least 3681
quality ticks to clear Floor=4295, before block demand.
Regrowth and a return to the same minimum earn no credit. Adding
one such expert at launch costs 154 ticks, so D=4449 gives the
minimum share weight 4295 at zero SE. Early gains
can be of order 10^10 ticks. Only the ordinal and monetary state set R.
Gain apportions the author pool. Only work selects the branch.

Compute exact quotient and remainder of `authors * g[i]` by G as follows,
avoiding an overflowing direct product. All products below fit `u128`
because `g[i] <= G <= 2^64-1` and each quotient share is at most authors.

```text
q       = authors div G
r       = authors mod G
part[i] = r * g[i]
pay[i]  = q * g[i] + part[i] div G
rem[i]  = part[i] mod G
extra   = authors - sum(pay[i])
```

Require `extra < count`. Sort indices by decreasing rem then increasing
admitted position (commit order). Add one base unit to each of the first
extra distinct entries. Require the exact sum authors. All sequences here have
at most 06 slots entries. Credit the committed **author**, never the
relay, sponsor or recipe contributor. A producer who is also an author
receives both components. Combine
account postings only after apportionment. Credit requires no claim
transaction. Zero-unit shares produce a space 22 fact and no balance
entry. A positive measured contribution can round to zero. There is no
minimum award.

For three equal qualifying gains and a five-unit illustrative pool,
floors are 1, 1, 1 with equal remainders. Pay 2, 2, 1. With gains
6000 and 18000 and first author pool 337577, the floors are 84394
and 253182. Pay 84394 and 253183. In 06's arithmetic example with gains
9600 and 8000, floors are 184132 and 153444, remainders 16000 and
1600 over 17600. Pay 184133 and 153444. With zero tips the producer
gets 25048225 including the 48225 cut.

### Policy 1 answer payments

Use the same split on the single verified net G from 04–06. A net gain
on generated answers can pay with flat loss. It has no separate award, fee,
escrow, training claim or fixed coin price. Evaluate both endpoints on
the frozen draw. Zero-weight guards can still veto the whole edit.
Require every edit to pass separately before adding gains for demand.
Advance the ordinal once for the carrying block. Pay BlockPay, tips
and the producer cut once. Keep signaling, commit order on tied
remainders, registration burns and maturity unchanged. A change in
level, catalog or scale alone earns nothing.

For the 05 retrieval-only 33-win change at r=1 with all families
enabled take G=4325376 and a second qualifying loss-only marginal
G=2162688, C=K=0 for both, enough backing,
slots and demand met. At Peak with zero tips the producer receives
650000000. Divide 4375000000 in ratio 2:1. Floors 2916666666 and
1458333333 leave one unit for the larger remainder. Pay 2916666667
and 1458333333. The 32-win case fails its own threshold even paired
with the second edit. On mismatch reverse awards and descendants.
Only 08's surviving same-parent filing against positive backing can
collect. The reporter receives floor(required/4) at defaults and
the remainder burns. Full replay at zero has no collection.

### Group payments

A pool submits one signed net transformation as one author. It gets
the whole author pool if alone and its single apportioned share
otherwise. Internal credits, costs, refunds, disclosure and payments
are its own agreement and carry counterparty risk. The protocol cannot
audit local steps. A pool also producing the block takes the ordinary
producer award once. Separately paid contributors must sign separate
accepted edits and clear every marginal test. Use one signal mask per
accepted edit, even for many structural operations. Naming another
pool's result neither shares that award nor gives it a claim on this
one. Following groups need distinct authors while
turns overlap. Off-chain allocation cannot change the signed payee.

For 08 bounty distributions from escrow use the same quotient/remainder
method on the positive qualifying test gains, with tag order for ties.
For equal-share distributions use equal weights and tag order. Follow
08 for eligibility, refunds and no-reveal outcomes. These transfers carry
no regular gain, size payment, signal or new issuance.

## Fees

### Transaction base rate

Use B=P.base_rate for every transaction in this block. B is an integer
number of base units per 1000000 billed work, for the parent rate and
the signed Tx.max_base_fee alike. Genesis uses BaseInitial=1. The
producer receives the tips. Burn the base fees. No zero-rate exception
applies. Each unit of billed work is one 08 tx unit, distinct from 03
raw work and 05 gain. For each included SignedTx
let `u:u64` be final positive billed units, including encoded bytes,
validation, dispatched actions and metered execution. Require B ≤
Tx.max_base_fee and intrinsic ≤ unit_limit ≤ 08.TxUnits. Check
funds and any 08 session budgets before execution. Use the same signed
terms for an authorized sponsor.

```text
base(x)  = ceil(B × x / 1000000)          (x div and remainder, u128)
tip      = Tx.tip                         (u128 total base units)
reserve  = base(Tx.unit_limit) + tip
burn     = base(u)
charged  = burn + tip
returned = reserve − charged
```

For nonnegative x and positive d, ceil(x/d) is x div d plus one when
the remainder is nonzero. Round each bill once: never round individual
actions or the unused work separately. A positive bill burns at least
one unit. With limit 400000, u = 346128 and tip 11 at B=1 the reserve,
charge and return are 12, 12 and 0. At B=3 the reserve and charge are
both 13. The block burns the sum of its transaction burns, which can
exceed base(U) by at most the transaction count minus one. Wallets
quote the largest base charge with the same ceiling at the smaller of
the signed cap and BaseMax. With B ≤ 10^12 and unit_limit ≤ 08.TxUnits
every product fits a u128.

Reserve from the payer outside the action copy. That balance cannot fund
action effects. On exhaustion u = unit_limit, on another execution failure
use units already charged under 08. In either case discard reverted
effects and events, retain included nonce and authorization effects and
charge the total tip once. Return unused reserve, burn base once and
include the tip in this block's total T. Never multiply Tx.tip by u.
No charge for an orphaned, replaced, omitted or inclusion-invalid transaction.
Use the same rules for 08 §6.5 with zero tip. Training reservations
follow the separate rule below.

Sum final units U over every inclusion, including failures and filings.
Require U ≤ FeeLimit. At 10 §4 preflight require each protected filing
to fit FeeLimit alone. Compute one next rate per block, even when U=0.
Use a positive difference and floor the entire fraction before the minimum
change of one unit. Compute the smaller operand first in subtractions.

```text
if U == FeeTarget:
    next = B
otherwise:
    diff = max(U, FeeTarget) - min(U, FeeTarget)
    step = max(1, (B * diff) div (FeeTarget * Adjustment))
    if U > FeeTarget:
        next = min(BaseMax, B + step)
    otherwise:
        next = B - min(B - BaseMin, step)
```

With B=80, empty, target and maximum work give respectively 70, 80
and 90. Empty blocks at the minimum stay at the minimum. The new
rate applies on the next child.

### Tips

Assign T once to this block's producer, including on blocks without an
improvement. At B=1 the 08 Transfer billed at 346128 with tip 11 burns
1. Without an improvement this gives the producer 25000011 immature
units. With neither tips nor an improvement the producer gets 25000000.

### Commitment fees and recovery

For trial j starting at a use work-only exactly when `a <= Maturity`
or `j >= FreeTrial`. Require fee zero and the extra 06 stamp work then.
A start at 100 keeps this mode through the trial. At later starts
j=0..2 are paid and j≥3 is work-only. Freeze j from the anchor
using 06's complete drought periods. Intervening successes change
the live demand calculation, never the signed fee or sponsor. Overlap
does not reserve funds across trials. Use the specified snapshot for
each and recheck each actual debit at registration.

In paid mode count the explicit 04 uses in the declaration as n. Require
the exact signed fee

```text
fee = CommitBase + CommitUse * n
      + (CommitStructure if changes is nonempty, else 0)
```

The structural surcharge applies once per structural declaration,
independent of how many steps, layers or slots it covers. Check each
candidate alone on the common snapshot at a, then in actual body order
at the height of registration, before transactions. Atomically burn on
registration and post any positive payer session debit. Skip failures
without a charge. No cross-block reservation or debit at landing.
The burn stands on silence, conflict, failed trial, revocation,
interruption or producer omission. Reorg restores it with its origin.
A work-only attempt still spends a stamp and occupies its turn.
Under policy 2 every enrolled author also locks AuthorPledge from
spendable, including for work-only and repair. Keep sponsor funding
and session fee accounting separate. Return at b+1 on nonacceptance
or interruption. On landing H=b move return to H+2017, subject
to first collection through H+2016. No fee refund on either path.
No fee or bond for a reveal. Drought index 3 restores fee-free author
access. Independent work blocks still require miners and validators.
Training still needs gain, inputs, inclusion, scoring and, beyond 06's
full-check exception, a funded mining grant.

### Failed expected parent

The payer of **each registered attempt** bears its own burn, including
a distinct Master sponsor when present. Its group bears its stamps,
training, transfer and any private obligations. Each signed turn stays
occupied through its own b unless interrupted. If the expected hash differs from
P.model, or the child cannot go first, omit it. It gets no comparison,
author award, bounty tag, signal or delivery credit. Later predictions
can still match, including by another author or an unchanged carry.
No extra debit, indemnity, transfer to a rival or score
lock for these omissions. A correctly landed parent keeps its normal
share even if a child's prediction was wrong. Independent accepted
edits, exam escrow and BlockPay settle normally. A proved false row
has the separate reversal and collection rules below. Restore burns
only by undoing their enrollment blocks.

For an ordinary failure established in block t, registration runs
before settlement there. At defaults at most starts t−16..t can
already depend on the failed start t−17. If all predicted inputs on one
path miss, that puts **17 later attempts** already registered at risk
through t+17, or 18 including the origin. No chain of registrations
is checked. Further attempts, even on a known miss, pay as usual.
With one paid nonstructural Use each,
descendants burn 17×1100=18700 units, total 19800 (0.000198 NACRE).
Work-only burns zero. If all 18 were paid nonstructural registrations
with 2678 Uses each, total fees would be 18×268800=4838400. Sum actual
07 fees, counting a shared ancestor once. Do not charge a skip or
count unearned rewards as burns.

With competing paths use the union of affected registrations. At
steady k_R=k the 16 complete later starts have at most 8k entries
each, the start at t at most 4k so far. Thus at most 132k exposed later entries
plus that one origin on this branch. For different settings sum
`Registrations × k_R(A) × min(RegisterBlocks,t−a+1)` over later starts
a through t, using their frozen terms. Bytes, funds and uniqueness
can tighten the bound. A loose per-entry fee bound in paid mode is
`CommitBase + CommitUse × 04.Uses × k_R(A) + CommitStructure`.
These bounds cover a missed landing on one checked history. A later
reorganization also undoes landed work and replays registrations on
the replacement. Show that loss separately. Neither bound limits
private effort, successive failures or losses across competing forks.

## Score liability

With no item rows require bond=0 and skip the following calculation.
For every block with regular, repair or migration rows check the calculation
below using actual R and T before selecting the funding mode. Overflow
invalidates the block even when eligible to lock zero under 06.

```text
exposure = BlockPay + R + T
required = max(ScoreBond, BondFactor × exposure)
share    = (required div d) × a + ((required mod d) × a) div d
```

Here a=ReporterNumerator and d=ReporterDenominator. At defaults a=1,
d=4 and BondFactor=2. Count the cut inside R exactly once.
For migration R=0. For a disputed sibling use its own R, tips and
origin terms. Check a dispute target the same way before branching on
its bond, so an overflow fails it even at zero bond. Compare only a
positive bond with the signed amount. With no tips at the first
improvement twice exposure is 50771604, so required=50771604. At Peak with no tips the producer gets
650000000 and authors 4375000000. Required is 10050000000, share
2512500000 and destruction 7537500000 even on self-report.
This bound covers direct block awards only. Test external
gain, censorship and detection probability separately under 15.

The header fixes producer as the payout account. All current awards
stay locked beyond finality. They cannot secure a collectible penalty.
At zero tips the first producer award is 25048225 and even **all**
direct awards total 25385802 against 50771604 required. At Peak the
corresponding amounts are 650000000 and 5025000000 against
10050000000. Even with tips, required is at least twice gross awards.
Upon reversal all those awards vanish. Paying a reporter from them
would issue money against an orphan. Keep the existing 06 keyless
full-check exception and require no deposit on blocks without rows.

To use sampling require a separately funded 08 §6.7 grant and the
owner's account as producer. Sign automatically with the mining key
at bond=required. Require that much **free grant principal** both in
P and after transactions before awards. Move that amount into locked
principal in 26 and schedule event 1 at h+Finality+1 (initially h+25).
No spendable debit, 17 posting, current award or other lock funds it.
At return reuse only within that grant. Positive backing is optional
within the keyless exception, mandatory for larger regular deliveries.
No partial backing. Preserve the mined header and origin terms.
The full-check route and funded route earn identical 06 delivery
points for the same qualifying regular edit. Only funding allows
sampling and collection. Neither migration outcome earns points.

At zero-tip Peak one lock is 100.5 NACRE. Twenty-five successive
wins tie up 2512.5. Before a 26th, P still shows all 25 locked.
Even if the oldest returns at height start, uninterrupted use by that
owner needs 2613 in the grant to cover both checks. A smaller
grant may wait for a later parent. Test one unit short and exact.
Fees and refundable storage are separate. A 20100000000 grant covers
two peak locks. After one collected loss and one honest return it
has only 10050000000 free. It never restores the loss from income.

A proven false item removes the entire reversible block under 06.
Undo its lock and matching event update first, preserving any unrelated
credit there. Only the surviving same-height, same-parent, same-Net
replacement can collect under 08 §6.5. The positive mining proof
authorizes only the debit from that restored grant on that branch.
Require the target's terms and common-parent backing. Debit the signed
amount once. Use the target's reporter fraction and the replacement's
Maturity. Credit share to the filing sender at h+Maturity and burn the
remainder. Return the filing deposit. A correct item burns the
filing deposit instead. A replacement using a positive bond must separately cover
its own lock. Never mint against orphaned collateral. Zero bond means
no collection. Proof relay alone creates no award. Provider disputes
use 14's own rule.

## Maturity and conservation

For producers and reporters, and for authors outside policy 2,
post positive ordinary awards at h for
unlock at the start of h+Maturity, initially h+100. Coalesce only after
rounding, in deposit-exempt 08 space 17 by (unlock height, account ID).
Coalesce 05 exam returns at their respective unlocks the same way.
Keep mining principal and its returns separate in 26. Update space 21 event 0 with each change. At unlock add
the entire amount to spendable before Tx and remove both entries once.
No minimum or auth installation applies. Create an unrevealed account
if needed with 08's zero counters. Preserve existing auth and counters.

**Policy 2 holdings.** Use [16 Money](16-safety.md#money) for the
exact holdings, events and role indices. For a positive ordinary
author award create a space 27 lot by signed commitment, kind 0 and
O=landing H. For a funded repair use kind 1 with original H and
O=funding height. Never coalesce these lots. For award p set
q=p div 4, z=p−q and a=z div 6. Pay [q,a,a,a,a,a,z−5a] at the
starts O+2017+4383i for i=0..6. Check O+28315 in advance. Store
unpaid=p and only the next positive part's event 5. On each payment
credit spendable directly, reduce unpaid, skip zero parts and advance
or delete the exhausted lot. A filing can reach a part only before
its due height. Preserve 22 even at zero share.

These 27 lots are the only author vesting ledger at launch. Founding
safety supersedes the 17-based variant, which stored the same seven
parts as coalesced space 17 credits with space 21 event 0 under an
optional selector. Under policy 2 no author part enters 17, and no
award ever uses both ledgers. Other profiles carry no AuthorVesting
row and pay each author award once in 17 at h+Maturity as above. Split
each award on its own, so two edits by one author at one height are
never summed before rounding. A zero part creates no lot entry or
event. Due dates are fixed at creation and never change on a rule
change. BlockPay, the cut, tips and every non-author payout keep their
single 17 unlock, also when the author is the producer.

On the first verified positive association for a commitment remove
both unpaid lots and their events, totaling U. Take D equal to the
whole landed pledge with its event during review, zero after return.
Cancel an unfunded repair for that edit and release its queue role.
Pay direct=bp(U,SafetyFinderBps)+bp(D,SafetyFinderBps) via 17 at
f+Maturity. Burn U+D−direct and enqueue any positive shortfall below
FinderMinimum. Record 31 even with nothing seized. Apply the same rule
to self-reporting. Neither additional associations nor duplicates
repeat collection. Leave unlocked pay and unrelated holdings intact.
This collection is the only removal of an unpaid part. The 17-based
variant is retired together with its cancellation operation, its
refusal without mutation and its one Author event per part. No
operation lowers a 17 credit for a locked part, and no read sums part
events into one award. Report each 27 lot separately by commitment and
kind under [16 wallet review](16-safety.md#edit-claim-and-wallet-review).

Append at most one finder shortfall then one RepairPayment per
height. Award the latter once to the signed author of the first
clearing edit, regardless of test count. No migration award. After
awards visit at most two FIFO heads on every work height before
crediting d to 28. Delete canceled entries as visits. Stop on an
unaffordable live head. Fund in full from old balance, using 17 at
funding height plus Maturity for a finder or the separate repair lot
and funding record for a repair. No expiry, partial funding, priority
change or other fund use. A promise can wait indefinitely.

Count only 27.unpaid, 28.balance and 29 and 30 principal as new
holdings. Count transfers to 17 once. Exclude original awards, future
parts, queue promises, mirrors and facts. Include destroyed principal
and the burned portion of seizures in X. Preserve the parent snapshot.
Refund reporter principal separately on positive outcomes including
duplicates. A completed negative burns it. At reservation expiry
refund only if the corresponding 31 already exists at that start.

For an original-profile example with no burns or tips height 1
pays 25000000, spendable at 101. A first
improvement at 18 adds 25385802 including BlockPay, spendable at 118,
closing at 450385802. A second at 19 adds 25771604, spendable at 119,
closing at 476157406. Both scored blocks have zero collateral and require
full checks within 06's fallback. Use disjoint qualifying writes or
explicit permission on the second trial. Without improvements the close
at 19 is 475000000. Unlock does not require another improvement.

Let X sum burned base and registration fees, destroyed score penalties,
exam mismatches and non-openings, name burns, due proposal forfeitures
and only the destroyed portions of dispute deposits, stakes and other
authorized burns under 08 and 14. Snapshot any epoch opening first.
A proposal closing decision at h schedules any due transfer once at the
next height start. Retain its leaf until the transfer is complete, and
keep a live locked proposal even after a deposit refund. Debit or reserve
each charge before crediting any proceeds, per 08 §2.2 funding step.
Apply 08 §2.3's exact account roles even on expiry and after withdrawal.
Charge only positive gross session debits under 08 §4. Require `X <= parent.supply` and

```text
supply' = (parent.supply - X) + BlockPay + R
```

No current mint funds an action, fee or lock. Reconcile the ledger plus outstanding 08 seal escrow to this amount.
Count every holding once, including prepaid and auth deposits, principal
and immature returns. Count free and locked in 26 once. Exclude its
limit and event index. On a completed opening remove escrow as the
deposit moves to 17 or burns. Transfers, staking, collateral, vesting,
tips, refunds, bounties and reporter payments do not issue units.
Exclude derived locked_deposit totals, event indices, counters,
verdicts and facts. Reconcile after 06 settlement and 10 decisions.

For rollback arithmetic let P have I=12960, supply S and B=1. Take a
paid trial. Use 8192 billed units and 11 tips to isolate the arithmetic
(8192 cannot cover even the byte charge of one hybrid witness). Branch
A carries improvement 12961 and registers a new one-use attempt
for a later landing with fee 1100. Epoch zero
opens at S. With no other burns supply becomes
`S − 9292 + 5025000000`. Pay 650000011 immature units to A's producer.
Undo A's awards, lock, events, fees, nonces, rate, flag and opening.
Branch B at the same h omits the new registration and settles the
same transactions without an improvement. Pay 25000011 to B's producer, burn 8192, retain I=12960 and
the prior epoch state. With no intervening changes the next carrying
block opens epoch zero at S−8192+25000000.

## Parameters

For the founding policy 2 fix AuthorVesting=1, ReviewBlocks=2016
greater than Finality, VestStep=4383 and VestSteps=6. No other table
carries these rows, and the optional AuthorVesting row is retired. The founding
table binds each money row below to one value with low=high=value under
[16 Founding amounts](16-safety.md#founding-amounts). Other profiles use
the default and may select any value in the range.

| Key | Unit | Default | Range |
|---|---|---:|---:|
| SafetyFundBps | basis-points | 100 | 25..200 |
| SafetyFinderBps | basis-points | 2500 | 1000..5000 |
| FinderMinimum | units | 1000000 | 100000..10000000 |
| RepairPayment | units | 2000000 | 100000..10000000 |
| AuthorPledge | units | 4000000 | 1000000..100000000 |
| ReporterPrincipal | units | 1000000 | 100000..10000000 |

Require `max(FinderMinimum,bp(AuthorPledge,SafetyFinderBps))+RepairPayment < AuthorPledge`.
These founding monetary terms and allocation rules are immutable under 10.

06 uses file number 7. The prefix `07.` in references is never encoded.
Unit tokens are in the shared index.
Intervals are inclusive. Fixed means a singleton range. The founding
genesis binds every fixed row below. The fixed issuance constants and
selector have no 10 upgrade path. Rows with a wider range stay
changeable under 10 within that range. BlockPay is 0.25 NACRE
and ProducerDivisor is 8 on every network. Together with the other fixed
rows they determine the checks and table digest above.

| Name | Value | Range | Application |
|---|---:|---|---|
| Version | 2 | fixed | RewardTable version and formula selector |
| Coin | 100000000 | fixed | base units per NACRE |
| Peak | 5000000000 | fixed | base units per improvement at peak |
| Ramp | 12960 | fixed | initial improvements |
| HalfLife | 210000 | fixed | post-ramp improvements per halving |
| Epoch | 2016 | fixed | post-ramp improvements per rate |
| Year | 52560 | fixed | improvements per nominal year |
| TailNumerator | 1 | fixed | tail share numerator |
| TailDenominator | 100 | fixed | tail share denominator |
| BlockPay | 25000000 | fixed | units per non-genesis work block |
| ProducerDivisor | 8 | fixed | divisor of gross improvement reward |
| Rates | 3358 | fixed | decay entries including zero |
| Checks | 7 | fixed | ordered check entries |
| TableBytes | 65536 | fixed | maximum encoded table bytes |
| Maturity | 100 | 6–4096 | work blocks before spend |
| BaseInitial | 1 | 1–1000000000000 | initial units per 1000000 billed work |
| BaseMin | 1 | 1–1000000000000 | minimum units per 1000000 work |
| BaseMax | 1000000000000 | 1–1000000000000 | maximum units per 1000000 work |
| FeeTarget | 8388608 | 1024–1073741824 | desired billed work per block |
| FeeLimit | 16777216 | 2048–2147483648 | maximum billed work per block |
| Adjustment | 8 | 2–64 | base rate adjustment divisor |
| CommitBase | 1000 | 1–100000000 | units per paid reservation |
| CommitUse | 100 | 1–1000000 | units per explicit Use |
| CommitStructure | 100000 | 1–100000000 | extra units per structural reservation |
| FreeTrial | 3 | 1–16 | first zero-fee retry index |
| ScoreBond | 1000000 | 1–100000000000 | minimum positive score lock |
| BondFactor | 2 | 2–16 | multiplier on direct block awards |
| ReporterNumerator | 1 | 1–100 | reporter share numerator |
| ReporterDenominator | 4 | 2–100 | reporter share denominator |

Require `BaseMin <= BaseInitial <= BaseMax`, `FeeLimit = 2 * FeeTarget`
and `06.Finality < Maturity <= 06.Retain`. Require ScoreBond ≥ d,
0 < a < d and BondFactor × (d−a) > d so every forfeited positive
bond pays a nonzero share and net destruction exceeds exposure.
Fee settings effective at h
must admit the incoming parent rate B at posting and at activation.
If B leaves the proposed range before activation, 10 §4 records Failed
and this height uses the predecessor bounds. Do not apply a second rate
adjustment at activation. Changes cannot retroactively alter credit locks
or bond windows. Record unlock heights at creation and never
rewrite them on a rule change. Keep the bounded keyless full-check path. A change to the minimum, multiplier or reporter fraction
goes through 10 within its range, measured against exposure, coverage and collection rates.

## Open

- Validate 08 billed work and authorization semantics with sponsored,
  reverted and replaced transactions. Test the paid reservation price,
  work-only retries and score lock against spam and withholding.
- Reproduce the reward digest and seven checkpoints independently in
  the first two node implementations. Include burn-dependent openings, exact ties at the
  switch, subsequent supply contraction and a rollback across activation.
- Confirm the policy for extremely small future supply. Recommend keeping
  integer floor, even at zero, and no extra issuance for tiny shares.
