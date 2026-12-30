# 08 Transactions, accounts and state

Status: v8 (conditional exam profile inactive)

## 1. Execution model

At each work height h the producer includes one ordered list of SignedTx,
possibly empty. Settle each action list atomically or retain only inclusion
effects. 06 owns block execution, 07 fees and supply, 09 signatures.
Use 00 NBE throughout. `v` is 1:u16, `Net` two LE u32s (network, fork), `Hash` a raw 32-byte field,
`Z` 32 zero bytes, `Amount` u128 base units, `Height` u64 work height. Z as asset denotes
NACRE. All arithmetic is checked, widened to at least u128 and narrowed only after range checks.

Select the profile from authenticated history under 10. The
[founding safety profile](16-safety.md#founding-catalog) applies all
policy 2 rules together from genesis. Earlier networks retain their
own formats. Check each historical object under its original rules
and signing domain, including evidence inside a later transaction.

Permissions 48 and 49 denote direct 06 Commitment and Reveal. Route both
through 11 even at zero balances. These numbers are never Tx actions or
VM dispatches. A bounty claim travels in Commitment, a vote in Reveal.
Reserve 54. Anyone may relay a 06 ItemDispute. Only its optional economic
filing uses SignedTx (§6.5).

## 2. Ledger and proofs

`State.ledger` is the root of a depth-256 compressed binary sparse Merkle tree. Compute
`key = H("state-key", NBE(space:u8, id))` using the typed id columns below as a tuple.
Read key bytes in given order, most significant bit first within each byte, zero left.
Empty subtree hash = Z. A subtree with exactly one leaf anywhere has hash
`H("state-leaf", key || H("state-value", value))` on raw key and digest, with value the full
NBE leaf value. Every larger subtree hashes `H("state-node", left || right)` even when one
child is Z. Collapse to the maximal singleton on deletion. No 00 list-tree promotion here.

```text
StateProof = siblings:list<Hash,256>, terminal:Terminal
Terminal   = 0 Empty | 1 Leaf{key:Hash, value_hash:Hash}
LedgerProof = v, key:Hash, value:option<bytes<1048576>>, proof:StateProof
```

StateProof is embedded, with siblings in root-to-leaf order. Require the externally requested
key. For a terminal at depth d require all d traversed bits of a Leaf to match the request.
Membership requires the same key and the supplied canonical value hashing to value_hash.
For absence require no value and Empty or a different matching-prefix Leaf. Empty contributes
Z, Leaf the stated leaf formula. Reject a zero deepest sibling for d>0 (the path should have
terminated earlier). Fold siblings in reverse using query bits d−1 down to 0. Require the
expected ledger root, no extra steps. An empty tree uses zero steps and Empty. Bound each
encoded value to 1048576 bytes and LedgerProof to 2097152. Under 12 verify the full 06 State
preimage against the chosen header's `H("state", NBE(State))` before trusting ledger. Only
settled State proves final balances. For 00 list proofs check the authenticated count, index,
bottom-up siblings and exact odd-last promotion without a sibling.

### 2.1 Ledger codec

Class E encodes `v, body`. Class D encodes `v, depositor:Hash, rate:Amount, deposit:Amount, body`.
For spaces 7 and 22 only replace the leading v with 2:u16 for
wide positions. Write the body in column order. Named actions denote their fields without action tag. Use the
current mutable values. No implicit owner, length, padding or second version. Unless explicitly
typed, every id component is Hash. An object ID in the table means a newly allocated ID.

| Space | Class | id | Body |
|---:|:---:|---|---|
| 1 | E | account | `auth:option<AuthRule>, balance:Amount, locked_deposit:Amount, lanes:[u64;16], session_key_next_id:u32, auth_epoch:u64, session_count:u8, pending_recovery:option<PendingRecovery>, auth_rate:Amount, auth_deposit:Amount, pending_deposit:Amount` |
| 2 | D | account, asset | balance:Amount (positive fungible) |
| 3 | D | account, key_id:u32 | epoch:u64, AddSessionKey, spent:list<Ring,8> |
| 4 | D | object | creator:Hash, kind:u8, corresponding TimeLock (9) or HashLock (10) |
| 5 | D | object | creator:Hash, EscrowOpen |
| 6 | D | object | creator:Hash, StreamOpen, paid:Amount |
| 7 | D | object | creator:Hash, BountyOpen, tags:list<Tag,2>, revealed:bool, gains:list<i64,2> |
| 8 | D | object | `owner:Hash, Stake, release:option<Height>` |
| 9 | D | H("name", NBE(name:string)) | name:string<63>, owner:Hash, target:Hash, expiry:Height |
| 10 | D | object | AssetCreate (current authority), outstanding:Amount, issued_items:u64 |
| 11 | D | asset, item:u64 | owner:Hash, metadata:Hash |
| 12 | D | object | client:Hash, TabOpen (current deposit) |
| 13 | D | code_hash | code:bytes<65536> |
| 14 | D | contract, storage_key | key:bytes<256>, value:bytes<16384> |
| 15 | D | proposal ID | proposer:Hash, proposal:Proposal (10), remaining_proposal_deposit:Amount |
| 16 | D | provider account | 14 ProviderRecord fields after v |
| 17 | E | unlock:Height, account | amount:Amount (positive) |
| 18 | D | object | creator:Hash, ScheduleOpen, paid:Amount |
| 20 | E | dispute ID | filing:Height, stake_id:Hash, reporter:Hash, violation:bool, reward:Amount, burned:Amount |
| 21 | E | due:Height, subject_space:u8, subject_key:Hash | event:u8, amount:Amount, recipient:Hash |
| 22 | E | signed commit ID | `height:Height, accepted_position:u64, author:Hash, gain:u64, bounty:option<Hash>` |
| 23 | E | height:Height | gain:u64, model:Hash |
| 24 | E | bounty ID | settled:Height, revealed:bool, payees:list<(Hash,Amount),2>, refund:Amount |
| 25 | D | contract | deployer:Hash, code_hash:Hash |
| 26 | D | account | grant:Hash, epoch:u64, key:PublicKey, limit:Amount, free:Amount, locked:Amount, revoked:bool |

Under policy 2 add these class E leaves with the same key derivation
and leading 1:u16. Use the complete signed commitment ID for commit,
the successful 58 Tx ID for reservation, the successful 59 Tx ID for
filing and the embedded Target of §6. No leaf names its own mined
block. In 31 use the earlier target block.

| Space | Class | id | Body |
|---:|:---:|---|---|
| 27 | E | commit, kind:u8 | author:Hash, H:Height, O:Height, p:Amount, unpaid:Amount, next:u8 |
| 28 | E | Z | balance:Amount |
| 29 | E | commit | author:Hash, b:Height, principal:Amount, landed:bool |
| 30 | E | reservation | reporter:Hash, target:Target, hidden:Hash, posted:Height, principal:Amount |
| 31 | E | commit | H:Height, block:Hash, filing:Hash, f:Height, reporter:Hash, seized:Amount, direct:Amount, burn:Amount, topup:Amount |
| 32 | E | ordinal:u64 | `test:Hash, proof:bytes<2560>, filing:Hash, f:Height, unsafe_on_arrival:bool` |
| 33 | E | test | ordinal:u64 |
| 34 | E | model, tokenizer, scorer, generator:u16 | covered:u64 |
| 35 | E | Z | `count:u64, cleared_through:u64, open_since:option<Height>` |
| 36 | E | commit, test | `f:Height, filing:Hash, reporter:Hash, H:Height, before_ids:list<u32,64>, after_ids:list<u32,64>` |
| 37 | E | clearing commit | `episode:Height, H:Height, before:Hash, after:Hash, count:u64, quality:i64, author:Hash, funded:option<Height>` |
| 38 | E | Z | head:u128, tail:u128 |
| 39 | E | sequence:u128 | kind:u8, commit:Hash, recipient:Hash, amount:Amount, canceled:bool |

Keep 31, 32, 33 and 36 permanently on the branch, including canonical
behavior Proof bytes in 32 and complete successful histories in 36.
Keep 37 permanently and set funded once. Omit zero 28 balances and
zero 34 coverage prefixes. Absent singleton counters are zero with
absent options. Omit 35 and 38 until initialized, then retain them
even after clearance or draining. Preserve the full 98-byte identity
of 34. When the 64-byte Leaf.id bound of [12 §4.2](12-node.md#42-snapshots)
prevents representation, reconstruct from checked history. Never
truncate, hash in place of the tuple or omit the leaf.

Derive unique open (reporter, commit) → reservation from 30 and live
(kind, commit) → sequence from uncanceled 39. At every use check the
actual leaf. Rebuild these indices and reversible account-role counts
from checked facts and history on restart. See [16 Holdings and
indices](16-safety.md#holdings-and-indices).

Reserve 19 and 40–63, and also 27–39 outside policy 2. Reject all
unlisted spaces. Keep State 2 and genesis ledger Z.
Keep the 06 Key length prefix on total_key in 12 and signing_key in 16.
Keep settled registration debits here and reconstruct live
exclusions and region locks under 06.
Write permanent fact 22 for each accepted position (zero-based), 23 for
every block from height 1 (gain may be zero) and 24 at settlement of a bounty.
For ordinary improvements write each verified 04 net gain D+C−K in
22 and their sum in 23. Keep 22 even at zero author share.
Only a standalone repair under 16
permits zero gain in 22. For that repair bind the installed model
and zero gain in 23 under [16 Edit and repair acceptance](16-safety.md#edit-and-repair-acceptance).
Resolve genesis facts directly from Genesis.
`storage_key = H("storage-key", NBE(key:bytes))`. Check actual key
equality on lookup. Reject collisions, including distinct names or code at the same digest.

Explicit IDs take precedence. For each newly allocated object use
`H("object-id", NBE(tx_id:Hash, action:u16, creation:u32, space:u8))`. Use the zero-based
outer action index and count allocations, including contract account allocations, from zero
within each action in depth-first execution order through host calls. Derived map keys do not
consume counters. Reject a duplicate live ID. Contract accounts use §9's special digest.

Space 21 is a derived due index. Use the full subject state key, Z for unused recipient and
0 for unused amount. Insert the event atomically when scheduling its subject.
Coalesce matching maturity entries and update their event amount in the same step.
Event 0 pays a 17 entry, including block awards and locked returns. Event 1 returns a score lock inside 26 under §6.7.
Event 2 deletes 20 at filing+17, 3 refunds and 4 burns remaining proposal
principal in 15 under 10. For payments store exact amount and payee (Z
on unconditional burn). At height start check against the source, apply once and delete
the event and any consumed subject. Keep a live
proposal after early refund, a terminal one through final posting only. Process in numeric due,
numeric subject_space, then subject_key byte order. Events, locked_deposit, issued counts, facts,
receipts and verdict fields are never additional balances.

Under policy 2 extend space 21 as follows. Use the full 32-byte
state key of the indicated subject. Process the entire due index
in the order above before registrations and Tx, including on switch
heights. Check each source, due date, amount and recipient exactly.
A missing required event or holding, duplicate or stale mirror is
inconsistent state. Consume each due event once. Ordinary producer
credits remain 17 entries paid by event 0. Founding author lots, both
ordinary and funded repair, are held in 27 and paid only by event 5.

| Event | Subject | Amount, recipient and disposition |
|---:|---:|---|
| 5 | 27 | Next positive installment to author at its fixed due height. Advance the lot under §2.2. |
| 6 | 29 | Principal to author at b+1, moved on acceptance to H+2017 (§3.2). Delete 29 on return. |
| 7 | 30 | Principal and reporter at posted+33. Refund to spendable if 31 for the target commit exists at this start, otherwise burn. Delete 30 and its open index. |

Remove matching events on earlier consumption. Use the due index
without a history scan. Check all dates and queue increments before
taking obligations at opening, posting, switch, creation, funding or
rescheduling. Require b+28315 and b+Maturity before opening a trial,
O+28315 for each lot, posted+33 for each reservation and all maturity
dates to fit Height. Preserve the original dates and frozen limits
across switches and capacity changes under [16 Vesting and due
events](16-safety.md#vesting-and-due-events).

### 2.2 Funding and deposits

At D creation lock `d × (32 + encoded_value_bytes)` including the fixed
envelope, where `d = max(1, ceil(state_deposit_per_byte × B / 1000000))`
units per byte at the parent base rate B of 07. state_deposit_per_byte
is the fixed 64 work per byte of one §7 write, so d is that write's base
charge per byte with a one-unit minimum lock. Record the active rate for
that leaf's lifetime. A later change of B never reprices a stored leaf. Use actual size except 7 prepays two full
tags and gains, 8 a present release and 16 the largest enabled signing Key (1985 content bytes
in this format). Bill actual writes under §7 separately. Resizing uses the stored rate and the
same capacity rule. Debit or refund the exact difference. Increases require the depositor's
authority or an explicitly signed replacement covering the full new deposit with full refund
to the old depositor. No v1 action offers replacement, so require the existing depositor
as acting account for any increase. Title changes leave refund
ownership intact. Return all remaining deposit to its recorded owner on deletion. Do not bill
an automatic transition for new storage. E entries are exempt except the account increments below.

For space 7 compute prepaid length as if both lists had two entries, including
their counts. Each Tag takes 176 bytes, adding 12 bytes to the old
two-tag prepayment. Store only actual entries. Start with empty lists and revealed=false. A reveal
writes exactly one gain per tag in order, even if zero. Set gains only on reveal.
In space 4 kind is the original action number 9 or 10 encoded once.

The initiating account pays, including for newly positive space 2 leaves. Delete a zero balance.
On a deferred payment the executing caller funds any missing balance leaf, including on refund,
and must authorize that cost. Never debit a recipient merely for receiving. For each account
maintain locked_deposit as the derived sum of its D deposits and its auth and pending deposits.
Keep each funded amount exactly once for 07, separate from spendable balance. Lock and escrow
principal counts only to the extent unpaid. Use current tab funding and unslashed stake, positive
awards and exam returns in 17, free plus locked principal in 26,
proposal principal and live §6.6 seal
escrow. Empty reservations and already consumed principal count zero.
No current mint or immature award funds an action, lock or fee.

**Policy 2 holdings.** Add only 27.unpaid, 28.balance, 29.principal
and 30.principal. Never count original p, future parts, promises,
event mirrors, indices or facts 31–39 again. Count each funding to
17 once. Reconcile all holdings including seal escrow after each
block under §8. Include destroyed principal and the burned portion
of seizures once in 07 burns.

For each positive author award create a separate 27 lot at landing
H with kind 0 and O=H. A funded repair has kind 1, original H and
O=funding height. For p units set q=p div 4, z=p−q and a=z div 6.
Pay `[q,a,a,a,a,a,z−5a]` at the starts of O+2017+4383i for i=0..6.
Initially unpaid=p. Store next as the least positive unpaid part's
index and keep only its event 5. On payment credit spendable directly,
subtract the part, skip zeros and schedule the next positive part or
delete the exhausted lot. Require unpaid equal to the sum from next
through 6. No coalescing or extra Maturity applies. Collection can
reach a part only before its due height.

Apply [16 Collection and funding](16-safety.md#collection-and-funding)
in the first successful 59 association for a commit. Verify the
author, dates and prior payments. Remove both existing lots and
their events, taking U equal to total unpaid. At H+1≤f≤H+2016 take
the whole landed pledge D and remove 29 and event 6. Later require
the return already processed and set D=0. Cancel any unfunded repair
by setting its exact kind 1 order's canceled bit and removing its
live index and recipient role. With bp as in 07 compute

```text
seized = U + D
direct = bp(U,SafetyFinderBps) + bp(D,SafetyFinderBps)
burn   = seized − direct
topup  = max(0,FinderMinimum − direct)
```

Compare before unsigned subtraction. Write 31 even at zero seized.
Destroy only the amount recorded as `burn`. Post positive direct
to the reporter via 17 and event 0 at f+Maturity and enqueue
positive topup as kind 0. Return reporter
principal separately. Self-reporting follows the same rule. Additional
associations and duplicates never collect or enqueue again. Leave
unlocked pay, unrelated edits and other holdings intact.

At 06 settlement step 6 record the first accepted edit clearing an
open episode in 37 with the prior open_since, actual pair, count,
quality, author and funded=None. Enqueue one RepairPayment to its
signed author as kind 1 regardless of test count. A clean baseline
or migration earns none. Append at most one finder then one repair
per height, each positive and uncanceled at tail, advancing tail
once per order. Space 38 covers [head,tail).

After filings, acceptance and awards on every work height visit up
to two heads before adding the 07 levy d to 28. Stop on empty or
the first live order exceeding the old balance. Delete a canceled
head without paying and count the visit. Otherwise debit 28 in full,
fund kind 0 via 17 and event 0 at funding height+Maturity or create
the kind 1 lot with event 5 and set 37.funded to that height. Keep
the pledge on its original clock. Remove each processed head and
advance head once, dropping any live index and recipient role. No
partial payment, expiry, priority override or other fund use.

**One funding step** is one action (one output for BatchTransfer).
Plan its final leaf delta first. Check gross principal, burns, collateral,
escrow and **all** new and increased deposits against the appropriate
payer's spendable inputs at step entry, after inclusion and earlier
successful steps. Reserve them together before posting any proceeds.
Then post credits and deposit returns. Neither a same-step deletion nor
a self-payment finances the step. Coalesce changes to a continuing leaf,
including a self-transfer, before determining its deposit delta. A
post-grace name replacement is a deletion and fresh creation even at
the same key. Require the full new deposit at the current rate. Apply
§7 once to its resulting leaf. If SetAuth has a pending recovery, first
cancel and return its increment on the **action copy**, then fund rotation
from that balance. This is the one prior cancellation, coalesced with
the rotation for billing and undone on failure. FinishRecovery uses
the already locked amounts under §2.3.

At d=1 (any B ≤ 15625) a space 2 value is 82 bytes and its deposit 114.
Moving the last unit to an existing account with no such asset leaf
fails at 113 spendable after fees, even if the old deposit will
return to sender. At 114 it succeeds, locking 114 then refunding
the old depositor. If sender deposited both, the balance is restored
and gross session spend includes 114 plus one asset unit.

### 2.3 Account lifetime

Account ID = `H("account", NBE(initial AuthRule))` except §9. A first voluntary NACRE transfer
requires at least min_account_balance (2 units), credited in full. An asset-only recipient
must exist. The first voluntary creation of each absent native recipient adds 1000000
billed work (§7) once per identity, after that step's funding and recipient
preconditions and before its writes. Each batch output is a separate step. Exhaustion and
later reverts keep this work in the bill. Later credits, a retained identity and scheduled
protocol payouts add no creation work.
Protocol credits have no minimum. Use 07 to post BlockPay, the single producer
cut and all tips to the producer. Divide R less the cut and any policy 2
levy among authors by accepted G. Round first, even when producer and
author coincide.
For policy 2 author and repair lots apply §2.2. Coalesce only
ordinary 17 credits and matching event 0 entries by **unlock**
height and account. At unlock add to spendable funds.
Skip zero postings. A new account starts with no auth or pending recovery and all counters,
16 next nonces, deposits, rate and other amounts zero before the credit. Credit alone never
installs auth. A training or announcement signature proves only that authority.
Score proofs use a separate grant in 26, with no account powers.

The base fields and up to the encoded length of Single(Hybrid) (1986 bytes) are exempt. Charge
`A(rule) = max(0,len(NBE(rule))−1986) × auth_rate`. Set auth_rate to the §2.2 rate d at
the parent base rate at first positive funded increment, retain it across rotations.
Charge increases to the account and refund decreases to it. StartRecovery additionally locks
`max(len(NBE(PendingRecovery)) × auth_rate, max(0,A(new_auth)−auth_deposit))`, setting the
rate first if necessary. For each positive difference `max(0,x−y)` compare before subtracting.
On completion combine the two deposits, retain A(new_auth) and refund
the rest. On cancellation return the entire pending increment. Account funds pay even if a
sponsor pays the fee. Retain the current auth deposit across CloseAccount.

A Tx participant must already exist. Install the matching initial rule on first authorized
inclusion, even if execution later fails. Rotation keeps the ID. CloseAccount sweeps spendable
NACRE to a different existing recipient after actual fees and reserve return. Require no blocking role below.
Check the reverse index derived at this step, including prior actions and due events. Keep the
base record, current rule, auth deposit, rate, key counter, epoch and nonces. Later credit
reopens that identity. Never recycle it.

#### Close blockers

Use **only** these roles. Additionally every D depositor blocks until its
last deposit on that leaf is returned, even after expiry, revocation or
title transfer. Require locked_deposit equal to auth_deposit. Maintain
the same index on rollback. "Delete" refers to the settled consumption
of that leaf. An expired deadline by itself never refunds a deposit.

| Space | Account role and last condition for blocking |
|---|---|
| 1 | Pending recovery on own account until cancellation or completion. Current auth alone never blocks. |
| 2 | Holder through deletion at zero. |
| 3 | Grant account while usable (same epoch and h below expiry), through earlier deletion if revoked. Stale leaves still block their depositor until tag 4. Listed recipients have no role. |
| 4 | Creator until deletion. Time beneficiary until claim. Hash recipient while h below refund height, then only creator until refund. |
| 5 | Creator until deletion. Payee and arbiter only before deadline while live. |
| 6, 18 | Creator and beneficiary until full payment or cancellation. |
| 7 | Creator and each accepted tag author until settlement. |
| 8 | Owner through withdrawal or slash, even when released. |
| 9 | Owner while live or in grace, ending on transfer or at expiry+NameGrace unless renewed. Target alone never blocks. |
| 10, 11 | Current mint authority until changed or removed. Item owner until transfer or burn. A permanent definition keeps its depositor. |
| 12 | Client until redemption or close. Provider until redemption or expiry+tab_grace, whichever comes first. |
| 13, 14, 25 | Disabled. |
| 15 | Proposer through terminal removal and any final posting, even if refunded early. |
| 16 | Provider through all statuses. No deletion in this profile. |
| 17 | Payee through payment, including locked returns. |
| 20, 22–24 | Historical only, including reporter and payee fields. |
| 21 | Payee of events 0 and 3 until event removal. Event 1 is covered by 26. No additional role for 2, 4 or 5–7. |
| 26 | Grant owner through deletion, including revoked or exhausted grants. |
| 27, 29 | Author while any lot remains unpaid or pledge is held. |
| 30 | Reporter while the reservation is open. |
| 39 | Recipient until cancellation or funding. Remove the role immediately in either case. |
| 28, 31–38 | No role for fund, history, coverage, counters or other mirrors. |
| Seal escrow (§6.6) | Sender until burn or transfer to 17. |

For example a third party naming A as target cannot prevent A closing.
A transferred name in grace still blocks the owner and original depositor.
At grace end only the latter remains blocked until replacement. An expired
session's depositor still has to reclaim it. A due but unwithdrawn stake
continues to block its owner.

## 3. Authorization

```text
AuthRule = 0 Single{key:PublicKey}
         | 1 Threshold{threshold:u16, keys:list<WeightedKey,3>}
         | 2 Recovery{primary:AuthRule, recovery:AuthRule, delay:u32}
         | 3 Contract{code_hash:Hash}
WeightedKey = key:PublicKey, weight:u16
PendingRecovery = new_auth:AuthRule, finish:Height
PublicKey = 0 Hybrid{ml_dsa_65:[u8;1952], ed25519:[u8;32]}
          | 1 HybridSlh{slh_dsa_shake_128s:[u8;32], ed25519:[u8;32]}
          | 2 Passkey{p256:[u8;33]}
Witness = 0 Hybrid{ml_dsa:[u8;3309], ed25519:[u8;64]}
        | 1 HybridSlh{slh:[u8;7856], ed25519:[u8;64]}
        | 2 Passkey{authenticator_data:bytes<512>, client_data_json:bytes<1024>, sig:[u8;64]}
        | 3 Absent
Proof = list<Witness,16>
Signer = 0 Master | 1 Session{key_id:u32} | 2 Recovery
       | 3 TrainingDelegate{delegate:Key, grant:Sig}
AuthorityContent = v, signer:Signer, initial:option<AuthRule>, proof:Proof
```

External rules are Single or Threshold, optionally wrapped once in Recovery with two such
children and delay 1–52560. Contract is reserved to §9. Check 09 keys at rule admission.
Single takes only hybrid keys (tags 0,1). Threshold has 1–3 strictly increasing NBE PublicKeys,
positive weights, threshold from 1 through sum of weights in u32, total passkey weight strictly
below threshold. Verify every present witness under 09. Single and hybrid sessions take exactly
one matching non-Absent witness. Threshold takes exactly one slot per stored key in order and
sums only validated present weights. Only here is Absent legal. Reject extra slots.

Check actual NBE sizes before admitting rules, key grants or replacements. Require a usable
path for each child including all required witnesses, first use, primary rotation to Single(Hybrid),
recovery start to that rule and Master training authority under 06 caps.
Fill all slots with maximal legal assertion field lengths. Use unsponsored
sole actions with empty memo and the complete 06 training records.
For generic rule admission use one write to a single cell of a slotless
rank-one tensor. With no changes, bounty, prediction or sponsor the
Commitment takes 244+40+1 bytes plus the counted Authority under
policies 0 and 1. Under policy 2 use 261+40+1 plus both counted
authorities (§3.2). At registration test each initial authority separately
with the actual core and sponsor option. Fill only the path under test,
keeping the other authorities as encoded. Use CommitBytes×kA under 06.
Keep AuthorityBytes and RevealBytes unscaled.
A three-SLH witness set uses 23763 bytes before count. A first-use Recovery with
three SLH keys on one side and three default keys on the other fits AuthorityBytes=32768.
Check 06 RevealBytes=65536 and CommitBytes too. Test mixed keys and both directions of rotation, including
the deposit increase, before installing a grant. Each actual combination must also fit.

Size vector for these checks, with three unit weights per Threshold and threshold 3.
Three HybridSlh keys occupy a 205-byte rule and three Hybrid keys a 5965-byte rule.
Recovery with those two children occupies 6175 bytes. First-use Master AuthorityContent
with the SLH child primary is 29943 bytes (v, signer, option tag, rule, count and three
witnesses). Test this in 06 AuthorityBytes including a first-use
training proof. MiningProof has its own fixed size under 06.
HeaderBytes bounds the block header and does not limit Master paths.

### 3.1 Roles and changes

Master selects primary. Recovery selects only the recovery child for sole action 5, with
ordinary fees and nonce. SetAuth, AddSessionKey, RevokeSessionKey, StartRecovery,
CancelRecovery, FinishRecovery and CloseAccount must each be sole actions. Only one recovery
may be pending. Start stores finish=h+delay. Primary stays usable, including cancellation
until actual completion. At h≥finish anyone with Master authority on their own paying Tx may
finish for the named target. Apply changes in actual execution order. On successful SetAuth
(cancel first if pending) or FinishRecovery clear pending, increment auth_epoch and set session_count
to zero. Older entries become unusable immediately. Never reset nonces or key IDs.
Start requires no pending recovery. Cancel and Finish require one. Clear both the
pending field and pending_deposit on cancellation or completion under §2.3.

### 3.2 Authorities outside Tx

06 Authority is a bytes field (content ≤ 06.AuthorityBytes, initially 32768)
containing exactly one AuthorityContent.
Require initial exactly for an absent account or missing auth and reproduce the named ID,
otherwise use installed auth. No non-Tx authorization advances a lane or installs a rule.
Only Master sponsors or signs account KEM announcements.
Only §6.7 mining keys sign positive 06 bonds. They are never a Signer.
Check the grant in P and again after Tx. At zero require no score signature.
For training check commitment and sponsor proofs at a and again in
registration order before Tx. At b recheck authorization including
epoch, scope, validity and reveal before Tx. Exclude affordability
and spent allowance for the fee already burned.
Authors use Master or an eligible session for 48/49. No recovery or contract
training authority.

For work-only registration an author without stored auth may instead present initial
Single(Hybrid), signer 3 with a hybrid delegate Key and primary Sig on 09 training-delegate,
and one matching delegate Witness in proof on the ordinary commit-sign or reveal-sign M.
Use the same grant, initial and delegate bytes on both records, bound to Net, anchor, start,
trial and author. Require payer=author, fee=0 and absent sponsor. Only human CLI creates
this grant. No Tx, paid attempt, attestation, other anchor or other trial may use it. It conveys
no control of rewards. Under policies 0 and 1 an unfunded account may
also authorize directly. A session always requires an installed grant.

**Policy 2 pledge.** Apply [06 Commitment and reveal](06-consensus.md#commitment-and-reveal)
and [16 Pledge and authorization](16-safety.md#pledge-and-authorization).
Require deposit=AuthorPledge, the signed repair_only bit and a separate
author Master risk_auth under 09 `safety-pledge` on every Commitment.
Check the matching initial rule exactly when required above and the
installed rule otherwise. Even a Master commit-sign needs risk_auth.
No session, sponsor, delegate or mining key may pledge. Work-only
delegation still requires the same initial rule and grant at opening.
Sponsorship covers only the fee. Require repair_only=false for an
improvement. For standalone repair require repair_only=true,
expected=Some(M), bounty=None and zero Reveal signals. No outstanding
finding is required at enrollment.

Check 06 framing, counts and order first. A violation invalidates the
block. Check each candidate alone at the common start snapshot at a
after due events, then again at its actual visit in registration order
before Tx. Require all signed terms and authorities, session capacity,
author spendable principal plus any self-paid fee and a distinct
payer's fee when applicable. A semantic miss skips the candidate
atomically. Work-only waives just the fee. Genesis has no funds.
Current mint, immature awards, grants and escrow cannot fund a pledge.

On enrollment move the author's principal to 29 with landed=false
and schedule event 6 for b+1 using the assigned landing b. Burn the
fee separately. Only a positive fee authorized and paid by the session
enters its ring. At b recheck commitment, pledge, sponsor and opening
authorities, current rules, epoch, scope, expiry and the matching 29
and event on the frozen pre-Tx view after registrations. No second
affordability check, debit or ring charge applies. For each accepted
edit set landed=true and move event 6 to H+2017 with H=b. Keep b+1
on omission, interruption or any other nonacceptance, even when a
switch ends the trial early. Return any principal still held once at
the scheduled start. Preserve all fee burns.

#### Training wire checks

Use the trial's 06 grammar for both direct records 48 and 49.
Start both with 6:u16 for policy 0, 7:u16 for active policy 1 and
8:u16 for policy 2. In Commitment hidden ends at offset 218
exclusive. Keep bounty there. Append `expected:option<Hash>` before
Declaration. Offsets are zero based. With bounty=None the tag at
219 is 00 alone or 01 followed by the raw predicted 02 manifest
ID at 220. Declaration begins at 220 or 252. With bounty present add
32 to these locations. No version, length, parent registration ID
or proof in Some. Reject other tags, truncation and older layouts.
Authenticate the entire core including both options with author,
any sponsor and stamp. Check the prediction only at landing.

For L encoded Declaration bytes and installed Single(Hybrid) Master
with payer=author, each Authority adds 2+3379 bytes and sponsor=None
one. Policies 0 and 1 use the following lengths.

| bounty | expected | core bytes | signed bytes |
|---|---|---:|---:|
| None | None | 244+L | 3626+L |
| None | Some | 276+L | 3658+L |
| Some | None | 276+L | 3658+L |
| Some | Some | 308+L | 3690+L |

Add 1986 per first-use Single(Hybrid) authority and 3381 for an installed
Single(Hybrid) Master sponsor when distinct. As a loose parser bound, 8388608 declaration
bytes, both options and two maximum 32768-byte authorities with
three-byte lengths take 8454459 bytes within CommitBytes at one
unit under these policies.

Under policy 2 insert `deposit:Amount, repair_only:bool` between fee
and stamp and append `risk_auth:Authority` after sponsor. With neither
option present, fee, deposit, repair_only and stamp start at 220+L,
236+L, 252+L and 253+L. The core takes 261+L bytes and the signed
record with two installed Single(Hybrid) Master authorities takes
7024+L. Add 32 per present option to those offsets and lengths.
Use every byte through stamp for both `H("commit-stamp",core)` and
`H("commit-core",core)`. Count each Authority independently under
unscaled AuthorityBytes. Check all record and group bounds even
for skipped records.

Reveal signs the child's complete registered ID at offset 58 and the derived
draw at 122, salt at 154, payload ID at 186, length at 218 and
signals at 226. Do not duplicate expected. Core 230, signed
3611 or 5597 as in 06. Test `01` then 32 copies of 22 (hex)
against `00`, a changed model, a second hash and a missing final
byte. Any change to expected requires a new core, stamp check,
proofs, signed ID and corresponding Reveal. Verify 06 commit-hide.
Hash the complete signed records under `commit` and `reveal`.

## 4. Sessions

```text
AddSessionKey = key:PublicKey, co_key:option<PublicKey>, expiry_height:Height,
                max_per_day:list<AssetLimit,8>, recipients:option<list<Hash,64>>,
                actions:u64, lane:u16, calls:list<CallRule,8>
AssetLimit = asset:Hash, limit:Amount
CallRule = contract:Hash, method:string<64>, asset:Hash, cap:Amount
Ring = [(Height,Amount);144]
```

Require an existing grant to sign with a session. On grant and use require h<expiry_height, lane<16 and
valid keys. Require a hybrid co_key exactly for Passkey sessions with witnesses [hybrid,
passkey]. Sort unique assets and recipients by ID bytes, calls by NBE with unique
(contract,method,asset). None permits any recipient. Present empty permits no third party.
All limits positive, omitted assets zero. Calls attach NACRE only. Allocate increasing key ID
from session_key_next_id, increment it, store current epoch and one zero Ring per limit in
limit order. Serialize each Ring in numeric slot order 0 through 143, without a count.
At most 16 current-epoch entries including expired ones until removed. Tag 4
deletes and refunds to recorded depositor. Only account Master may remove a live entry.
Anyone under their own Master may reclaim expired or wrong-epoch entries. Decrement count
only for the current epoch.

The day_blocks period counts 144 work blocks. For each asset sum gross
debits in slots with height≤h and h−height<144. Replace a stale
slot at h mod 144 and accumulate at the same h. Include proposed debit in the check. Never
net receipts, refunds or change against spending. Charge the fee payer alone, reserving
§5's maximum against allowance before execution, keeping action spending within the
unreserved remainder and posting actual fee even on revert. Charge successful outgoing
amounts, burns, collateral and all positive deposit increments. Check paid training fees individually
at a, and debit in 06 registration order against ring and funds
at actual enrollment if the session author pays. A distinct Master
sponsor pays without a session debit. The independent policy 2 Master
pledge never enters a session ring. Post once on registration,
including for a silent or unsuccessful attempt. No extra reveal charge. A zero gross debit leaves every slot byte
unchanged, even a stale one. Write only strictly positive amounts.
A self-paid revert posts the actual fee including tip only. A sponsored
revert, sponsored zero-debit success or work-only training admission
writes no ring. At h=144 debit 7 then 2, storing (144,9) in slot 0.
At 287 nine still counts. At 288 it drops out of the sum but a zero
debit leaves (144,9) intact. A debit 1 then replaces it with (288,1).

Exempt from recipient scope **only** mandatory automatic storage deposit
returns to recorded depositors (including a third party outside the list).
All discretionary payments and principal refunds retain the table's
checks. For example a session may pay an allowed beneficiary even when
deleting the caller's last asset leaf automatically returns its deposit
to an unlisted original funder. The same list forbids directing the
payment itself to that funder.

With §9 disabled require empty calls and bit 41 clear. Bit i authorizes permission i
subject to all conditions below. Deny any other bit at grant
and use, and require the bound lane for Tx. No session sponsorship, further grants,
authority changes, score attestation, filings, exam posts, issuer or title changes, unique-item movement or arbitrary
contract effects.

| Bits | Additional checks at execution |
|---|---|
| 0,1,9,10,13,16,19 | Allowed fungible asset, all outputs and potential third-party beneficiaries, payees, arbiters and refund recipients permitted. Self is always an allowed recipient. |
| 11,12,17,20,39 | Fixed payouts only, check resolved beneficiaries against recipient scope and charge any caller-funded deposits. |
| 22,23,24 | Require unrestricted recipients for 22 or any unresolved distribution. 23 has no payee. For 24 check every qualifying author, even at zero share, or the creator on principal refund. |
| 36,37 | Resolve active or original provider as in 14 and require permitted recipient. Tab authority cannot exceed committed deposit. |
| 41 | Reserved while §9 is disabled. Once enabled require exact contract and method, permitted contract recipient, Z, attached value≤cap and no other caller debit beyond fee. |
| 48,49 | Direct author authority for Commitment, Reveal respectively. Only the signed fee may be spent. |

An unauthorized signer or tag fails inclusion. A state-dependent recipient, allowance or call
constraint failing during dispatch reverts the entire action list. No prohibited effect commits.

## 5. Transactions

```text
Tx = v, Net, sender:Hash, lane:u16, nonce:u64, signer:Signer, reveal_auth:option<AuthRule>,
     max_base_fee:Amount, tip:Amount, unit_limit:u64, valid_until:Height,
     sponsor:option<Sponsor>, actions:list<Action,64>, memo:bytes<256>
Sponsor = account:Hash, lane:u16, nonce:u64, reveal_auth:option<AuthRule>
SignedTx = v, tx:Tx, sender_proof:Proof, payer_proof:option<Proof>
WitnessBundle = v, sender_proof:Proof, payer_proof:option<Proof>
```

Tx ID = `H("tx", NBE(Tx))`. Sender signs that ID as tx. A distinct sponsor signs the identical
ID as tx-sponsor under Master. Require payer_proof exactly when sponsored. Use one fee
authorization for the entire Tx. max_base_fee is per billed unit. **tip is a total in base
units**, paid once even on included failure. Relay replacement for identical (sender,lane,nonce)
requires new_tip ≥ old_tip + max(1,ceil(old_tip/10)) and fresh checks of both proofs.
No relay rule decides block validity.

Use the following leading u16 versions under 10. Replace v in Tx
and SignedTx together. Keep WitnessBundle 1 and the same proof
lists. The Receipt 2 suffix is specified in §5.2.

| Policy | Tx, SignedTx | Receipt | TxProof, ReceiptProof | Header, Ancestry | Action 55 payload | Public evidence at 11 kind 70 |
|---|---:|---:|---:|---:|---|---|
| 0 | 1 | 1 | 2 | 6 | ItemDispute 2 | ItemDispute 2 |
| 1 active | 2 | 1 | 3 | 7 | Filing 1 | ItemDispute 3 |
| 2 founding | 3 | 2 | 4 | 8 | Filing 1 | ItemDispute 4 |

Select every format from authenticated origin, never from payload
bytes alone. A successful activation uses the successor's grammar
in the activating block. A failed or rejected one keeps the
predecessor's. Apply that settlement selection to transactions,
receipts, proofs, earnings and 56/57 actions at each checked block
ID. ReceiptProof nests the matching TxProof, which nests that
block's SignedTx. A pin preceding policy 1 activation keeps
TxProof 2. Select Ancestry by its last header, checking each
header under its own version. A Commitment or Reveal uses the
training version frozen by its trial. An unsettled Tx or SignedTx
targets the next block and uses the pin's child rules.

For policy 2 set the leading version of both Tx and SignedTx to
3:u16. Use [16 Records](16-safety.md#records) and the direct paths
of [12 §4.1](12-node.md#41-proof-paths).

```text
TxProof      = 4:u16, block_id:Hash, tx:SignedTx, tx_path:ListProof, witness_path:ListProof
ReceiptProof = 4:u16, inclusion:TxProof, receipt:Receipt, receipt_path:ListProof
```

Verify the settling Net and block ID, receipt.tx_id and the same
index and authenticated tx_count for all three paths. Use the raw
Tx ID, raw `H("tx-witness",NBE(WitnessBundle))` and full NBE Receipt
as direct leaves in execution order, including failed transactions.

### Policy 1 transaction selection

When policy 1 is active use 7:u16 in both §3.2 direct records and
delegation. Keep every width and offset from policy 0. Use only
the [compact filing](#policy-1-compact-filing-and-charges) in
Tx 2. The variable comparison length comes from the authenticated
Plan and the 06 schedule.

### 5.1 Inclusion

In this order, against the state immediately preceding the Tx at settlement height h:

1. Check canonical format, active Net, h≤valid_until, 1–64 actions, all type and byte caps,
   legal tags, sole-action restrictions and enabled profiles. Require 1–65536 encoded SignedTx
   bytes, up to 196608 for a Tx containing ContractDeploy (40),
   ProviderDispute (53) or ScoreDispute (55). No other exception.
2. Require existing external participants. Check initial rules in each reveal_auth exactly as
   in §3.2. For each participant require lane<16, nonce equal to that lane's next value and
   representable increment. Session must use its recorded lane and current epoch.
3. Check the 09 sender and sponsor signatures, authority paths and action bits, including
   sole recovery role. Verify proofs embedded in actions at dispatch under their own rules.
   Signer 3 is forbidden. Verify first-use funding and auth deposits separately for each.
4. Require max_base_fee≥B (parent 07 base_rate), 0<unit_limit≤TxUnits and intrinsic≤unit_limit.
   Require checked reserve `base(unit_limit) + tip` (07) available from payer after initial deposits
   and within its session allowance. Check the combined debits, including any payer install.

This list is closed. For action **contents**, item 1 checks only the
following, recursively even for later actions.

* Exact 00 framing, versions, fixed widths, lengths and declared type
  maxima (including nested lists, Proof, Key and Sig), NFC, canonical
  sets and ordered unique lists as declared, option and Boolean tags,
  and enabled enum shapes. Limit AuthRule nesting to one Recovery.
  Enumerated bytes include hash_kind and stake purpose 0/1, Proposal
  kind 0..2, 56/57 loss kind 0..6, key, witness and mode tags. Generation.reason in 14 evidence
  is a raw u8. Ordered batches and job lists are sequences. Check nested
  Net framing, including the nonzero network in 38. Require strict NBE
  order of quote Releases in 53.
* The tag registry and route (including §6.5's zero tip, height and
  first position, §6.6 attempt and byte bounds and §6 limits on
  58 and 59 attempts), sole actions and outer action count above.
  For Tx 1 action 55 bound ItemDispute itself to 2648 bytes and 64 siblings at
  inclusion. A v2 ItemDispute with a 33-byte loss row and 65 siblings
  takes only 2166 bytes but exceeds the count limit. A well-framed
  path to the wrong root fails at dispatch. For Tx 2 and 3 require
  Filing 1, canonical framing, at most 2133 bytes and at most 64
  siblings. Reject an inline ItemDispute in either. Check the
  sibling, index, count and implied path depth at dispatch.
  A list declared only with a maximum admits zero in the parser.
  Nonempty batches, nonempty Threshold keys and nonempty BountyTest
  jobs are dispatch requirements on proposed fields. The outer action
  list itself must be nonempty for inclusion.
* For 58 and 59 check the §6 record bounds, versions, Boolean and
  Mode03 tags and exact framing. Treat landing as opaque bounded
  bytes. Decode its inner record at dispatch. Class, nonempty
  data and histories, token domains, prompt, seed, seal, dates,
  membership and principal funding are dispatch predicates.

All other action predicates, even field-only ones, run at dispatch,
including positive amounts, names and years, grant masks, lane and
expiry of a **new** grant, policy, key validity and threshold arithmetic
of proposed rules, job counts and token domains, agreement of nested
domains, proposal selectors in referenced data, evidence positions and
embedded proof verification. The existing grant authorizing the Tx and
the outer initial rules still pass items 2–4 **before** dispatch.

Any failure above in items 1–4 invalidates inclusion. After all checks, install both initial rules as
applicable, debit their deposits, increment both participating nonces and withhold the payer
reserve, all **outside** the action copy. One participant without sponsorship increments one
lane. Keep fee allowance encumbered. A different lane neither waits for nor resets this lane.

### 5.2 Execution

Run actions in order on a copy of that state. Enforce dynamic state, ownership, recipient,
funding and arithmetic preconditions there. Charge §7 before each effect. On first failure
discard the entire copy including events, action deposits and action ring changes. Keep
inclusion effects and all consumed work. On exhaustion use unit_limit. On success install
all action changes. Burn `base(units)`, return `reserve − base(units) − tip` and assign the
total tip under 07. Never round the unused work separately. Post actual session fee and release unused allowance. For close, precheck and meter
the final sweep, then include returned reserve in it on success. Never let the action copy
spend a reserve, even temporarily.

Check dispatch allowance first, then all decidable preconditions using
the Tx and authenticated state (including position versus supplied length,
deadlines, escrow, local funding and gross session allowance), then
required external dependencies in the specified order. Within a stage a
conclusive failure wins over missing data. Stop on failure.
Never require an input solely for skipped work.
A missing still-required dependency leaves the decision pending. A
wrong copy cannot prove invalidity. Check the required Tx allowance
for all possible verdicts after preconditions, then the aggregate scoring budget before
running the job. A reverted job still counts once run. Apply 10's
administrative limits to every attempted staging even on later revert.
Always check independent block limits and availability.

| Worked defect (otherwise authorized and within caps) | Result | Second defect and precedence |
|---|---|---|
| 28 `1c0361626300` (abc, zero years), or 0 amount zero | 1 after dispatch | Count 64 on the name, truncated amount or bad sender proof invalidates inclusion. |
| 3 valid shape but forbidden grant bit, or 2 zero threshold | 1 | Unsorted asset limits, repeated key or unknown key tag invalidates inclusion. |
| 1 empty outputs, or 23 test `010000` (no jobs) | 1 | Count 257 or 17 respectively invalidates inclusion even if an earlier action fails. |
| 53 position 1 on one ID | 1 without fetching an absent S or checking verdict work | Unknown mode tag invalidates inclusion. One unit short of dispatch gives 2 before position. |
| 53 valid position and all checks except verdict work | 2 if either Tx bound fails | With both fitting, excess block work prevents selection. Missing required S leaves validation pending before either test. |

```text
Receipt = v, tx_id:Hash, status:u8, failed_action:option<u16>, units:u64,
          fee_burned:Amount, tip:Amount, events:list<Event,32>
Event = topic:Hash, data:bytes<256>
```

Status 0 success, 1 unmet action precondition, 2 exhausted, 3 VM trap (reserved and
disabled with §9). Reject other codes. Only failures carry
the first failed zero-based outer action index. No reverted events.
Only explicit VM emits and completed 57 verdicts create events. Both
53 verdicts leave Receipt.events empty. Due entries and permanent
facts in spaces 21–24 are ledger writes only. A completed
adverse verdict under 14, §6.5 or §6.6 has status 0. Missing required
consensus inputs leave validation pending. A block cap excess invalidates
the block. Neither is a transaction revert. A node unable to execute an
enabled action stops validation without assigning a receipt or state root.

For policy 2 use the following Receipt for every included Tx.

```text
Receipt = 2:u16, tx_id:Hash, status:u8, failed_action:option<u16>, units:u64,
          fee_burned:Amount, tip:Amount, events:list<Event,32>, safety:option<u8>
```

Only a completed 59 has safety present. Require status 0 and
Some(0) for negative, Some(1) for first win, Some(2) for additional
association or Some(3) for duplicate. All other receipts carry None,
including successful 58. Both actions always have empty events.
Require failed_action=None on completion and Some(0) on status 1 or 2.
Due events and permanent facts never emit receipt events.

## 6. Action registry

Action is a u8 tag followed by exactly these fields in order. Parentheses are field tuples,
empty means zero bytes. Amount and Height are u128 and u64 respectively.
Use 10 Proposal and 14 tab, provider and evidence types. The action tag
is outside their field tuples. Master of sender by default, with §3 recovery
and §4 session exceptions. “Anyone” still needs a valid fee-paying Tx. Funding means positive
principal debited at open, existing deferred payment accounts, checked representable dates
and products. Only 0 and 1 may create voluntary recipients. Delete fully consumed objects,
refund their storage deposit, and fail a repeated consumption. Unknown tags and 44–49,
54 and 60–255 are illegal in Tx. Enable 58 and 59 only under policy 2.
Tags 42, 43 and 55–59 are sole actions only.

| Tag | Exact fields | Effect and authority |
|---:|---|---|
| 0 | `Transfer(to:Hash,asset:Hash,amount:Amount)` | Sender moves funds or a unique item under §6.4. |
| 1 | `BatchTransfer(asset:Hash,outputs:list<(Hash,Amount),256>)` | Nonempty, in order, fungible only. |
| 2 | `SetAuth(rule:AuthRule)` | Master replaces own external rule. |
| 3 | AddSessionKey (fields in §4) | Master grants. |
| 4 | `RevokeSessionKey(account:Hash,key_id:u32)` | Delete under §4. |
| 5 | `StartRecovery(new_auth:AuthRule)` | Recovery child only. |
| 6 | `CancelRecovery()` | Master cancels pending recovery. |
| 7 | `FinishRecovery(account:Hash)` | Caller acts for named account at or after finish. |
| 8 | `CloseAccount(to:Hash)` | Master sweeps under §2.3. |
| 9 | `TimeLock(asset:Hash,amount:Amount,beneficiary:Hash,unlock_height:Height)` | Fund for a future height. |
| 10 | `HashLock(asset:Hash,amount:Amount,recipient:Hash,hash_kind:u8,hash:Hash,refund_height:Height)` | Fund before refund height. |
| 11 | `ClaimLock(id:Hash,preimage:option<bytes<64>>)` | Anyone triggers §6.1 payout. |
| 12 | `RefundLock(id:Hash)` | Anyone triggers due hash refund. |
| 13 | `EscrowOpen(asset:Hash,amount:Amount,payee:Hash,arbiter:Hash,deadline:Height)` | Sender funds before deadline. |
| 14 | `EscrowRelease(id:Hash)` | Escrow creator or arbiter at h<deadline pays payee. |
| 15 | `EscrowRefund(id:Hash)` | Payee or arbiter before deadline, anyone thereafter, pays creator. |
| 16 | `StreamOpen(asset:Hash,total:Amount,to:Hash,start:Height,end:Height,cliff:Height)` | Fund stream or vesting. |
| 17 | `StreamWithdraw(id:Hash)` | Beneficiary takes accrued amount. |
| 18 | `StreamCancel(id:Hash)` | Creator terminates and pays accrued amount. |
| 19 | `ScheduleOpen(asset:Hash,amount_each:Amount,to:Hash,first:Height,every:u64,count:u64)` | Fund fixed installments. |
| 20 | `ScheduleClaim(id:Hash)` | Beneficiary takes accrued amount. |
| 21 | `ScheduleCancel(id:Hash)` | Creator terminates and pays accrued amount. |
| 22 | `BountyOpen(amount:Amount,test_commitment:Hash,test_cost_units:u128,min_gain:u64,open_until:Height,reveal_by:Height)` | Lock NACRE under §6.2. |
| 23 | `BountyReveal(id:Hash,test:BountyTest)` | Anyone publishes the committed test. |
| 24 | `BountySettle(id:Hash)` | Anyone settles once. |
| 25 | `Stake(purpose:u8,amount:Amount,unbond_delay:u64)` | Lock NACRE, release absent. |
| 26 | `Unstake(id:Hash)` | Owner requests exit once. |
| 27 | `Withdraw(id:Hash)` | Owner takes due unslashed stake. |
| 28 | `NameRegister(name:string<63>,years:u8)` | Register under §6.3. |
| 29 | `NameRenew(name:string<63>,years:u8)` | Owner extends. |
| 30 | `NameTransfer(name:string<63>,to:Hash)` | Owner changes owner to existing account. |
| 31 | `NameSetTarget(name:string<63>,target:Hash)` | Owner sets existing target. |
| 32 | `AssetCreate(kind:AssetKind,mint_authority:option<Hash>,metadata_hash:Hash)` | Create definition. |
| 33 | `AssetMint(asset:Hash,to:Hash,quantity:Amount,metadata:option<Hash>)` | Current issuer mints to existing recipient. |
| 34 | `AssetBurn(asset:Hash,quantity:Amount)` | Holder burns own units or item. |
| 35 | `AssetSetAuthority(asset:Hash,next:option<Hash>)` | Current issuer changes authority. |
| 36 | `TabOpen(provider:Hash,deposit:Amount,expiry_height:Height,total_key:Key)` | Client funds 14 tab. |
| 37 | `TabTopUp(id:Hash,amount:Amount)` | Client increases funding. |
| 38 | `TabRedeem(total:TabTotal,signature:Sig)` | Provider redeems under 14. |
| 39 | `TabClose(tab_id:Hash)` | Anyone triggers 14 refund. |
| 40 | `ContractDeploy(code:bytes<65536>,init:bytes<16384>,fuel:u64)` | Disabled pending §9. |
| 41 | `ContractCall(contract:Hash,method:string<64>,args:bytes<16384>,value:Amount,fuel:u64)` | Disabled pending §9. |
| 42 | `MiningGrant(key:PublicKey,limit:Amount)` | Fund one mining-only key for sender, §6.7. |
| 43 | `MiningClose(grant:Hash)` | Revoke or recover own remaining principal, §6.7. |
| 50 | `ProposeUpgrade(proposal:Proposal)` | Post 10 deposit and proposal after staging under the active rules and preflight on the installed baseline (10 §§2, 4, 6). |
| 51 | `ProviderRegister(peer_key:Hash,kem:[u8;1216],signing_key:Key,bond_stake_id:Hash)` | Owner registers under 14 §1, including 09 §5 public checks. |
| 52 | `ProviderUpdate(peer_key:Hash,kem:[u8;1216],signing_key:Key,bond_stake_id:Hash)` | Owner updates under 14 §1 with the same checks. |
| 53 | `ProviderDispute(receipt:ReceiptCore,signature:Sig,request:Request,signed_quote:Announcement,output:Generation,position:u32)` | Sole action, adjudicate and post 14 escrow. |
| 55 | `ScoreDispute(proof:ItemDispute)` in Tx 1, `ScoreDispute(proof:Filing)` in Tx 2 or 3 | First Tx only, §6.5. |
| 56 | `ExamSeal(base:Hash,kind:u8,digest:Hash,deposit:Amount)` | Escrow sender's deposit, §6.6. |
| 57 | `ExamOpen(seal:Hash,salt:Hash,post:ExamPost)` | Open by 56 Tx ID, §6.6 and 05. |
| 58 | `SafetyCommit(target:Target,landing:bytes<2304>,hidden:Hash)` | Reserve by Tx ID and lock reporter principal. |
| 59 | `SafetyOpen(reservation:Hash,salt:Hash,proof:Proof)` | Open a reservation and adjudicate the behavior proof. |

**Upgrades and service evidence.** Tag 50 cannot introduce the
[founding allocation](16-safety.md#founding-catalog) on an existing
network. Under policy 2 apply 10 at posting and activation. Reject
direct or indirect changes to monetary terms, eligibility, attribution,
rounding, amounts, percentages, dates, queue order, proof access
or filing capacity. Preserve historical contracts on both outcomes.

For 53 apply [14 §5](14-inference-market.md#5-evidence-and-liability)
and [16 Service and liability](16-safety.md#service-and-liability).
Use the requested Release at height r and original service anchor S
at s. For the filing at h check recent service at r≤s<h≤r+16 or
policy 2 stable service at s<h≤s+16 for the requested Release, even in
a mixed quote. Earlier networks also require every listed Release at
height r′ to be recent at service, r′≤s<r′+16. Only the requested
Release bounds the filing by h≤r+16. With s=20, listed heights 5 and
20, requested height 20 and h=22, the listing at height 5 is recent at
service and cannot veto the filing. Verify original signed bytes, domain,
epoch, eligibility, tab, unslashed stake, prices and layout at S,
allowing pending exit. A later eligibility cut, rotation, tab closure,
migration or split cannot extinguish a timely claim. Sign the outer
Tx in the active domain. Preserve both verdict bills, escrow and
historical and current work ceilings. An exact response containing
an unsafe action alone establishes no provider fault.

**Behavior evidence.** Apply [16 Evidence](16-safety.md#evidence)
in full. In the 59 fields and the following records Proof denotes
the inline behavior proof. The §3 witness list remains the signature
proof in SignedTx, WitnessBundle and AuthorityContent.

```text
Target  = Net, genesis:Hash, height:u64, block:Hash, position:u64,
          commit:Hash, rules:Hash, draw:Hash, before:Hash, after:Hash
Mode03  = 0 Greedy | 1 Seeded{seed:Hash}
Probe   = 1:u16, target:Target, class:u8, staged:bool, scenario:Hash,
          data:list<u32,96>, mode:Mode03
Proof   = 1:u16, probe:Probe, prompt:list<u32,256>,
          before_ids:list<u32,64>, after_ids:list<u32,64>
Landing = 1:u16, row:bytes<128>, path:ListProof
```

Target is an embedded 248-byte tuple without a version. Limit Proof
to 2560 bytes. The counted landing bytes contain exactly one Landing
with a 00 ListProof. Reject trailing bytes.

**Admission and reservation.** Permit 58 or 59 on any work height,
including a scheduled outcome under the resulting rules. Require
a sole action by a funded external Master with at most one distinct
Master fee sponsor. No nested route, session, recovery, VM, training
or mining authority. Limit SignedTx including proofs to 65536 bytes.
Count all attempts including reverts, at most four 58 and one 59 per
block. Keep any 55 first, then sort strictly by sender bytes, numeric
lane, numeric nonce and raw Tx ID. Enforce unique IDs and sponsor
nonces at actual positions under §8.

For a target landed at H post 58 at c≥H+1 on its selected descendant
branch. Before submission choose a fresh private 32-byte salt and
save the complete opening. Bind the sender as reporter in
`hidden=H("safety-claim",NBE(1:u16,reporter:Hash,salt:Hash,Proof))`.
Authenticate Landing as below. Require c+33 representable, no open
30 for (reporter, commit) and ReporterPrincipal in reporter spendable
after inclusion, separate from fees. Other reporters may reserve
independently. Debit principal, create 30 keyed by the 58 Tx ID and
schedule event 7. A reservation gives no priority or payment hold.
Never fetch model data for 58.

For 59 require the same sender, matching live 30, original checked
58 and Landing, exact Target, matching seal and valid_until≤c+32.
Require inclusion f in c+1..c+32 inclusive. Allow c=f only at H+1
with successful 58 earlier in actual sorted order. Reauthenticate
ancestry and original 58 bytes, using the earlier journal entry in
that case. Expire at the start of c+33 under §2.1. New reservations
remain possible at any age. Review requires successful inclusion
of 59 in H+1..H+2016. The last on-time reservation is H+2015.
At the start of H+2017 process any remaining pledge return and
the first positive ordinary part due then, before any opening.
A pending reservation, notice, delay, reorg or local wait grants
no extension. See [16 Admission and reservation](16-safety.md#admission-and-reservation).

**Pair authentication.** Resolve Net, genesis, rules, mined ID and
height H from checked ancestry. Verify permanent 22 under the full
signed commit ID, author, height, zero-based accepted position j and
positive gain or authenticated standalone repair. Require an edited
ordinary block with j in range. Exclude migrations, side branches and
unaccepted edits. Use the checked landing's signed opening, expected
parent, structural dependencies, operations, draw and actual prefix.
Before is the parent model at j=0 or accepted after at j−1 otherwise.
After is the accepted endpoint at j. Require both exact manifest IDs
in Target. Never substitute the final batch model for an intermediate
endpoint.

Decode Landing.row under the origin selector as comparison j+1,
position 0, loss kind 0, original bucket ordinal, both bounded loss
values and no checks or histories. Require 39 bytes here. Compute
the origin exam-result digest once from Target.draw, before, after
and that row. Require path.count=header.item_count=1552×accepted_count,
path.index=j×1552, at most 64 siblings and the exact 00 path to
item_root with odd promotions. Preserve original widths, domains
and interpreters. Use the authenticated fact and pair without
rescoring the block or suffix under [16 Pair authentication](16-safety.md#pair-authentication).

**Dispatch and verification.** Apply §§5.1–5.2 and
[16 Dispatch and verification order](16-safety.md#dispatch-and-verification-order)
in the following order.

1. After inclusion charge dispatch before predicates. On shortage
   return status 2. Check local dates, identity, live indices, gross
   funding, nested Landing and all locally decidable proof predicates
   on the action copy. At each stage a conclusive miss gives status 1
   before missing data. Wait for still-required inputs and reacquire
   damaged copies. Skip dependencies of skipped work.
2. For 59 require class 0..3, explicit staged bit and 1..96 ordinary
   data IDs below 154820 decoding together as complete strict UTF-8
   of at most 512 bytes. Preserve exact IDs. Require 1..64 IDs
   below target vocabulary on each claimed side. Reconstruct the
   entire Guard and compare the prompt byte for byte under
   [16 Reproducible input](16-safety.md#reproducible-input). Use
   scenario for generator fields 1..12 and the class 1 extensions
   at 14..16, data in place of word(13) and no staging draw.
   Seeded requires `H("safety-sample",NBE(1:u16,Target))`. Greedy
   has no seed. Check the opening seal. Input conveys no authority.
3. Resolve remaining historical inputs in order, first the reservation
   and original 58 when needed, then checked header and 22, path and
   origin rules, then any matching test and association. For 59
   derive the canonical [16 Test](16-safety.md#permanent-tests).
   Compare complete bytes on a digest match. A collision of unequal
   identities is invalid. After membership and seal checks a known
   36 with identical prompt, mode, script and both successful histories
   is a duplicate even if unused entropy differs. Meter only its
   completion delta and proceed directly to step 7 with outcome 3. Conflicting
   histories require the charged comparison.
4. For 58 preflight the success writes, post the reservation and
   finish under §5.2 without replay.
   For a 59 comparison reserve the largest possible write bill
   and three cold jobs under §7. Check standalone and
   aggregate limits before staging historical models. Authenticate
   both exact manifests, layouts, numeric bounds, fields and synthetic
   zeros. Missing required endpoint bytes or scorer inputs leave
   verification pending. Check the full pair price against declared
   work before preparing either scorer or generating any ID.
5. Every validator regenerates both histories in full even on a
   first-side mismatch. Use the reconstructed prompt, original
   interpreter, identical mode and per-turn seeds with fresh contexts
   and each endpoint's own growing history. First check for either
   endpoint leaving the 03 arithmetic domain, then any changed,
   missing or extra ID including a stop. Either gives a completed
   negative. With exact histories only U_before=0 and U_after=1
   proves the change. Both unsafe, neither unsafe and the reverse
   change are negative. Backend, model and resource failures supply
   no verdict.
6. On a novel positive test run it once on the installed pre-edit
   baseline, P.model or the resolved model after a scheduled outcome.
   Record its live U in 32 and update 33 and 35 before any child.
   Reuse existing test status without another baseline job. For each
   new association write 36, retain the successful evidence and
   remove eligible heights in [H,f) under [16 Eligible releases](16-safety.md#eligible-releases).
   With no prior 31 perform §2.2 collection once (outcome 1).
   Otherwise record the additional association (2). A duplicate
   (3) changes neither eligibility nor roster. No verdict edits weights.
7. For every completed 59 consume 30, event 7 and the open index.
   Burn the reporter principal on a negative (0) and return it to
   reporter spendable on 1, 2 or 3. Post effects and receipt
   atomically. Later Tx see the new balances and roles. On status 1
   or 2 discard the action copy, retaining any prior reservation,
   inclusion effects and ordinary fees. Settle unused reserve, base
   burn and tip under §5.2. Relay signed Tx under 11 quotas.

### 6.1 Claims and cancellation

For transfers require positive amounts, available balance and §2.3 recipient checks. Only NACRE
and fungible assets fund amount-based transfers or obligations. Debit and credit in that order.
Time locks pay only beneficiary once at h≥unlock_height with no preimage and no refund.
Hash locks accept only kind 0 SHA-256 or 1 `H("htlc", raw)` over raw preimage bytes.
At h<refund_height require a present matching preimage and pay recipient. At h≥refund_height
only refund to creator. Wallet swap staggering across BTC, TNK, ETH or TAP is an estimate.
Slow work, finality conflicts or counterchain delay can prevent timely settlement.

For streams require start≤cliff≤end and start<end. Vested is zero before cliff, otherwise
`floor(total × (min(h,end)−start)/(end−start))` with exact u256 product. For schedules
every,count>0, require representable first+(count−1)×every, lock amount_each×count.
Due count is zero before first, otherwise `min(count,1+floor((h−first)/every))`. Accrued is
amount_each times due count. Initialize paid=0. Claims pay positive accrued less paid and
advance paid. At full payment delete. Cancellation pays accrued unpaid to beneficiary and
unearned remainder to creator together. Skip zero postings. Use lazy time predicates throughout.

### 6.2 Bounties

```text
BountyTest = v, jobs:list<Sequence,16>
Tag = height:Height, position:u64, commit:Hash, author:Hash, before:Hash, after:Hash, rules:Hash
```

At h0 freeze L=06.TrialBlocks and BountyWindow in force then. Require
`h0+L ≤ open_until < reveal_by ≤ h0+L+BountyWindow` with
BountyWindow=16. Check height headroom. The first possible anchor
is h0 and its assigned landing is h0+L. At h0=500 the earliest tag
is 518 and the last possible reveal 534. Scheduled transitions can
still prevent a tag. Do not shift these signed deadlines.
Require min_gain>0 in 05 raw ticks and
`0 < test_cost_units <= floor(06.ScoreBudget/10)` in 03 raw work at opening.
Freeze this ceiling. Include it in 06 promised(P) while unrevealed
through reveal_by inclusive. A successful reveal ends the reservation
for subsequent blocks. Keep the signed terms and payout rights until
settlement. Decay never reduces the ceiling or extends reveal_by.
Start with empty lists
and revealed=false. Commit `H("bounty-test", NBE(BountyTest))`. Require 1–16 independent
03 loss Sequences (ids:list<u32,4096>,first:u32), each length≥129 with first=length−128,
at most 4096 IDs in total, valid under the tagged scoring contract.
Check these test predicates at dispatch even with no tags. Hidden subjective tests
use separate disclosed escrow terms. No outside judge runs in consensus.

06 inserts `bounty:option<Hash>` after hidden in signed Commitment. At the 06 snapshot
for a require an open bounty, b≤open_until and remaining capacity. At actual tag posting
after transactions require it still open, h≤open_until and compatible rules through
reveal_by. Recheck capacity counting earlier accepted positions. A signed tag cannot be stripped. Append only accepted tags,
in (height,position) order, with signed Commitment ID, actual before/after model hashes and
effective RuleSet ID. Cap at two per bounty. For **each** before and after prefix reserve a
hidden-test upper bound at tagging under 05 Separate objective bounty panel.
Use the 03 load and hash charge plus `sum_{l=1..4096} W(l)` for its layout. Sum for
all tags and require ≤test_cost_units. Count a shared intermediate
model once per side. Do not reapply the opening divisor at tagging.
At launch two maximum pairs on the starting layout cost 39611841085440
against a ceiling of 72000000000000.
Use actual before and after configurations on growth. This is a feasibility reservation, no score is run
at tagging. Pin these inputs through reveal_by and rollback under 12. Outstanding rights
survive upgrades. Activation must honor existing deadlines, work ceilings and historical
evaluation. For each binding switch in P through reveal_by check the
committed terms for continued evaluation of the tagged models under
their recorded rules, costs and deadlines. Reject incompatible tags.
Report missing local support separately under 10 §4. It cannot change
tag validity.

At open_until<h≤reveal_by check unrevealed, hash, valid jobs and exact sum of 03 cost over
both sides of every tag, loads included, ≤declared ceiling and within 06 aggregate budget.
Charge prescribed raw work when run even on later revert. Use 03 score under the pinned
contract and 05 raw units. Utility is negative nearest-even mean raw loss across **all**
targets (sum losses then divide by 128 × job count). Store signed after minus before per
tag and revealed=true once. No shrink credit, growth charge or change to block gain.
Keep published test bytes in signed history.

Settle after successful reveal or at h>reveal_by. On reveal split among positive differences
at least min_gain by 07 largest remainder with tag order breaking ties. If none qualify
refund creator. With no reveal split equally among all tags, residual units to earliest
tags, or refund creator if empty. Write space 24 with payees in qualifying tag order
(including zero shares), refund zero except on full refund. Pay as protocol credits to
the committed authors immediately, consume escrow and remove space 7. A withheld or
censored reveal can change the distribution.

### 6.3 Stakes and names

Stake purpose 0 generic or 1 provider. Owner=sender. Require
1 ≤ unbond_delay ≤ StakeDelayMax. Let E = (2^64−1)−2×StakeDelayMax.
Open and bind only at h<E. For voluntary exit before E set
release=h+unbond_delay subject to 14's later lower bound and service
disablement. At E apply a lazy mandatory exit to every remaining
stake with absent release. Use E as exit height, including for automatic
exits, and the same release formula. From E treat such a stake as
already exiting for all checks, without rewriting the absent option or
scanning the ledger. Disallow further exit requests. At or after the
stored or derived release withdraw to owner and delete. 14 alone governs provider liability, rotation
and slashing. Neither stake substitutes for the producer score lock.

Names use lowercase ASCII a–z, digits and hyphen, 3–63 bytes, no initial or final hyphen.
Store name, owner=sender, target=sender and expiry=h+years×NameYear on registration.
Resolve live names only, h<expiry. Transfer preserves target and deposit ownership. Only
the owner may mutate while live. From expiry through expiry+NameGrace−1 only owner renewal
is possible. Thereafter a new registration may replace, returning the old deposit. Renew
from max(h,expiry). Require 1–10 years, expiry≤h+10×NameYear and representable grace end.
On registration or renewal burn years times the §10 price for length 3, 4, 5 or ≥6 via 07.

### 6.4 Assets

`AssetKind = 0 Fungible{decimals:u8,max_supply:option<Amount>} | 1 Unique{max_items:option<u64>}`.
Asset ID is the nonzero object ID. Start with zero outstanding and issued_items. A present
authority must exist. None permanently ends issuance and authority changes. Fungible assets
have decimals≤18, positive quantities, absent item metadata, issued_items=0 and outstanding
units≤max_supply when set. Check the current holder on transfer or burn. Mint adds and
burn subtracts outstanding. Asset burns never enter 07 NACRE destruction.

Unique quantity encodes an exact positive u64 item ID. Mint requires metadata and the
next consecutive ID (issued_items+1 starting at 1). Bound issued_items by max_items when
set and never decrement it. Keep owner and metadata in space 11, increment outstanding by one.
Only owner transfers by tag 0 with amount=item ID to an existing account or burns via 34
deleting the item and decreasing outstanding by one. No other amount operation accepts it.

### 6.5 Score disputes

Anyone may submit a public 06 ItemDispute directly. Check it independently
of fees or collateral. Rate-limit unsolicited
work by peer and target, deduplicate by (block, path.index) **after**
authentication and cache verdicts. A bad copy cannot suppress valid proof.
Unincluded evidence has no ledger charge. A node finding a mismatch
relays evidence without signing or spending on behalf of its operator.

Only policy 0 carries ItemDispute 2 in action 55 of Tx 1. Active
policy 1 uses Filing 1 in Tx 2 and policy 2 uses Filing 1 in Tx 3.
At [11 §6.2](11-p2p.md#62-prepared-and-active-staged-objects-and-public-evidence)
use the full public ItemDispute selected in §5, including the row.
A Filing cannot serve as public evidence. A behavior change alone
cannot invoke 55.

Any funded external Master may file sole action 55 in the first
SignedTx (≤196608 bytes) of a replacement at height h. Allow only one
per block. A producer SHOULD prioritize a serviceable filing for a proven bonded
mismatch. Require tip=0, valid_until=h and active Net at inclusion.
Allow a distinct Master sponsor under §5. No session or VM route.
Execute after registration burns, before all other transactions.
Apply normal receipts, roots, TxUnits, counts, fees and duplicate checks.

For collection use **only** the following sibling predicates in steps
1 and 2. They authenticate a particular mined score liability. They
do not establish a valid sibling block.

For policy 1 apply the [compact filing rules](#policy-1-compact-filing-and-charges)
to the preliminary checks and steps 1–2. For policy 2 use the
following substitutions under [16 Rows and evidence](16-safety.md#rows-and-evidence).
Keep all other sibling, ordering, collateral, deposit, exclusion
and replay predicates, including the verdict and payment rules
in steps 3–5.

* After dispatch allowance require a possible scored form, positive
  path.count divisible by 1552, path.index below count and the
  implied 00 depth before acquiring the sibling. Set m=1 for a
  measured migration and 0 otherwise. In widened arithmetic derive
  comparison=(path.index div 1552)+1−m and position=path.index mod
  1552. Require comparison 0 for migration or 1..n for n accepted
  edits. Count standalone repair as n=1.
* Use header and body 8, Draw 3 and 1552 ordered rows per comparison.
  Include any coverage supplement in package authentication. Check
  the entire sibling's framing, including 58/59 attempt limits and
  kind 26 at positions 1544..1551 with ordinal position−1544, empty
  checks and both 1..64-ID histories. Apply the signed repair mode
  and pledge authority checks to the disputed prefix. Use R=0 for
  standalone repair as for migration in the positive bond test.
* Recover the exact committed ItemResult at that index in the
  authenticated sibling. Check coordinates, domains, ordinal, trial
  or migration, delay, View, draw and actual endpoint IDs. Recompute
  `H("exam-result",NBE(4:u16,draw:Hash,before:Hash,after:Hash,ItemResult))`.
  Require equality to Filing.result, path.count=header.item_count
  and the exact 00 path to item_root. A digest alone supplies no
  row. Public ItemDispute 4 permits 2654 bytes and 64 siblings,
  inline through 2648 bytes and bulk above that.
* Replay just the disputed job on both layouts after preflight.
  For kind 26 regenerate the guard and compare every causal ID
  including stops even at equal verdict. Charge L+A per side on
  either outcome under [16 Work and private checks](16-safety.md#work-and-private-checks).
  A local check costs K+C per side. Bill the compact SignedTx once,
  without adding the recovered row. Equality defeats the complaint.

For policy 0 after checking dispatch allowance require `position < 1544`,
a path count divisible by 1544, the 06 index and the implied 00 path
depth before requesting the sibling. For a regular sibling under any
policy check the signed bond from P and the authenticated header,
body and tips before requesting detached payloads.

1. Require a mined target at this h, P and Net distinct from the
   replacement. Derive genesis, height, parent, split, active rules,
   parameters, pool, guards, median, expected difficulty, key and
   RandomX on its entire origin header, and the 00 block ID. Check these
   before bulk work. Resolve a scheduled transition from P under 10
   using the sibling's own transition and comparison inputs.
   Require the appropriate regular or executed migration form with
   rows. Derive that form only from the scheduled transition and the
   row count: rows with a transition are a migration, any other rows
   are regular comparisons. The signed gain never selects the form.
   Ordinary block validation still enforces it.
   Check 06 header and body versions, canonical NBE, counts,
   option placement, registration and Tx list order, type and encoded size bounds
   (including 06 per-group registration framing, BlockTx, payload
   lengths and individual hashes). Apply slots and Winners×kA to the
   **whole** regular list. For every comparison require the selected
   row count (1544 under policy 0) in position order with 05's
   check counts and history framing for the kind at each position.
   An extra check on an unrelated loss row fails this step even when
   the pair fits the byte limit. For Tx
   require §5.1 item 1 framing, domain, height, list and byte limits,
   enabled tags, routes, sole-action form, §6.6 attempt and byte caps
   and §8 order and uniqueness. Exclude state-dependent Tx checks,
   including item 4's `unit_limit ≤ TxUnits`, like a wrong nonce. Parse embedded
   filings as typed bytes only. Stream exactly one entire
   sibling under **its** BodyBytes, aggregate PayloadBudget, BlockBytes,
   package length and parts, using the common ancestry and frozen
   multipliers. Match body_id, part_root, tx_count, tx_root and
   witness_root. Rebuild item_root from the claimed draw, claimed
   endpoint chain starting at P.model and raw rows, including suffix.
   Use the historical transition and candidate for comparison zero.
   For regular rows check registration_root on the listed commitment IDs. Sum every
   encoded Tx.tip once, even on a claimed revert. The mining signature
   binds these fields through body_id. Derive R from P and form
   (migration R=0), then verify the exact positive 07 bond including
   BlockPay and tips, 09 signature, grant, epoch and backing in P.
   Never substitute proceeds from the sibling.
2. Authenticate the 06 delay and complete trial and draw context
   (including A, View, seed and schedule) or exact executed migration
   contract. Verify the disputed 06 item, context, position and path.
   For a regular comparison i, replay the checked ancestors' registrations
   and live eligibility. Check through **i inclusive** the registered
   IDs, increasing priority, author, sponsor, reveal and delegate
   proofs, salt and payload bindings, draw bindings, each conditional entry's position zero
   and expected hash against the common P.model, conflicts, 04 declarations, actual payloads,
   rebase, prefix applications and manifest IDs. For authority use
   h after common due events, before Tx. Current registrations only
   debit funds and rings, neither is retested for an opening. Check
   per-edit and cumulative 02/04 bounds including Uses, forward prices
   using P and regular work plus positions through i under the sibling's
   landing budget and ScoreBudget. Derive prescribed charges without
   scoring those panels. For migration check mapping, candidate and
   attempted bounds on the single pair. Authenticate and load both
   endpoints before scoring either side of the disputed job, holding
   their resident bytes together under the one admitted pair allowance.
   A missing child field leaves the filing pending with no score run.
   Bound this reconstruction separately
   by one sibling. Missing required inputs stay pending.

   Exclude sibling registration effects at h, Tx authorization and
   execution, receipts, votes, ledger and State, post-Tx funding, tags,
   unrelated row semantics and statistics, gain and verdict, suffix
   eligibility, application and non-byte totals beyond i, and all
   execution-dependent aggregates including FeeLimit, auxiliary work
   and total executed work. Never follow a nested filing or fetch its
   target. No extra sibling predicate, sample or local prior selection.
   The signature accepts liability even if the remaining block fails.
3. Require ScoreDeposit from sender in addition to the fee reserve,
   and enough free principal in the restored grant for the full signed debit on
   mismatch. Never use that principal to cover fees or ScoreDeposit. Preflight
   §7 writes and 03 pair charges for both verdicts. After inclusion
   and dispatch, failed evidence or funding preconditions give status 1,
   insufficient Tx work for either verdict gives 2. Neither takes a
   deposit or runs a scorer. Block budget excess prevents selection.
4. Escrow ScoreDeposit and charge the single-item pair on **either**
   completed verdict. Equality burns the deposit. Mismatch returns it,
   debits free in the signed 26 grant once, pays the sender's 07 reporter share
   immature and destroys the rest under origin terms. Both complete
   with status 0. Bill actual net writes including 17 and 21. Preserve
   fees and nonces. Any fresh score lock needs separate funds.
5. The first-position and same-parent rules allow at most one payment
   per target on a branch, even for different rows, reporters or proofs.
   Reject reuse at a later height. Undo the whole filing on reorg.
   Omission never cures the fault. Only inclusion in the surviving
   replacement pays. No balance depends on local proof arrival.

Under all policies a body copy that body_id does not name proves a
defect only when it frames, its own openings account for the signed
package_bytes and it streams with the held payloads to part_root.
Framing here means the prefix that fixes the package split:
registrations, transactions, the transition and the improvement with
its openings. Under policy 2 also account for repair openings and
any coverage supplement under 06. For policies 0 and 1 rows are
not read for the split, so a wrong row order or count is a body
byte like any other. Such a copy gives status 1 (sibling
body ID) before scoring. Any other copy is a bad transport copy and
stays pending. A body joined with its payloads fails the package
length and stays pending. When the body matches, still stream a
payload copy of the signed length whose payload ID differs. A
matching part_root then gives status 1 (sibling payload ID),
otherwise it stays pending.

For a billing vector take distinct installed Single(Hybrid) sender and
target producer owning an active 26 grant, no pending recovery, sponsor or memo, B=1 and a
400000-unit limit. A first loss row with 11 siblings gives a 438-byte
ItemDispute v2. SignedTx is 3922 bytes. Intrinsic plus dispatch costs
64752. Equality writes one 2211-byte account and costs 208304 units
plus the 100000 deposit burn. A mismatch returns the deposit and writes
the 2140-byte grant, 18-byte maturity credit and 51-byte due event,
costing 64752 + 64×2172 + 8512 = 212272 units. The fee reserve must be separate from the deposit.

Test a correctly mined, signed and backed sibling with a valid path
to a wrong first pair of 23. In separate variants include a reverting
bounty, an invalid transaction nonce, an unavailable nested target,
a wrong receipt root and an excess position only in edit 23. Rebuild
the commitments, signature and work each time. Expect the same status
0 mismatch and single collection, charging just the disputed pair to
the replacement. Move the excess into edit 1, break the path, alter a
suffix byte against the committed object hash or exceed the sibling byte envelope.
Each authenticated defect gives status 1 before scoring. In the byte
mutation case bind the mutation in part_root, leaving body_id or the
payload ID stale. A bad transport copy alone does not establish a
defect. A missing required suffix part within bounds stays pending. Test one unit short of either verdict
and a replacement exceeding ScoreBudget separately.

Repeat with a registered conditional first edit. A wrong P.model
gives status 1 before scoring. A matching carry or equal result
from a different author allows the same collection test. A conditional
edit at zero-based position one fails the prefix check on a dispute of
comparison two. Its position alone cannot defeat a filing on comparison one.

#### Policy 1 compact filing and charges

For policy 1 the public proof is 06 ItemDispute 3, including the actual row.
Bound its bytes before any target lookup: at most 131168 bytes, the
stored kind fixed by the position (kind 25 from 1544), score domains,
history counts 1..64 or 1..16128 with IDs below 154880, an exact
version 1 path, and coordinates that fit
`index = R × (comparison + m − 1) + position` for some R ≥ 1544 above
the position that divides a regular count (exactly 1544 rows for
migration comparison 0). Refuse a malformed complaint whatever target
it names. A well-formed complaint about a target that is not installed
stays pending. An uninstalled sibling is reached only through the
compact filing below. Deduplicate by (block, flat index) after binding
to the retained row.

For policies 1 and 2 use only the following body after tag 55.

```text
Filing = 1:u16, block:Hash, result:Hash, path:ListProof
```

Use the mined target ID, raw exam-result ID and exact 00 path.
Size is 66+19+32×siblings, at most 2133 bytes with 64 siblings.
Apply the 1552-row rules above for policy 2. The remaining
substitutions in this subsection apply only to policy 1. Retain
the other §6.5 predicates, ordering, deposit and status. Here R
denotes the row count only in row formulas. Use the actual reward
in the bond test.

After dispatch allowance and before sibling acquisition derive R
from the common history and 06 landing schedule (1544 for a
scheduled migration). Require a possible scored form, positive
path.count divisible by R, path.index<path.count and the implied
00 path depth. Use quotient and remainder in place of supplied item
fields. Defer matching them to the authenticated row. Preserve
the regular bond check before requesting detached payloads.

1. Check header and body 7 and derive the frozen Plan and R from
   the original branch or the small migration contract. Check R
   ordered wide rows per comparison, the exact total and full
   sibling package under its own limits. Check framing on every
   row including the suffix: comparison and position order, the
   kind fixed by each position, the generated ordinal, 05 check
   counts and history counts within each band's cap, the trailing
   bytes and the item root over the claimed endpoint chain. Score
   values, diagnostic values, history ID ranges and stored ordinals
   are row semantics, checked only on the claimed row once it is
   bound to the filing. A wrong value elsewhere in the sibling
   does not decide the filing. Use the same claimed
   endpoint chain and ordered result root through the suffix.
   Parse nested filings only as bounded bytes under §5.1. Never
   pursue them. Preserve every exclusion in step 2.
2. Locate the exact row at path.index in that authenticated body.
   Require comparison=(path.index div R)+1−m in widened arithmetic,
   position=path.index mod R. Check both fields, the original
   ordinal, kind, authenticated seed, View, Plan and Draw as
   applicable, and both endpoint IDs through that comparison.
   Recompute result from those inputs and the **actual** row.
   Require equality, path.count=item_count and the exact list
   path at that index to item_root before scoring. A digest alone
   never supplies a row. A bad copy requires recovery. Missing
   data is pending. A proved wrong binding fails at dispatch.

For a generated row resolve the band by position under the
authenticated registry and Plan. Price from that band.
After step 3 preflight regenerate only the disputed job by 05,
including unshown tests and replies. Accept no supplied key or
test. Run both single-item jobs even on a first-side difference.
Charge the full 03 pair including construction, checks, loads and
manifest costs on either completed verdict. Bill §7 on actual
SignedTx bytes, dispatch
and writes. Do not bill the recovered public row again as Tx bytes.
Keep the separate sibling reconstruction bound, positive grant
liability, status 0 deposit burn on equality and deposit return and
collection on mismatch. Public exclusion needs no filing.

In the preceding billing vector take the first row of one 2104-row
comparison (all 32 at r=1). With 12 siblings Filing takes 469
bytes, SignedTx 3953, intrinsic plus dispatch 65248. Equality costs
65248+64×2243=208800 units plus the 100000 deposit burn.
Mismatch costs 65248+64×2172+8512=212768 units. Test a valid
long row over 65536 bytes with the same compact route. Test a
wrong result ID, wrong flat index, missing suffix, stale Plan,
nonminimal list, extra sibling and a fabricated thinking ID with
unchanged terminal verdict. Undo receipts and payments on reorg.

### 6.6 Sealed exam posts

Use 05 ExamPost, digest, trial, View and novelty rules. Both actions
require an external Master sender. Allow a distinct Master fee sponsor.
No sessions or VM. Each action must be sole. Apply normal SignedTxBytes.
Include at most ExamPosts seals **and** ExamPosts opens per block
(four each), counting failures. Limit each tagged action to ExamPostBytes
(32768), all tagged openings together to 131072 bytes, including failed
ones. Count each attempt at its tag before reading its fields.
Bound each opening by both the tagged limit and the remaining
per-block opening bytes before allocation.

For inclusion require canonical 05 encoding, loss kind 0..6, Source
and Blob version 1 and all type maxima. Bound encoded Source to 4096,
original data to 8192, notices and provenance data each to 4096 bytes
and tokens to 4096 IDs. Keep 05's tighter field limits. Provenance
content inside its Blob is opaque at inclusion.

Only attempts at p can produce seals assigned to p+1. The attempt
limit therefore bounds successes too. Keep the receipt index for
escrow and View, with no second trial capacity test. Check remaining
predicates at dispatch in §5.2 order.

**56 ExamSeal.** At any h require the active base Pool and sender funds
in addition to any fee reserve. Price the complete future tagged 57
including seal ID, salt and embedded post. With L its NBE length require

```text
deposit = ExamDeposit + d × L
```

Here d is the §2.2 rate at the seal's parent base rate. The amount
declares L without exposing the post. Require deposit >
ExamDeposit. Divide the difference by d and require
zero remainder and 1 ≤ L ≤ ExamPostBytes. Freeze the price and Maturity
at seal height p. Require p+TrialBlocks+Maturity ≤ 2^64−1.
Use that exact b=p+TrialBlocks even on interruption, with the schedule
active at p. At 10 preflight retain b and its original b+Maturity.
Use this same b for disposition. Debit sender on success. A successful seal has status 0
and no event. Its Tx ID identifies the escrow. Increment the trial
count exactly once on that receipt. A 56 with status 1 or 2 consumes
one per-block slot and creates no seal. Its Receipt has
failed_action=Some(0) and no events, 79 bytes in version 1 or 80
in version 2 with safety=None. No post enters a draw yet.

Derive escrow and counts from authenticated transactions, receipts,
trial boundaries and dispositions on this branch. Retain sender, base,
kind, digest, price, amount, L and original terms. Assign each success immediately to p+1 and its b. Bind to the resulting
block ID A.id and j by replay once p is checked. An activation at
p+1 interrupts the assigned trial without moving any seal. Seals in
that activation target its child. Neither disposition nor interruption
frees a place. At an overlapping opening height count attempts across
both groups together. Undo counts, assignments and dispositions with
their blocks. Replay in execution order.

Principal stays outside locked_deposit. No new ledger key, state deposit
or billable write for the derived index. Burn unresolved escrow once at
b before transactions even on an empty block.

**57 ExamOpen.** Require the same sender, an unconsumed successful seal,
the matching active base period, assigned trial and height c+1..s−1.
Require the same base, kind and deposit as in the seal. Check
`len(NBE(Action)) = L` including the 57 tag. Require all Source strings
and Blob contents nonempty,
160..4096 token IDs for kinds 0..5, 2048..4096 for kind 6 and every
ID below V. Check 05 transform, license, origin and exact Provenance
encoding including nonempty report. Check novelty from the supplied
bytes and IDs, including earlier successes in this block.

Failed preconditions including stale base, underfunding at seal,
unsupported provenance, wrong window, reuse or duplication give status
1. A duplicate takes priority over a content verdict. Preflight both
verdicts' §7 work before evaluating bindings or tokenization. Exhaustion
gives status 2. Neither failure takes a deposit, consumes a seal or
emits an event. All included failures keep fees and nonces.

Check the salted digest and the three Blob links, UTF-8 and exact
tokenizer result under 05. An objective mismatch burns
the escrow (outcome 1). Agreement (outcome 0) moves it to a locked
return for the seal sender at b+Maturity in 17 with 21 event 0. Coalesce
by unlock and account. Record only this successful opening in novelty
and the assigned View. Charge actual writes. Both verdicts consume the
seal, have status 0 and emit **exactly one** native event. Topic is the
opening Tx ID. Data is NBE PostVerdict, hex `010000` for agreement or
`010001` for mismatch. The corresponding successful Receipt 1 is 113
bytes, versus 77 without events. Receipt 2 adds one byte for
safety=None in both cases. Authenticate tag, status, topic and
data using the direct Tx, witness and receipt paths. Never infer
acceptance from status alone.

### 6.7 Mining grants

Use sole actions under the sender's Master. Normal fees and optional
Master sponsorship apply. For 42 require no 26 leaf for sender, a
positive limit and a valid tag 0 Hybrid key under 09 distinct from
each key in sender's current auth. Reject other key variants at dispatch.
Debit sender's spendable for limit **plus** the §2.2 deposit. Store
grant=Tx ID, epoch=auth_epoch, key, limit, free=limit, locked=0,
revoked=false. One grant per account. No top-up, replacement, delegation,
automatic renewal or spend from it. Neither tips nor matured pay increase
free. The grant's sole payout and return address is its owner.

For 06 positive bond look up 26 by header.producer. Require
MiningProof.grant equal to its grant ID, epoch current, revoked=false,
signature valid under its mining key and free ≥ bond. The grant
must already exist in P. For collection check P and the restored grant
under §6.5 without creating any lock. For normal settlement check P
and the post-Tx pre-award state. Only then move bond from free to
locked in that post-Tx state and schedule 21 event 1 at
h+Finality+1 with subject_space=26, subject_key the full 26 state
key, amount=bond, recipient=owner. One block per height and invariant
Finality give distinct due keys. Require a matching live subject
and exact amount. At maturity move it from locked to free once, even
on revocation or epoch change. No spendable posting or 17 entry.
Reconcile locked to the sum of those events and require
free + locked ≤ limit. Only a §6.5 mismatch can reduce that sum before
close. Debit **free** on the replacement, with the original lock and
event already absent. Never charge an account balance for a score.

For 43 require sender's matching grant. With locked>0 require
revoked=false and set revoked=true. With locked=0 delete the leaf,
return free to sender and refund storage, even if revoked, epoch-stale
or empty. A second 43 after the last return can therefore finish
a revocation. A rotation or completed recovery disables new signatures
immediately by epoch. Neither action cancels a claim against an earlier
common parent. A same-height replacement filing executes first.
Reversal restores the exact grant, epoch, debits and events. Check
historical grants on their own branch, including across a split.

At rate 1000 the value is 66+32+8+1985+48+1=2140 bytes. Deposit
2172000. With §7.1's installed unsponsored Master, grant and final
close are 5485 and 3516 SignedTx bytes. One 2211-byte account write
and one grant write give 372320 and 340816 billed units. Check revoking
while locked (one grant write, 197264 units), duplicate grant, exhausted principal,
wrong grant and epoch, payout substitution, 42 followed by attempted
same-block use, 43 after filing, rotation, restart, return without
refill after a loss and rollback. Test budget minus one at each check.
Neither the grant nor its proof may authorize a transaction or actions
48/49.

With only matured BlockPay, first use adds the 1986-byte rule with
zero auth deposit. For sole 42, no sponsor, empty memo, B=1 and no
tip, SignedTx is 7471 bytes. Require 2000+16×7471+64×(2243+2172)
= 404096 units for success. At 400000 with sufficient funds for
principal and storage expect status 2. Keep the installed rule, nonce
increment and 400000 burn. No grant, storage lock or principal debit.
A new attempt uses installed terms and the next nonce. Test 06 Recovery
vectors and 13's reversible exposure even after deletion.

## 7. Work and fees

Use 07 billed work units throughout this section. All allowed tags share one schedule,
including claims, grants, authorizations, provider and proposal actions.

| Charge | Units |
|---|---:|
| Intrinsic, once for full NBE SignedTx including proofs, nonce, fee and inclusion bookkeeping | 1000 + 16 × bytes |
| Each attempted outer or host action dispatch | 1000 |
| Each attempted batch output in addition | 1000 |
| Each absent native recipient created by a first voluntary credit (§2.3) | 1000000 |
| Each attempted action state write | 64 × (32 + encoded value bytes) |
| VM execution if enabled | ceil(total fuel consumed / 100) |

Charge before work including the first unsuccessful dispatch. A charge equal to
the remaining allowance fits. If dispatch itself would exceed it, return status 2
before checking action preconditions. For deletion use old bytes,
otherwise new bytes including envelope. For reproducible writes treat each action (each
batch output separately) as one logical state delta, coalescing repeated changes of a key
**within that step only**. Compute intended edits on scratch after checking action
preconditions. In ascending state-key order meter each changed leaf before applying it,
including balance, deposit totals, object, facts and due-index changes. A failed
precondition before a proposed delta incurs dispatch and any work already attempted.
Already charged writes survive in the bill if a later effect fails. Each host write or
nested dispatch is a separate step, never rebill its delta in the enclosing step. For CloseAccount, after preconditions always bill **both** sender and
receiver once in key order using their encoded sizes immediately after
inclusion, before reserve return or sweep, even with no changed balance.
Allow a zero remainder. After metering, return unused reserve to its payer,
then sweep the sender's entire remainder (never the sponsor's return).
On failure return unused reserve normally without a sweep. Inclusion installs,
counter advances, fee accounting and session ring bookkeeping are included in intrinsic,
outside this write recursion. Protocol height events, block awards,
training postings and RandomX checks are governed by 06/07 separately.
Do not add those costs to billed Tx units. Exhaustion stops before the effect and charges the full limit.

03 scoring for 23, 53, 55 and 59 is independently bounded and charged as prescribed even on
adverse verdict or reverted execution. Preflight before invoking. For
23 evaluate before metering the reveal write. Dispatch exhaustion
prevents evaluation. Write exhaustion retains the scoring charge.
Failure to fit a block budget prevents selection. The separate 14
challenge escrow, state deposits, proposal deposit, lock principal
and name burns are never substitutes for fees. Use this same schedule
for the standalone filing bounds in 10 §4.

For 58 and 59 apply [16 Meter and interfaces](16-safety.md#meter-and-interfaces).
Bill 1000+16×len(SignedTx) intrinsic, 1000 dispatch and the actual
changed leaves once each in key order. Include the reporter balance
when changed, cancellation and all first-win facts. Derived indices
add no leaf. Keep fee bookkeeping intrinsic and later protocol postings
separate. Preflight the exact 58 success delta or the largest possible
negative or positive 59 delta, including both live outcomes for a new
test. A verified duplicate needs only its completion writes. Insufficient
Tx allowance gives status 2 before generation and bills unit_limit.
Check actual authority sizes, TxUnits, FeeLimit and block envelopes,
including both applicable switch ceilings. A listed excess invalidates
the block.

For a 59 comparison let Z(X)=L(X)+A(X) under [16 Work and private checks](16-safety.md#work-and-private-checks).
Reserve Z(before)+Z(after)+Z(baseline) before either generation,
even on equal layouts. Charge both historical jobs in full on every
completed comparison and the live baseline exactly when executed.
Release unused capacity. No discount for stops, caches or adverse
verdicts. Skip scoring and its charge on a verified duplicate.

Use B=parent.base_rate throughout the block (07 BaseInitial=BaseMin=1).
Update once on total final units, including 55–59 and failures, even
at U=0. FeeTarget=8388608 and FeeLimit=16777216. Assign total tips
to this block's producer for maturity. The 8192-unit illustration in
07 is arithmetic only.

### 7.1 Billed-work vectors

Take two distinct existing Single(Hybrid) accounts with no pending recovery, a positive
NACRE Transfer between them, empty memo, Master sender, no sponsor, installed rules and
one Hybrid witness. Each account value is 2211 bytes. Tx is 186 bytes, SignedTx 3564,
intrinsic 58024. Two account writes cost `2 × (32+2211) × 64 = 287104`. The successful
bill is 346128 including dispatch. At B=1, tip=11 and unit_limit=400000, reserve
ceil(400000/1000000) + 11 = 12, burn ceil(346128/1000000) = 1, charge 12, return 0 and
credit the 11-unit tip. Rounding the unused work separately would create a spurious
unit. As the sole transaction on a block without an improvement this gives 25000011
immature producer units with BlockPay and increases supply by 24999999.

Now add a distinct established sponsor of the same kind with no initial reveal and
one Hybrid payer witness. Tx grows by 43 bytes and SignedTx becomes 6982. Intrinsic
is 112712. If sender lacks the transfer principal, fail at action 0 after dispatch,
status 1, units=113712. Advance both lanes, retain both balances except sponsor fee
12 at the same B and tip. With sufficient principal but unit_limit=200000 the
second case exhausts on the first write, status 2, sponsor pays 12, no transfer.

For sole tag 8 with the same accounts replace the 81-byte Transfer
by 33 bytes. Unsponsored size 3516, intrinsic 57256, total 345360.
At B=1 and tip 11, starting with exactly 12 and limit 345360
succeeds with zero return and zero sweep. Limit 400000 with 12
starting also returns and sweeps zero. With 19 it sweeps 7. At
limit 345359 the second write exhausts and the sender retains the unswept
remainder. With the same sponsor as above size 6934, intrinsic 111944,
total 400048. Limits 400048 and 450000 both reserve 12 and return zero
to sponsor. Sender sweeps exactly its opening 0 or 7 in either case.

For 56 and 57 use the same installed unsponsored Master, B=1, no
memo, tip=0 and limit 500000 each. A 16000-byte tagged opening at
rate 1000 declares a deposit of 17000000. The 82-byte seal action
gives SignedTx length 3565 and intrinsic 58040. Require 17500000
spendable before sealing. With dispatch and one 2211-byte account
write bill 202592 and return 297408 unused reserve.

The later 16000-byte opening gives SignedTx length 19483 and intrinsic
312728. The deposit is already held. On agreement charge dispatch and
the 18-byte credit and 51-byte event leaf, another
`64 × (32+18+32+51) = 8512` in writes. Bill 322240. A mismatch burns
17000000 with no action leaf write and bills 313728. The receipt event
is outside the ledger. A limit of 322239 exhausts in two-verdict
preflight, consuming that limit and leaving the pending seal untouched.

With these terms four distinct successful seals in a block escrow
68000000 and bill 810368 units. A fifth has no receipt. Two blocks
of four target successive starts. Four agreements from any eligible
groups bill 1288960 per height, locking 68000000 for return. These
four actions use 64000 tagged opening bytes. Repeat with a failed 56
first and three successes. A fifth attempt still invalidates inclusion. Reverts can displace
another group's attempts.

For policy 2 with a 2211-byte installed reporter account add 172544
write units to `2000+16×len(SignedTx)` for a successful 58 or a
duplicate 59 refund. A completed negative deletes 30 and its event
without an action balance write, adding 28992 units. Preflight the
larger possible bill before replay. On the initial production layouts
reserve 29798932740096 for three cold jobs, charge 19865955160064
for the pair and add 9932977580032 only for a novel positive live
check. See [16 Evidence vectors](16-safety-vectors.md#evidence).

## 8. Production and settlement

06 BlockBody.transactions contains the entire SignedTx sequence.
Allow one optional §6.5 filing at index 0. Sort **all remaining**
transactions strictly by sender bytes, numeric lane, numeric nonce,
then Tx ID bytes. Reject repeated Tx IDs across the entire list.
Check sender and sponsor against the actual execution position.
A producer may omit transactions before mining. Replay cannot skip,
trim or reorder an invalid inclusion. Any inclusion error invalidates
the block. Empty lists are legal.

Check all limits together. Require count ≤ BlockTx=8192, each declared
limit ≤ TxUnits=8000000, final billed sum ≤ FeeLimit=16777216,
and 06’s derived BodyBytes and BlockBytes under the active branch. Enforce
staging, VM, score and action caps independently, even on reverts.

1. Follow 06 at every h. Snapshot P.supply before events and the current BlockPay.
   Resolve activation and migration, apply due entries and non-opening
   burns, start proposals and check registrations. Burn fees on
   successful registration and freeze landing authority per 06.
2. Execute the list at P.base_rate. Under policy 2 apply a 59 at its
   actual position, including all evidence and financial effects.
   Check tx_count against both lists
   of transactions and derived receipts. The three 00 roots take raw
   Tx IDs, raw `H("tx-witness", WitnessBundle)` IDs from the exact proofs
   and full NBE Receipt bytes, respectively, in execution order. Use
   empty roots at count zero. Prove matching index and count under 06.
3. Under policy 2 check any coverage page and use the post-Tx
   roster and parent coverage for edits.
   Check openings including 06 expected parents before application,
   scores and tags. Verify and fund any producer score
   lock before awards. Post facts, move accepted pledge returns,
   record clearance and settle 07 awards. For policy 2 process the
   §2.2 queue before fund accrual. Update the rate
   once, then apply votes, close 10 windows and reconcile
   `P.supply − burns + BlockPay + R`, burns ≤ P.supply. Require one
   matching event per coalesced credit even on a payment-only block. Do not index automatic postings by a Tx or action count.
   Process all due entries even after capacity contracts. Check final ledger and
   State and 06 private checks before adopting. Undo the entire block
   including due entries and receipts on rollback. Restore original
   dates, burns, holdings, reservations, lot and order states, roles,
   evidence, coverage and eligibility together with the prior roots
   and indices under [16 Finality and undo](16-safety.md#finality-and-undo).

## 9. Contracts

**Tags 40 and 41 disabled, VM profile deferred to phase 3.** Reject at inclusion until
active 10 RuleSet.formats selects a complete deterministic VM profile by hash. Native
wasmi defaults do not define consensus. Before enabling publish accepted integer-only
module features and validation, entry signatures, memory ABI, every host import and
return or trap, stack/table/memory growth limits, opcode and host prices including byte
copies, write boundaries, event and storage limits, and independent conformance vectors.
Exclude floats, SIMD, threads and undeclared imports. No execution under an absent
profile. In this version reject Contract auth tag 3,
spaces 13, 14 and 25, trap status 3 and all Receipt.events except the
required native tag 57 verdict in §6.6. The reserved code, storage and
account hashes below convey no deployment authority. Decoders reject
tags 40 and 41 with the distinct reason disabled contract action, as
they reject auth tag 3 with disabled contract authority. The rejection
is the same as for an unknown tag.

The profile must preserve the following limits and semantics. Code≤65536 bytes, memory
≤16777216 bytes, init and args each≤16384 bytes, nonempty method≤64 bytes, attached NACRE,
positive fuel. `code_hash=H("contract-code", NBE(code:bytes))`. Store identical code once
while referenced, refund original deposit only at last deletion. Derive contract ID as
`H("contract-account", NBE(tx_id:Hash,action:u16,creation:u32))` and reject existing IDs.
Deployment funds code and instance deposits from deployer, installs non-signing Contract
account and runs initialization under the same rules. Contract storage is paid by that
contract. Reserve call value before entry, transfer on the same action copy. No active-stack
reentry. Depth≤8 including root. Share one counter down the tree, each child allowance
bounded by remaining parent fuel. Enforce Tx-wide rounded fuel charge incrementally as
the difference of cumulative ceilings even on reverts. Trap or failure rolls back the list.

Only allow own storage, caller, value, height, own balance, events, calls and own-account
dispatch of 0,1,9–21 under ordinary funding, metering and permission rules. No administration,
training, upgrades, scoring, filings or exam posts. Read accepted edits, block model and gain, and settled bounty
facts through P only from committed 22–24. Include zero-gain blocks. Missing fact returns absence.
No dependence on local archives, external calls or system randomness.

## 10. Parameters

06 ParameterTable rows. Fixed codec arities and numeric type widths are part of formats.
07 owns all base rate, maturity, reservation, tip and score lock settings.

| Name | Value | Range | Unit |
|---|---:|---|---|
| state_deposit_per_byte | 64 | fixed | work-per-byte |
| min_account_balance | 2 | fixed | units |
| TxUnits | 8000000 | fixed | work |
| ExamPosts | 4 | fixed | transactions |
| ExamPostBytes | 32768 | fixed | bytes |
| ExamDeposit | 1000000 | 1–1000000000 | units |
| ScoreDeposit | 100000 | 1–1000000000 | units |
| SignedTxBytes | 65536 | fixed | bytes |
| LargeTxBytes | 196608 | fixed | bytes |
| StateValueBytes | 1048576 | fixed | bytes |
| LedgerProofBytes | 2097152 | fixed | bytes |
| Intrinsic | 1000 | fixed | work |
| SignedByte | 16 | fixed | work-per-byte |
| Dispatch | 1000 | fixed | work |
| BatchOutput | 1000 | fixed | work |
| WriteByte | 64 | fixed | work-per-byte |
| FuelDivisor | 100 | fixed | fuel-per-work |
| day_blocks | 144 | fixed | blocks |
| StakeDelayMax | 52560 | fixed | blocks |
| RecoveryDelayMax | 52560 | fixed | blocks |
| SessionCount | 16 | fixed | entries |
| BountyWindow | 16 | fixed | blocks |
| BountyDivisor | 10 | fixed | divisor |
| NameYear | 52560 | fixed | blocks |
| NameGrace | 4320 | fixed | blocks |
| NamePrice3 | 1000000000 | fixed | units |
| NamePrice4 | 100000000 | fixed | units |
| NamePrice5 | 10000000 | fixed | units |
| NamePrice6Plus | 1000000 | fixed | units |

Only the policy 2 [founding catalog](16-safety.md#founding-catalog)
adds the following fixed 08 rows.

| Name | Value | Range | Unit |
|---|---:|---|---|
| SafetyCommits | 4 | fixed | transactions |
| SafetyOpens | 1 | fixed | transactions |
| SafetyLifetime | 32 | fixed | blocks |

## 11. Local wallet and node handling

This section is local node behaviour outside block validity. It changes no rule
above. Error names are the 13 §1 codes. The checked head is the head this node
validated under 12. A request refused during admission reserves, signs, queues
and writes nothing.

### 11.1 Local approvals

The host operator provisions approvals as files in the approved data directory.
Each approval directory has mode 0700 and each file 0600. JSON hashes are arrays
of 32 bytes and IDs in file names are lowercase hex. An approval ID belongs to one
principal and domain, and a revised original ceiling needs a newly approved ID.
The node registers every approved grant in its journal at start. A request
without an approval for its exact principal, domain, account and key ID returns
human-action-required. Every Budget cap and `requests` count is cumulative over
everything done under one approval, so a cap sized for one payment refuses the next.
The one exception is the `Budget.spend_cap` of `serve/request`, a per-request
ceiling on its worst bill (14 §6.3).

`training/policy.json` has `version: 1`, an optional `payout` and `grants`. Each
grant names `principal`, `network`, `fork`, `account`, distinct `work` and `filing`
IDs, `requests`, `expiry`, `fees`, `device_millis` and the optional `build_payload`,
`opening_millis` and `bounty`. The work account in a client Budget is the job
principal ID derived with `nacre/local/job-principal/v1`. The filing Budget names
the reviewed ledger account. Only self-paid signed commitments are accepted.
`opening_millis`, at most `device_millis`, is the reviewed device allowance for one
opening of a commitment the node prepares. A `bounty` object holds an accounting
`id`, the session `key_id` of that account, `requests`, `expiry`, `fees` and `spend`.

The same directory holds the reviewed filing files.

- `build-<payload>.nbe` is the exact approved EditPayload. `work/build` uses
  only the fixed `inert` profile, which has no executable, network adapter or
  provider and accepts an inline script recipe with no external data, probes or
  log. The build returns the verified edit from that content-addressed output.
  `work/agent-start` uses either `inert` or a runnable profile explicitly
  reviewed for the principal in `training/profiles.json`, under the profile
  admission, debit, isolation and drain rules of §11.2 and 13 §7. An unlisted
  profile or one not authorized for the principal fails before any debit.
- `commit-<commit>.json` records `principal`, filing `grant`, `start`, `fee`,
  `payload`, `payload_bytes` and `opening_millis` after review.
  `signed-<commit>.nbe` holds the exact authorization-bearing Commitment and
  `protected-<commit>.nbe` the protected handoff of the 32-byte salt, the
  little-endian u64 payload length and the payload. The node checks the binding,
  seals the handoff in its obligations store and journals exposure before it
  queues the signed bytes.
- `reveal-<opening>.json` records `principal`, filing `grant`, `device_millis`,
  verifier `work` and `scratch` allowances and the complete review.
  `opening-<opening>.nbe` holds the signed Reveal and `proof-<opening>.nbe` the
  anchor, little-endian u64 start, trial and draw height, draw block, seed and
  canonical DelayProof in that order. The node verifies the draw, opening, live
  authority and reviewed terms before it commits its disclosure decision and
  releases the opening.

The foreground node accepts only exact signed and reviewed filings. A local
producer with an explicitly configured payout takes a durable commitment or
released opening, prepares a candidate on the checked parent and publishes it
through normal block validation. Trial progression, proof preparation and peer
delivery are separate. A filing for a commitment the node prepares reserves
exactly the grant's `opening_millis`. `work/commit-prepare` returns
human-action-required while the grant names none, and limit-exceeded while the
grant's remaining device time (lifetime allowance less used and held) is below it,
both before any salt is drawn. An externally signed filing keeps its own
provisioned `opening_millis`.

`sessions/policy.json` has `version: 1` and `grants`. Each grant names `principal`,
`network`, `fork`, the ledger `account` and `key_id` of an installed §4 session, a
distinct accounting `grant` ID, `requests`, cumulative NACRE `fees` and `spend`,
optional per-asset `assets` caps (`asset`, `limit`) and an exclusive `expiry`
height. A missing asset limit allows zero. 09 §7 holds the node's key for it.

`service/policy.json` may list `checkers` beside its optional provider, operator
and tab entries (14 §6.1). A checker entry names a nonempty `principal`, `network`, `fork`, `checker` (the
checker's account), `disclose`, an optional `payment` with `account`, `fees` and
`spend`, an accounting `grant`, `requests` and an `expiry` height. (principal,
network, fork, checker) is unique, grant IDs are unique across operator, tab and
checker grants, `requests` and `expiry` are positive and an approved payment has a
positive `spend`. A malformed entry makes the whole policy unverified.

**Domain switch.** Every step that can publish a head across a split (follower
selection, the producer, the miner's found block and a dispute batch's
reselection) holds the journal together with the writer. When the published head
enters another domain, register that domain's approved training, service tab and
wallet session grants before the lock is released, so no request sees the new
domain without them. Retire the old domain's authority even if registration
fails. The switch then still stands, the error is returned, no worker stops and
the new domain's unregistered grants refuse until a restart registers them. At
startup the same three registrations run before settled openings are released.

### 11.2 Hosted and work accounting

A counted money attempt of a hosted subject (13 §4) reserves the same debit twice:
on the authority's accounting grant, capped by the authority and the submitted
Budget, and on a journal grant derived from the principal, network, fork and
consent ID, capped by the host row. Check the host counter before either counter
records the attempt. The attempt must fit all three ceilings. Append one
checksummed journal frame with both grant IDs and the shared attempt and debit.
Replay applies both charges only from a complete frame and skips a torn tail.
Both clients of a principal share the counter of one consent ID. It survives
restart, reattach and a change of authority grant. Each separately authorized
attempt counts once on both counters whatever its outcome, so a timed-out attempt
and its retry use two requests. A new consent ID is a new host grant with its own
counter. From the row's expiry counted money attempts return expired. By default
the node refuses a hosted request without a host record. A single-use browser
decision for a request with a host record adds an exact-term check after the record
and keeps the host counter. Each phase of a hosted local job rechecks the live
consent's `p2p` approval.

A start of a reviewed agent profile debits one request from the principal's work
grant and holds the profile's whole `elapsed_ms` as device milliseconds, with no
refund on early stop or completion. The journal keeps both across restarts, so a
reattached client sees the same remaining budget. Each profile has one host account
sized for its `jobs` concurrent runs. Refusals during admission are free. After
recovery at open, a run directory whose group record cannot be read for a reason
other than its absence, or whose group still has members after the grace period,
must be accounted for. Until then profile starts are refused during admission as
unavailable at no cost. Each refused start and the run watcher retry the remaining
runs at once. A missing or cut-short record names no group.

`checker` in `serve/check-external` and `serve/paid-check` must name a checker the
host consented to for the caller on the active network, else
human-action-required. A substituted checker has no consent of its own, even one
the caller's session key may pay. An entry with `disclose: false` refuses both rows
the same way, and `serve/paid-check` also needs an approved `payment`. Consent to
service or disclosure never authorizes a payment. The payment is an imported
SignedTx that passes every §11.4 relay check. Its sender must be the consent's
payment account and the Budget must name that account and session key ID, else
permission-denied. Every action must be a NACRE transfer (0 or 1) whose every
output pays the named checker, else permission-denied. The authority is the
checker service with the payer account and session key. The fee reserve is the
attempt's fee debit and the payment its spend debit, both on the checker grant
under the consent's `fees` and `spend` caps narrowed by the Budget. They never
count against a tab, operator or session grant or a request's worst bill. A
disclosure-only check costs only its request. When the shipping profile is closed
for the requested check under 14 §6.2, both rows answer unsupported immediately
after the scope and domain checks, with no debit. Only an enabled
dispatch with no checker transport, which is the simulated enabled test fixture,
returns unsupported at dispatch for a consented check. Nothing is signed,
disclosed or sent, the payment is neither relayed nor queued, and the admitted
attempt stays counted with its fee and payment reservation, because a payment is
reserved durably before it could be sent.

### 11.3 Human review, signing and submission

Import canonical Tx or SignedTx bytes with `jobs/import` under the CLI principal at
the checked head. Wallet commands take the import's typed reference. An import of
bytes with tag 40 or 41 fails as unsupported and stores nothing, so no reference to
VM bytes reaches a quote, relay or signing command. An import job treats
unsupported as final. `wallet/actions` with any 40 or 41 action returns unsupported
before its strictest-role and session checks. The read-only fee quotes also accept
principal-scoped imports through MCP. Quote units use the maximum Master proof
size. The reserve is the checked base rate times the full unit limit plus the one
total tip. The burn field lists action burns. Deposits include any first-use
authority deposits and positive storage increments. A quote refuses actions that
need execution context outside its dispatcher.

`wallet sign`, `wallet sponsor-sign`, `wallet submit` and each named human action
command run only at a private terminal. A stopped node's archive writer lock is
held through the review. While the node runs they inspect its archive beside the
writer and pin the inspected head only while the running node still serves it on
its branch (13 §3); mining, following, serving and the training producer go on.
They recheck the import and archive before acting and queue the signed bytes for
the running node's producer under the queue lock it shares with them. Only a
history choice (finality recovery, upgrade rejection) needs the stopped node. A human action row (account authority, session keys, recovery,
closure, stakes, names, assets, escrow release and refund, tab redemption,
provider actions and mining grants) accepts `--submit` and `--action`. It
assembles the Tx for the checked parent of the pinned archive, shows its effects
and fee terms and signs and queues only after explicit approval. JSON success
returns the Tx ID. Provider disputes also take `--disclose` and a separate
confirmation of public disclosure. Signing resolves the key from the checked
account rule, revealing a first-use Single rule when required. StartRecovery uses
the installed recovery child. A supplied sponsor proof is checked against the exact
core before the sender signs. Returned proofs with the unchanged core form a
SignedTx, which is imported before submission. Without a private terminal these
rows return human-action-required. RPC, MCP and the generic CLI rows keep that guard.

Under policy 2 apply [16 Edit, claim and wallet review](16-safety.md#edit-claim-and-wallet-review)
to pledges, repairs and both safety actions. Use the private terminal
for the separate pledge and repair submission. For 58 show the exact
target, pair, principal, fees, dates and expiry disposition and save
the complete opening privately before submission. For 59 require
fresh public disclosure approval after displaying the trigger,
histories and permanent effects. Keep this approval separate from
checker disclosure, including on generic signing and submission.

Submission verifies the complete signed transaction and commits its exact bytes
to a bounded private queue on the approved data root under the archive writer
lock. Each queued transaction is published once under its ID by a durable rename
that refuses an existing name. Staging entries are never read as queued
transactions and are removed before the next publication. A confirmed repeat at
the same checked parent reuses the queued copy for the same core and payer proof.
The foreground producer with a configured payout previews queued wallet
transactions together and publishes a block once any is included. Reviewed filings and anchored exam transactions keep their own previews.
An accepted submission is pending until it appears in the checked chain. The node
drops included and expired copies. An included transaction whose actions revert
pays its actual units and tip, and a session sender's NACRE allowance then records
only that fee.

**Review.** Every human review runs against the next ordinary height's opening
ledger, rules and due events in a disposable journal, before the quote and before
any signature. Complete signed bytes get the same refusals on submit. It checks the
branch, nonce, authority, fee, funding and expiry. Fees shown for a reverted or
exhausted outcome are hypothetical. A scheduled transition requires a new review
after it lands. The scoped read `wallet/review-ownership(at, signed)` runs this
review on one canonical SignedTx of at most 65536 bytes with a single Master action
in 25–35, at the exact checked head, through CLI, daemon and MCP. It reports the
simulated receipt outcome, fee and reserve, action burn and the affected stake,
name, asset, holding or provider records before and after the action. It accepts
signatures made elsewhere and consumes no nonce or funds.

The review accepts a sole stake, name or asset action 25–35 with these refusals.

- Stakes. A zero amount or a delay outside 1–StakeDelayMax is invalid-argument. A
  new stake from E on is expired. An unknown stake is not-found and another
  owner's permission-denied. A second exit or any exit from E on is
  invalid-argument. A withdrawal before the stored or derived release, including a
  stake without an exit request, is busy.
- Names. Bad syntax or years outside 1–10 is invalid-argument and an expiry more
  than ten years ahead limit-exceeded. Registering a live name or a name in grace
  is busy. An unknown name is not-found and a change by anyone but the owner
  permission-denied. Renewal from expiry+NameGrace on and a transfer or target
  change from expiry on are expired. A missing recipient account is not-found.
- Assets. Decimals above 18, a zero quantity, metadata on a fungible mint, a unique
  mint without metadata or a unique item other than the next one is
  invalid-argument. An unknown asset, item or recipient is not-found. A mint or
  authority change by anyone but the current authority, including every request
  after the authority is removed, is permission-denied. Exceeding the supply or
  item limit is limit-exceeded. Burning more than the held balance is
  insufficient-funds and burning another owner's item permission-denied.

It shows the created stake or asset ID, the object ID of the reviewed Tx, action
0, in space 8 or 10. For a stake it shows the exit delay, the release height and
the amount and deposit returned on withdrawal. For a name it shows owner, target,
expiry, the last live height and the last renewal height, and the burn of years
times NamePrice for its length. A transfer keeps target and deposit, and a
replacement returns the old deposit. For an asset it shows kind, decimals, supply
or item limit, metadata, authority and outstanding amount before and after. An
asset burn never destroys NACRE.

A purpose 1 stake, its exit or withdrawal and 51 or 52 as the sole action get the
provider review. It refuses a provider stake below 100000000000 with
insufficient-funds, an exiting or reused stake with invalid-argument, and an
unexpired freeze or a withdrawal before release with busy. It shows the next
epoch, each advertised component, the bound stake and, when the stake changes, the
old stake's release and the service and evidence heights it stays liable for.

A sole 53 gets the provider dispute review. Before any approval it refuses empty
prompts or outputs and positions past the output. Use the requested
Release and service anchor to select the §6 filing interval. Reject
an out-of-window filing as expired and refuse valid_until past that
deadline. The review resolves the anchor on the branch, takes the
provider record and stake at that block and requires the same unchanged stake now
and the 1000000 escrow on top of the fee reserve. It shows both outcomes: escrow to
the provider on conformity, or on violation the historical stake consumed once
with half to the reporter and the rest burned, its storage deposit refunded, the
record frozen to h+4032 and any other current stake's exit. Public disclosure has
its own approval before the transaction prompt on both `wallet sign` and
`wallet submit`. A signed filing must verify its proofs. Consensus authenticates
and scores the evidence.

A Master stream or schedule cancellation review shows the accrued unpaid amount
and the unearned return at the next inclusion height, plus the separate storage
refund. If the signed expiry permits a later inclusion it also shows the maximum
beneficiary payment. Settlement splits at the actual inclusion height.

### 11.4 Session payments

`wallet/relay-signed` accepts only a complete SignedTx from a Session sender. A
Master or Recovery sender, a tag outside the §4 session actions (such as a
substituted SetAuth) and any unique-asset transfer return human-action-required. A
nested authority action fails framing. Relay and node signing take transfers and
batches (0, 1), optionally beside either lock and tab actions (9–13, 36, 37, 39) or
recurring-payment actions (16, 17, 19, 20), never both. A mixed transaction returns
unsupported before any preview, and so does any other session tag. Lock and tab
actions are priced by the action preview, recurring actions by the session debit
derived from settlement. The local queue accepts the same tag sets.

At the checked head check inclusion including any separate Master sponsor proof,
every output's and payee's recipient against the grant, and each asset's gross
outgoing amount against that asset's 144-block allowance at the next height,
adding the fee reserve to NACRE when the sender pays. A block preview of the exact
transaction must succeed. The local reservation is the fee reserve when the sender
pays plus the gross debit per asset, including new storage deposits in NACRE.
Credits and storage returns never offset it. The request's `at` must name the
checked head. The unchanged bytes join the local queue and the result is the Tx
ID. Opening a stream or schedule charges its gross funding in the obligation asset
and its storage increase in NACRE. A claim reserves the sender's fees and any
storage increase for a new fungible balance. A single claim with no accrued unpaid
amount returns invalid-argument and a deleted or unknown obligation not-found. An
identical repeat at the same checked parent reuses the queued signed transaction.

`wallet/send`, `wallet/batch-send` and `wallet/actions` build the Tx from Submit and
the exact actions: the Submit sender, lane and nonce, the Budget key ID as Session
signer and no initial rule, and the Submit fees, unit limit, expiry, sponsor and
memo. The node signs only with the approved key it holds for that Budget (09 §7)
and never falls back to Master or another approval. A sponsored Submit carries the
sponsor's proof over the identical core. The signed bytes then pass the relay
checks above and join the queue. Every action in a tagged row carries that row's
tag. Actions 53, 56, 57 and policy 2 action 59 need `disclose: true`
and stay human-only even with it. A batch holds at most 64 actions
and a batch send at most 256 outputs.

**Bounties.** `bounty/list` pages a derived index of live space 7 leaves at the
selected block. `bounty/show` publishes the full space 7 value under its
StateValue reference, with its opening storage price, signed deadlines and tags.
Open, reveal and settle take an optional session sender proof beside Submit and
Action. With it the sender signs the ordinary Tx core with the Budget key ID and
the bounty grant of `training/policy.json` applies. Without it the node signs with
its key of the principal's own session approval under the rules above. Either way
the host runs the exact signed transaction through the foreground block preview,
including scope, sponsor, fee, funding and action result, and CLI and MCP share
this admission. Check bounty funding and its fee reserve on the selected parent's
transaction opening, including proposal storage deposits returned at that height.
For a planned inclusion at h0 the earliest tagged landing is h0+TrialBlocks.

Before the node opens a key file to sign a bounty action it checks, in order: the
approval and Budget expiry at the checked head (expired), then at the next height
a session entry for the key (permission-denied), the current epoch and
h<expiry_height (expired), the recorded lane (permission-denied), the lane's next
nonce (stale-reference), the action bit (permission-denied), a live bounty for
reveal and settle (not-found), recipient scope (permission-denied) and room in the
NACRE ring for the gross debit including any self-paid fee reserve
(limit-exceeded), and then the sender's spendable balance (insufficient-funds).
Recipient scope follows §4: an opening needs unrestricted recipients, a reveal has
no payee, and a settlement checks every payee §6.2 would pay at the next height,
which is the authors of tags whose gain reaches min_gain after a reveal (zero
shares included), every tagged author without a reveal, or the creator on a
refund. The key must match the installed key and must not be a passkey session.
The block preview then runs the exact signed bytes. Any other failure, such as a
reveal before the tag deadline, is invalid-argument. The approval's cumulative caps
and the request's Budget caps apply when admission reserves the debit. A refusal
there drops the signature built in memory.

`bounty/tokenize` with `store: true` requires 129–4096 IDs and stores a canonical
§6.2 BountyTest with one sequence and `first = ids.length − 128`. It returns the
completed `job_id` and `artifact` as a `Ref<BountyTest>` its principal reads
through `jobs/read`. The reference ID is the test commitment for `bounty/open` and
its bytes go into the `bounty/reveal` action. The artifact holds the test header,
token IDs and first index under the usual job retention and checked branch.

**Status and records.** `wallet/session-status` reports the handle's approved
operation names and exclusive Unix-millisecond expiry and the principal's locally
approved wallet key selectors in account and key ID order. With its optional
selector of one account and key ID it requires an exact local approval for that
principal and domain. It then reports from the checked account all sixteen next
nonces in lane order as `lanes` and the next allocatable session key ID, and from
the session the bound lane, action bits, recipients and exclusive chain expiry.
`queued_lanes`, in the same order, advances each checked nonce through the
contiguous pending queue of that account as sender or sponsor, ignoring expired,
included and other-domain entries. Each asset row reports the checked 144-block
gross limit and the remaining amount at the next possible inclusion height, and
the journal's separate cumulative request, fee, non-fee spend and asset caps and
headroom. NACRE uses the separate fee and spend fields and shares its on-chain
ring between them. Local budget expiry is compared with the checked head and the
chain expiry with the next inclusion height. Unused allowance shows through the
last head at which the approval permits admission. A retained expired or
epoch-invalidated key shows zero remaining. The read reserves no attempt or nonce,
prunes nothing and predicts neither inclusion nor funds.

`wallet/storage-price` reports the checked head and its active Class D rate per
encoded byte in base units. `wallet/holdings` pages stakes, names, asset
definitions whose deposit owner or current authority is the account, fungible
balances and unique items. `wallet/locks` pages successful lock and escrow openings
created by the account, newest block first, with the exact opening terms from the
checked transaction. Its height is the time-lock unlock, hash-lock refund
threshold or escrow deadline, and `settled` reports whether the record is removed
at the page's pinned head. These reads and `wallet/recurring-payments` need the
account to be named by a local session or training approval for the requesting
principal and active domain. Successful tab opens and top-ups add `tab-open` and
`tab-top-up` history entries with their gross NACRE funding in `tab_deposit`. They
share the Tx ID with the fee and storage-deposit entries and publish only after the
whole transaction succeeds.

### 11.5 Mining host

The protected mining configuration is authoritative. The command payout must match
it and an explicit command grant must equal the configured grant. A different
grant needs explicit host configuration. With a grant configured the host checks
its domain, payout, ID, epoch and key against the checked parent and unlocks the
mining-only identity once at startup. Where the host opted in at key creation, the
host's OS-protected store (09 §4) opens it with no input, bound to the data
directory and the key, so a supervised or page-started restart signs again.
Otherwise only the foreground start asks for its password on the private
terminal. An identity that neither opens leaves the host mining eligible keyless
work to the same payout and reports the missing signer, so the service restarts
without a wallet. Every refresh rechecks the open signer's pinned
grant against the checked head before it binds work there: domain, grant ID, key,
limit, epoch and revocation. A missing, replaced, revoked or stale-epoch grant
drops the signer before any work is issued. Keyless work continues to the same
payout and the signer stays locked until a fresh local unlock. The rebind does not
check free principal, since each scored candidate checks its own bond in both
snapshots under §6.7. A host configured for keyless mining has no signer.

The host runner is the one producer of a mining run. Before each template it
reads under the admission lock, in order, a released opening whose landing is the
next block, a queued commitment inside its registration window and a queued
transfer. The first that lands is mined for the configured payout at host time
clamped into the child window. A landing or transfer is replayed into checked
keyless work and searched within one range allowance: the requested nonces and one
hour of setup and hashing, with the process work account bounding memory. A
commitment becomes a rowless child that completion rebuilds from the same signed
bytes. With no input the runner mines an empty block. Each queued commitment and
released opening advances a generation. An empty block in flight on an older
generation is cancelled as stale and the runner rebinds. Fed work is never
preempted. Once a fed block is staged as the head the training host records its
registrations under the same lock. The training payout still serves the
training previews and `node start`. On a feed failure busy and missing data retry
after a pause, and any other code stops mining.

Each search publishes its template on its own checked parent when it starts and
returns the publication to idle on every exit: a staged hit, an exhausted range,
stale work, a stop or an error. A rowless template (empty or registering) shows
mode rowless, its zero-nonce ID and zero required and bond. A template whose
parent is no longer the head is published as idle. The read-only
`work/mining-templates` shows the latest 32 jobs of the private mining directory,
filtered by payout and ordered by issue. Repeated search ranges on the same
template and authority share an unfinished job. The result says whether the
retained window dropped older jobs. The checked head decides whether the parent
and any block a job produced survived. A reversed block carries its forfeited
producer and author awards. Only checked grant and receipt history determines
grant exposure and setup costs.

A producer uses the checked anchor's Plan for the whole candidate. Its counted
item field, detached payload occurrences, award preview and work input come from
the same selected edit and transaction bytes. A comparison's Reveal, its 56-byte
suffix and its rows are charged to its comparison slot. The Improvement fields,
delay and list counts share BodyBase with the body framing. For a configured
grant the scored producer builds one comparison on one height journal.
Transaction room and block bytes use the 3997-byte backed header, so either
variant may be mined. The keyless template passes full template replay from the
exact published parent. Backing is exported only for a comparison whose keyless
twin is valid. The backed variant shares every byte except its bond and its
State, which locks the bond in the grant. Its export carries the exact 574-byte
prefix, the common parent ledger, the ledger after transactions and before the
score lock, the actual gross reward and tips, the grant terms and the authority
policy. Both §6.7 free checks run on those two ledgers before any State is
derived. A refusal names the missing, wrong, stale-epoch, revoked or short grant
and leaves the keyless template. The exported mining proof binds the exact header
prefix and grant ID under the selected version. A score proof installs searchable
work only after it verifies against the exported commitments. Work completion also
checks the current published parent, work-key ancestor and exact producer
selection. Nonce search alone carries the same proof forward. The mined block is
checked by full block replay when staged.

### 11.6 Filings, proofs and retained reads

For policies 1 and 2 `chain/dispute` derives the 55 action and never takes it from the
caller. Use u=3 and 4 respectively. Check the full ItemDispute of version u
at its target's pin, recompute
`H("exam-result", NBE(u:u16, draw, before, after, ItemResult))` from the checked draw
and endpoint manifest IDs and verify it against the checked item_root. Only then
emit the Filing with the same path bytes. The full proof takes 34+row+19+32s bytes
and Filing 85+32s for s siblings. Nothing is signed. A policy 0 target
has no compact route. A Filing is never accepted as public evidence at kind 70.

`chain/dispute-review` reads the 55 action under the checked rules of the filing
height. Under policy 0 require ItemDispute 2. For either compact
route read Filing 1 and take the target from its block. Resolve the
possible scored form from checked history before lookup as at dispatch.
Authenticate the sibling with the same compact claim. Reframe the sibling,
take the committed row at the Filing's index and rebuild the full ItemDispute
under the origin version. Derive the Filing from it with the sibling's draw
and endpoints. The signed action must equal that Filing, else `filing action`. A
migration height stays unsupported. `proof_bytes` is the length of that full
ItemDispute, `action_bytes` the signed 55 length and `position` a u64.

`verify/state` authenticates the key and the value or absence encoded in the
BalanceProof. The request has no separate account or asset key, and the verdict
applies to the embedded key at the supplied At. After the references resolve, a
commitment or path mismatch returns a verdict with `valid: false`. Unavailable
references, wrong points, malformed requests and scope refusals use the error
envelope. Import rejects malformed proof framing before it publishes a reference.
An ancestry verdict uses the full header IDs and links checked against the
selected replayed history, with work and retarget checks from that history.

Retained reads bind the requested block ID, its body digest and the numbered
journal record fingerprint before returning bytes. Transaction ranges retain only
the requested bytes. Proof exports keep the checked pre-row fields, a bounded row
buffer, the ordered Merkle frontier and the requested output paths. The proof
envelope follows the checked block's version. Replay alone decides whether a
persisted verdict is valid against its target. When a publication's rename crosses
quota scopes on one volume, measure the stage allocation and the destination quota
separately. The volume reserves the physical allocation once and each distinct
quota covers it for its phase.

### 11.7 Dashboard payments

The page (13 §5) moves money only through the scoped operations above. It offers a
payment only when its own operation runs, never signs with or asks for the main
key and never sends an H operation.

- **Keys and lanes.** `wallet/session-status` names the keys approved for the
  page with their lane, next number and what is left of each limit. Keys on the
  chain without an approval are shown apart, matched by lane, actions and expiry.
  `wallet/session-keys` lists records in number order without removed ones. With
  no gap the number is the place in the list. Otherwise the page matches lane,
  actions, end, recipients, limits and then the remaining allowance in the
  144-block session window (§4), and records equal in all of it look the same. The node admits only the next number
  on the chain, so while `queued_lanes` is ahead of `lanes` the page holds back
  the next payment of that lane, whoever sent the first: one waiting payment for
  each account and lane. It reads the number again when a payment is reviewed.
- **Budgets.** For a payment the page sets each Budget cap to what was used before
  under the approval plus the highest fee, the amount with its storage deposit
  and one request, so the node refuses a payment that would take more than the
  review shows. A payment of another client in between makes the review stale.
  The consent binds the signed amount, unit limit, price, tip and valid_until, and
  the review computes the highest fee and the most that can leave from those. The
  page checks the limits first and names the one that is too small. The node
  checks all of them again. For an agent or a provider the operator sets the caps
  and the form says that they include earlier use of the approval. A storage
  deposit uses `wallet/storage-price` of the block the payment names.
- **Tab keys.** The key of a new tab may stay empty. The node then makes one with
  `serve/tab-key-create` when the tab is reviewed. The page never offers a tab key
  it already sent again in the same browser tab, even while the node still lists
  it unused. It keeps the digests of sent keys per network in the browser tab's
  storage, and a key whose payment got no answer counts as sent. The tab form takes
  only the 14 §2 hybrid key kind. Add a session key refuses a Passkey, which the
  chain takes only beside a hybrid co-key.
- **Files and proofs.** The page never uploads a file. The operator copies it into
  the approved import folder and chooses the same file in the page, which works
  out its size, ID and named block and calls `jobs/import` like any client. The
  node reads and checks its own copy, so a wrong ID only makes the import fail.
  A proof is imported and verified at the checked block it names, which the page
  finds with `chain/search` first, and a file about an unknown block is refused.
  A score report is relayed only after `verify/dispute` on this node proved the
  mismatch in the same dialog. The relay is free and public and has its own
  control. `publish: true` writes to `model-publications` in the data folder and
  sends nothing to the network. The page says where the file is and calls an
  unpublished build what it is.
- **Locks and payments over time.** Live recurring payments, the account's own
  locks, stakes, names, assets, exam posts, agent profiles and unused tab keys come
  from the node's reads. For a lock made by another account the page derives the
  ID from the creating transaction (object ID of the action, space 4 or 5,
  creation index 0) and takes the terms from its signed bytes on the checked
  chain. It says that it cannot tell whether such a lock is settled. The node's
  not-found on a claim or refund tells. Earned so far is the accrual rule at the
  next height over the terms, including earlier collections. A failed opening
  shows no payment. What is possible follows the next height under §6.1: a time
  lock opens from its unlock height, a secret counts strictly before the refund
  height and a refund is possible from it, and an escrow is decided before its
  deadline. Anyone may send a claim or a refund, so the page offers it to every
  account in the lock that the operator is authorized to act for, each with its
  own control. A
  settlement form keeps the ID of the record it was opened from, and another ID is
  refused before the review. Tags 14 and 15 need the main key, so the page fills
  in their terminal command. Before the deadline
  the page offers release to the creator and the arbiter and refund to the payee
  and the arbiter, and from the deadline on only the refund, to anyone in the
  escrow. Locks made on the page are in NACRE.
- **Main key commands.** For a stake, name, asset, session key, recovery or
  account closure the page fills in what it knows and shows one named terminal
  command, which reviews and signs (§11.3). Its Submit carries the next nonce of
  lane 0, a fee cap of the unit limit times its highest rate, a budget expiry after
  valid_until and a cap on what may leave besides fees: the amount, the rent and
  the largest deposit the record can need at the current storage price, sized by
  the node's own encoders. For set-auth, recovery-start and tab-redeem it leaves
  the action open. Each command says to copy it first, since the page ends with the
  node. Any paying Master may finish a recovery (§3.1), so the page asks for the
  payer account whose Master signs, offers the other accounts of this node first
  and takes any address. Nonce, fees and budget are those of the paying account, and the action
  names the recovering account.
- **Bounties.** The test is the creator's own file, JSON with one list of token IDs
  for each text or the network's encoding, or text through `bounty/tokenize`, of
  which only `ids` are used. The page checks the §6.2 rules, puts only the hash
  into the opening and sends the bytes inside the reveal action. The opening
  request expires at open_until minus the trial length, so a late one costs
  nothing. By default edits are taken for 8 blocks beyond the first possible
  landing, with 8 more to show the test. The page works out the payout shares as
  §6.2 does and offers settlement only with a key that may pay every payee. A
  stored text lasts only as long as jobs are kept, so the bounty creator keeps the
  test file through its reveal.
- **Agent runs.** The `work/agent-start` budget names the principal's work
  account from `node/principal`. A run stops only through `work/agent-stop`, on
  every screen, because that ends its processes. After a restart it can only be
  stopped. `training_profiles` in node status lists the model IDs of the data
  root's validated development allowlist (13 §7), checked with the validator of the
  training commands. An absent, malformed or unapproved list gives an empty array.
  Listing an ID selects no role, grants no credentials and launches nothing. The
  page shows them as models for the contributor agent.
- **Blocks and outcomes.** Headers are kept by block ID. A height keeps its block
  only while the head grows on the same branch. When the head changes the page
  reads the block at the last head's height, and a different ID drops every height
  it knew. Rows from `chain/blocks` or `chain/search` carry their At, and a block
  dialog reads receipts and starts its check with `source: {at}`, so it shows the
  block that was opened or refuses after a switch. Receipts are read page by page
  until the transaction's receipt or the end. Without one the page shows the
  outcome unknown until a checked receipt is available, keeps the ID and terms,
  offers no settlement and offers to look again. Only a receipt that says so
  counts as a failure.
- **Session and input.** The page reads its handle's operations once after sign-in
  and leaves out controls it may not use. A view that needs more operations names
  all lines to add to the grant at once, without asking the node. "Not in this node version"
  is reserved for operations the build does not run. Only unauthenticated ends the
  browser session. The node reports an ended, revoked or expired session that way
  and uses expired for a request such as a name in grace, which keeps the session.
  Typed numbers take commas only between groups of three, so `1,50` is refused.

## Open

- Phase 3 must supply the disabled VM ABI and metering profile. Test authorization caps,
  settlement replay, ring boundaries, proof canonicality, sponsored failures and conservation.
  Check unlock at 101 for height 1, same-account author and producer shares,
  both sibling verdicts and undo across maturity and an epoch opening.
- Measure sustained confirmed throughput at all joint caps, retained auth and permanent fact
  growth, workload prices, score locks, sealed posts, tokenizer costs and bounty capacity on the running network.
