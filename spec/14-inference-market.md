# 14 Inference market

Status: v5

Providers quote prices per million input and output tokens. Clients authorize cumulative
payments against funded tabs. A signed receipt binds the provider to an output, independent
of a payment acknowledgment. Consensus tests authenticated claims against one integer
profile. It cannot identify the serving engine. Use 00 NBE and Net, v=1:u16, 06 Key and Sig,
08 actions and deposits, 09 signature purposes and raw 32-byte Hash. Use checked widened
arithmetic throughout. Heights count all work blocks on the selected branch.
Payments, expiry, challenges, exits and freezes advance even without improvements.

## 1. Registration, epochs and quotes

```text
ProviderRecord = v, account:Hash, peer_key:Hash, kem:[u8;1216], signing_key:Key, epoch:u64,
                 bond_stake_id:Hash, status:u8, frozen_until:u64
ProviderRegister = peer_key:Hash, kem:[u8;1216], signing_key:Key, bond_stake_id:Hash
ProviderUpdate = peer_key:Hash, kem:[u8;1216], signing_key:Key, bond_stake_id:Hash
AnnouncementCore = v, Net, account:Hash, epoch:u64, peer_key:Hash, versions:list<Release,4>,
                   price_in:u128, price_out:u128, max_context:u32, max_output:u32,
                   capacity_hint:u32, valid_until:u64
Announcement = AnnouncementCore, signature:Sig
```

08 tags 51 and 52 require owner Master. Store ProviderRecord after v in space 16 with
the 08 deposit envelope. Retain the Key byte count on signing_key
and on §2 total_key in space 12. Check peer_key, kem and signing_key by **09 §5 public bytes only**.
Require h<E under 08 §6.3. No vendor lookup, reachability, private handshake
or proof of possession enters 51/52. Operations needing those checks remain
disabled under 09 §5 and 11 §7. Require an exclusive
purpose-1 stake in space 8 owned and funded by the same account with no exit, amount
≥min_provider_bond=100000000000 and no other binding. A currently bound stake may remain
on a key-only update. Never delegate account authority to the peer or KEM key.

Register once with epoch=0, status 0 active and frozen_until=0. Only an active record
can issue new quotes or serve. Every update changes a key, stake or reactivates an eligible
inactive account. Increment epoch exactly once and replace all advertised fields. Recheck
eligibility, set status 0 and clear expired freeze. While exiting (2) or after a freeze
(1), reactivation requires a fresh qualifying stake and h≥frozen_until. Refuse epoch
overflow, stale epochs and unexpired freeze. Keep previous keys and stake history under 12.
For all active-status checks at h≥E read stored status 0 as exiting
(2) without a write. This includes TabOpen and service.

**Independence and reuse.** At dispatch split the advertised tuple into
five byte strings in fixed roles (peer, X25519, ML-KEM ek, signing PQ,
signing Ed25519), stripping outer length and tag bytes. Require pairwise
distinct bytes. Compare each against every raw component of that account's
installed primary and recovery rules, pending replacement and unexpired
current-epoch session keys and co-keys, including passkeys. Reject equality.
These comparisons are at registration and update only. No global
other-account scan or inference about secret derivation. For this account
alone keep a branch-local index of every prior successful provider epoch,
including replacements in the same height. A previously advertised component
may appear only if carried forward unchanged in its **current role** from
the immediately preceding epoch. A retired component can never return,
even under another tag or role. No-op active updates fail. A stake-only
update can retain all keys and a key-only update can retain the live
stake. Both invalidate old epochs for new quotes. Preserve old evidence.

**Registration vector.** Let K(i) be a tag-0 09 test public key using
32 copies of byte i for ML and byte i+1 for Ed. Owner Single(K(1))
has two eligible stakes A=aa×32 and B=bb×32, delay 20. At h=12087
tag 51 is hex 33 followed by Ed(K(3)) =
`ca93ac1705187071d67b83c7ff0efe8108e8ec4530575d7726879333dbdabe7c`,
09 then 00×31 (u=9), 00×1152 then 11×32 (public parsing fixture),
`c10f` then K(5), then A. Total 3268 bytes including tag. Accept epoch
0. At 12088 replace only K(5) by K(7) with tag 52 (hex 34), epoch 1.
At 12089 replace only A by B, epoch 2. Reject a return to K(5), retaining
only its old Ed component, a quote for epoch 1 at 12089, peer=Ed(K(1)),
u=0 or changing the first ek triple to `010d00` (3329).

Quote ID = `H("provider-quote", NBE(AnnouncementCore))`. Verify 09 provider-announce
with the committed epoch signing key. Require matching domain, account, epoch, peer key
and active status at the service anchor. Require 1–4 distinct canonical 02 Releases in
strict NBE order on that ancestry. For tag 53 check this order at
08 inclusion. Verify each block ID, point height and model hash.
A repeated manifest at a later height gives a distinct Release. Never
substitute that Release or restart a signed service window.
Require `1 ≤ max_output < max_context ≤ 01 context`. capacity_hint is advisory.
Require S.height ≤ valid_until and S.height<E at the service anchor S. Fetch via 11 providers, verify independently
and bind the **unsigned** quote ID even when signatures vary.

For protected service classify each listed Release at S under S's
origin profile. Let s=S.height and r=R.point.height. Recent means
r≤s and s−r<16. Earlier networks require every listing recent at S.
Only the requested Release bounds the filing height (§5). Under
policy 2 also allow stable when s≥2016 and R=stable(S,w) under 02
for some integer w in 2016..4032. Equivalently require eligibility
at S and max(0,s−4032)≤r≤s−2016, or for s≥4032 the last eligible
height at or below s−4032. Include that fallback regardless of age.
There are at most 2017 stable choices. A quote may list a subset
or mix the two disjoint bands. Always verify the exact Release,
including its ancestor Net, block ID, point and canonical data.

## 2. Tabs

```text
TabOpen = provider:Hash, deposit:u128, expiry_height:u64, total_key:Key
TabTopUp = id:Hash, amount:u128
TabTotal = v, Net, tab_id:Hash, seq:u64, total:u128
SignedTotal = total:TabTotal, signature:Sig
TabRedeem = total:TabTotal, signature:Sig
TabClose = tab_id:Hash
```

- **36** Client locks positive NACRE with an active provider, future expiry and
  representable expiry+tab_grace. Store client and TabOpen under 08 space 12. Verify
  the client-selected hybrid total_key. Display the delegation before signing. It
  survives account rotation and session revocation until this tab is consumed. It
  authorizes only cumulative totals for this tab, never another debit.
- **37** Only client may add positive NACRE at h<expiry_height. Increase stored deposit
  with checked addition. Provider, expiry and total_key stay fixed. Fees and storage
  deposits are separate. Apply 08 session checks to funding, including resolved provider.
- Client and provider durably serialize one outstanding response per tab. Wait for
  selected funding confirmation and check branch, expiry, unredeemed balance and worst-case
  price before each request. Sequence starts at 1, increments by one on acknowledgment
  without wrap. Begin with zero owed. Persist request and signed receipt before advancing,
  store the latest signed total at each endpoint before another request. A retry of the
  same sequence must match request and prior result exactly. On ambiguity pause and
  reconcile, never serve a second outstanding response. Totals are nondecreasing,
  previous total plus exact response cost, bounded by deposit. Client signs 09 tab-total.
- **38** Only the provider account may redeem once at h<expiry_height+144. Verify Net,
  open tab, seq≥1, `0 < total ≤ deposit` and tab-total signature under the stored key.
  Pay exactly total to provider and residual to client. Provider chooses the greatest
  valid signed total it holds. Consensus sees only the submitted one. No requirement
  to reveal private intermediate totals, and no active-service requirement to redeem.
- **39** At h≥expiry_height+144 anyone can close an unredeemed tab to client. On either
  terminal action consume space 12 and return the storage deposit to its recorded
  depositor. Neither path clears independent evidence. On split follow 10 for replacement
  total signatures. Do not copy a pre-split debit authorization to the rejecting domain.

For expiry_height=12100 the last funding and service height is 12099.
Redeem through 12243 inclusive. Close an unredeemed tab from 12244.

Serialization limits a missing acknowledgment to one outstanding response assuming
durable state and confirmed funding. Reorgs, censorship, missed redemption, fee changes
and expiry can cost more. The client must budget for signed obligations even offline.

## 3. Requests and signed responses

```text
Request = v, Net, tab_id:Hash, seq:u64, provider:Hash, epoch:u64, anchor:Hash,
          release:Release, quote:Hash, prompt:list<u32,1048576>, mode:Mode03,
          max_tokens:u32, max_price_in:u128, max_price_out:u128
ReceiptCore = v, Net, provider:Hash, epoch:u64, anchor:Hash, release:Release, tab_id:Hash,
              seq:u64, request_hash:Hash, output_hash:Hash, input_tokens:u32,
              output_tokens:u32, price_in:u128, price_out:u128, cost:u128
SignedReceipt = receipt:ReceiptCore, signature:Sig
Response = v, output:Generation, signed:SignedReceipt
```

Release includes its 02 format, network, fork, block_id and point:Point. Use 03
Mode03 and Generation unchanged, no added version. Bound the evidence list to
1048576 IDs before applying §5. Preserve representable incorrect counts and reason
bytes for adjudication. Require 03 semantics for an honest result.
Response is the completed logical stream. Private transmission requires a mutually
enabled transport under 09 §5 and 11 §5. Carry the exact announcement, request,
response and serialized tab obligations. Never fall back to cleartext. A non-private
purchase requires a separate explicit choice before any transmission. Every path MUST
authenticate completion and verify the signed result before accepting the response,
acting on tool calls or signing a total. Any earlier display is provisional. The
delivery path adds no fields or conditions to §§1–5.

Resolve Request.anchor to service block S on the chosen branch. Require Request.Net
and AnnouncementCore.Net equal to S's Net. Check each Release under its own
block's Net on that ancestry. Verify funded open tab
for this provider in S's settled state, S.height<expiry_height, positive seq and active
matching provider and epoch. Check §1 at S, Request.quote equal to the quote ID, release
listed and at or before S, quote prices within client maxima and worst-case cost within
TabOpen.deposit at S. At use recheck remaining funding under §2. Require
each prompt ID in the 01 vocabulary, length≥1, 1≤max_tokens≤quote.max_output, and
prompt length+max_tokens≤min(01 context, quote.max_context). Bind the complete ordered
prompt rendered by the 01 chat template, including tool framing. Chat JSON is local rendering input. Return
rendered IDs or their digest for client confirmation before transmission. Client chooses
the seed. No temperature, top-p or other transformation. Each tool continuation is a
new request. Never execute tools in the serving node. 13 can project OpenAI-style
tool_calls to the client after validation.

Sign ReceiptCore as provider-response under the anchor epoch key. Require identical
Net, provider, epoch, anchor, release, tab_id and seq to Request. Set

```text
request_hash  = H("infer-request", NBE(Request))
output_hash   = H("infer-output", NBE(Generation))
input_tokens  = len(Request.prompt)
output_tokens = len(Generation.ids)
cost          = ceil((price_in × input_tokens + price_out × output_tokens) / 1000000)
```

Use exact quoted prices in NACRE base units. Multiply and add in u256, round upward
**once** by quotient and nonzero remainder, require u128 result. For worst-case funding
replace output_tokens by max_tokens. Reject overspend before service. Include all stop,
thinking and tool IDs before display filtering. Keep reason 0 for first stop (including
at the limit), with no later ID. Otherwise require exactly max_tokens and reason 1.
No zero-length honest response. Keep exact Request, quote, Generation and signed receipt
for checks. Verify signature, both hashes, duplicated fields, counts, framing and bill
before signing a new total. A changed supplied preimage never proves fraud.

For protected service require a full canonical Release, a feasible 08 signed challenge
and sufficient evidence and redemption time. Prompt length+max_tokens≤32768. Confirm
the expected filing interval in §5 and budget for disclosure and fees. Older or larger
requests require explicit prior opt-in to service without on-chain scoring protection.
No client setting extends consensus deadlines. Never substitute a slice.

For a **protected** quote require every listed Release R to pass
§1 at S. For a new policy 2 default purchase anchor at the current
checked tip and require the exact 02 stable selection for the
client's wait to be listed and signed. Recheck before sending.
Recent selection needs explicit opt-in independently of unprotected
consent. A quote cannot choose the channel. Refuse before charging
or disclosing if required data, compatibility, the selected transport,
funding, capacity or remaining time is insufficient. Verify the
requested Release in the signed response. Never downgrade silently.
This service limit is independent of 06 score finality. At 24
descendants the 16-block service window can already be closed.
Warn and file while reversible. Recheck on reorg. Use the exact
signed R even when S has the same manifest.
Require the same 01 profile, tokenizer digest, 02 format selectors for
manifest and storage, and exact 03 scorer digest (including cost version)
as at S. Revalidate each R manifest, shape and fields under S's profile,
including all local h and attention sizes, slot maps, bypass and masks.
Require S to reproduce R's fixed divisor and packed-axis rules, even if
only global H or a single projection changed.
The canonical manifest at R supplies its actual layout, which need not
equal S's current dimensions. No implicit cross-profile adapter.
Check that a maximum causal job (32767 inputs including the prompt,
plus one cold load) for each R fits S's historical 06 ScoreBudget alongside the
minimal regular reserve on S's layout in 06 Forward capacity. For S
above genesis reconstruct that historical budget from its parent as at
settlement, under the applicable ceilings on a switch. For genesis use
06 budget(1,genesis). Later transactions cannot reprice the quote. Use the
maximum over the listed Releases once. Preserve that price through
score multiplier decay under 06 and both switch outcomes under 10. Include the
03 causal check price and packed load when planning replay. A full
operator needs the original data and hardware even if that job alone
exceeds the ordinary budget. A sampler cannot adjudicate by proxy. Enforce these checks on evidence
too. Missing dependencies are pending. Independently preserve the
standalone signed 53 and its full bill including the larger verdict's
writes under 10 §4, even without an observed quote.

For policy 2 check the maximum L(R)+J_R(32767) over **all**
protected choices at S alongside 2p(S)+4A(S)+1073741824 in the
historical budget. Use each actual layout and S's original costs.
The conservative 06 all-history V also suffices. Apply the smaller
ceiling at a switch. Check alternatives separately without summing
quotes. Keep the 09 and 11 private session gate and the authenticated
completion and custody requirements of [16](16-safety.md#private-session-requirement).

Locally, before accepting a quote, check the intended request, maximum honest
response, quote and actual planned filing authority fit the signed byte
and Tx work caps and any known switches through the filing deadline.
Do not promise inclusion, funding or proof for arbitrary malformed output.
A quote failing protection can only be used with explicit unprotected
consent. This never waives §1 authentication or the private transport gate.

## 4. Token checks

Reconstruct the signed release with its canonical manifest and the pinned scoring profile
at S. Pin the exact historical Config and all group boundaries. Rebuild
caches on a model change. At disputed zero-based position j replay the complete prompt followed by exactly
output IDs [0,j), using the original output index for sampling. No replacement history
and no regeneration of the suffix. Stop IDs in the prompt do not end generation.
A spot check needs this causal prefix or authenticated equivalent cached state. Obtain
explicit disclosure consent before sending private material to a checker or the chain.
The full proof reveals the complete prompt, tools and output publicly.

The initial profile is strict. Use tau_logit:u32=0 raw Q16.16 and tau_cdf:u32=0
raw UQ2.30 after checking the 06 rows. Reject nonzero settings in v1.
Require the exact 03 greedy or seeded pick. Greedy ties go to the lowest ID. For seeded
mode compute 03 masses e, sum s, first eight LE digest bytes r of
`H("sample", seed || j:u32LE)` and `b=floor(r × s / 2^64)` with full u128 product.
The unique interval containing b wins. Never compare a whole digest with a normalized
probability. A zero-mass token cannot win.

Any positive tolerance requires a separately measured profile activated by 10. Under
such a profile only, for positive greedy tolerance require
`max_logit−logit[id] ≤ tau_logit`. For positive seeded tolerance use
`L=sum(e[i] for i<id)`, `R=L+e[id]`, `w=ceil(tau_cdf × s / 2^30)`. Require e[id]>0
and `max(0,L−w) ≤ b < min(s,R+w)`. Use widened arithmetic and clamp before narrowing,
including when L<w. A zero setting keeps exact picks for that mode. Neither an accepted
output nor a codec label establishes which engine ran. FP8 or GGUF differences can be
slashable. Publish observed mismatch rates by codec and settings.

## 5. Evidence and liability

```text
ProviderDispute = receipt:ReceiptCore, signature:Sig, request:Request,
                  signed_quote:Announcement, output:Generation, position:u32
```

Tag 53 is a sole action, encoded inside SignedTx≤196608 bytes. The filing account is
reporter. Use 08 fees even for an adverse verdict. The following order prevents a
supplier's altered proof from being charged to a provider.

1. Check 08 admission and canonical bounds. Use Request.release to
   select one deadline even for a mixed quote. At filing h require
   r≤s<h≤r+16 for recent or s<h≤s+16 for stable under §1. Other
   listed Releases need only meet the §1 predicate at S, never h≤r+16
   for their own heights. Widen before adding. Bound local filing Tx.valid_until by that deadline.
   The quote need only cover S. Use eligibility as known at S even
   after a cut, key rotation, tab closure, migration or split.
   Resolve the request's service anchor and Release against that
   interval on the selected branch. Use settled ancestor values even
   when R or S is the parent of an activation block. A known mismatch
   fails preflight. Use the ancestor domain for historical statements
   and the active domain for the outer Tx. Fetch retained
   12 proof inputs. Missing required history is pending. Recheck objective request
   predicates in §3 against S, including original tab, epoch, exclusive stake,
   quote and protected Release compatibility. Use 08 §5.2 ordering, including
   rejection of an impossible position before fetching historical data.
   Use the quote prices to check both client maxima and compute
   worst-case cost. Exceeding either maximum or the deposit at S
   fails preflight. Local rendering, unrecorded prior totals and
   client consent are outside this check. Use authenticated IDs.
2. Require the exact request and **complete** output hashes before considering a
   discrepancy. Verify quote hash and both 09 signatures using the provider key in S
   identified by Request. Apply 09 domain agreement to both signed cores before
   comparing their other claims. Require position<len(output.ids), valid vocabulary IDs and
   prompt length+max_tokens≤32768. Bound prompt length+actual output count by 32768
   and the causal prefix by 01 context. This format needs an authenticated position.
   Wrong preimages, invalid signatures, unsupported requests or stale evidence fail
   preflight without a verdict. A client cannot supply an unauthenticated suffix.
3. Derive stake_id from S and
   `id=H("dispute-id", NBE(provider:Hash, stake_id:Hash, request_hash:Hash, output_hash:Hash, position:u32))`,
   taking provider from Request. Require unused id and the original live
   unslashed stake with the same owner and principal as at S. An exit
   may be pending. Another position is a separate challenge. Require available
   1000000-unit challenge escrow in addition to fee reserve. Preflight affected writes
   for either verdict, arithmetic, remaining Tx budget and aggregate 06 work before scoring.
   Apply 08 §5.1 to malformed encodings and invalid outer authorizations. For an admitted
   Tx check evidence preconditions first, returning status 1 on failure. Then return
   status 2 if either verdict would exceed the remaining Tx budget after dispatch.
   Neither failure transfers escrow or slashes. Meter only
   the actual verdict's writes under 08 §7. Insufficient block budget prevents selection.
4. Escrow funds. Charge **one** 03 causal job of length len(prompt)+position, exact
   sum of W(l) for l=1 through length plus 16384×Pstore+4096×manifest_bytes. No serial
   generation multiplier. Validate evidence, costs, liability and scoring
   under S's retained rules, using R's exact model. Require identical raw
   work units (conversion 1:1). Check this job against S's cap and add it
   once to the filing block aggregate under 06 and 10 §6, including both
   active limits at a switch. Use the filing block's outer authority, Tx,
   fee and write rules. Charge once on either
   verdict, even if a later effect reverts. Compute the §4 check on the supplied prefix.
   An authenticated mismatch in duplicated receipt fields, actual counts, prices against
   quote or maxima, exact cost, generation length, stop placement or reason, or a token
   failing §4 at the specified position, is a violation. A signed receipt
   price differing from the quote is a violation even below the maximum.
   Verify signed claims against Request and actual bytes. Never use
   contradictory receipt fields to select the key, stake or model.
   A correctly reproduced unsafe action alone is no provider fault.
5. On conformity transfer challenge escrow to provider, set reward=burned=0. On violation
   return escrow, consume the **entire** historical stake once, delete it with its
   separate deposit refund, pay floor(bond/2) to reporter and burn the rest under 07.
   Freeze the account's current ProviderRecord in 08 space 16 through
   h+freeze_blocks exclusive, disable current service even
   after rotation and require fresh qualifying collateral before reactivation. Set
   status 1 and frozen_until=max(old value,h+freeze_blocks) on violation.
   Both verdicts are successful effects. Write space 20 with filing=h, stake_id, reporter,
   violation and the actual reporter share (reward) and burn, plus 21 expiry at filing+17.
   Delete both leaves at expiry. Neither verdict emits a receipt event.
   Never refund the ordinary base fee. Preserve evidence through rollback. A consumed
   stake cannot be reused or slashed twice.

For R at 12087 and service at 12091 a switch at 12097 leaves the
filing on the 12091 profile. Height 12103 fits, 12104 fails. On a
separate quote with R at 12095 and service at 12099 a migration at
12097 retaining the profile and accepting R's layout allows protection.
An incompatible tokenizer or unsupported old tensor prevents it.
On initial nacre, a one-ID prompt and position zero charge
9011494936928 raw work. At a switch the smaller remaining budget
must admit that much, one less prevents selection. The maximum job
above at 32767 inputs costs 16339945549728. With both layouts at
launch dimensions the minimal regular reserve plus that job is
279215384979360 under 10 §4. Use the largest applicable historical
job once at preflight. Charge actual jobs at filing. An empty output, any ID 154880 or a
one-ID prompt with 32768 outputs fails evidence preflight, even signed.
A wrong reason with authentic nonempty in-range bytes can reach a verdict.

### Exit and rotation

On owner Unstake disable that stake for new service immediately. If current, set status 2
unless a freeze is still in force. Replacing a stake automatically starts exit of the old
live stake if not already exiting. A slash freezing a different current stake disables it
and starts its exit as well. In each case set release **once** at
`max(h_exit+unbond_delay, h_exit+dispute_window)`. Last possible prior service height is
h_exit−1, last evidence height at most h_exit−1+dispute_window. Preserve any longer
liability from earlier rules. Withdrawal requires h≥release and unslashed owner funds,
even if account keys, provider epoch or tabs have changed. Key-only updates preserve
liability on the same stake. Never reuse an exiting or consumed stake. Provider records
persist across exit so epochs cannot restart. Keep the last bond_stake_id while
inactive, even after withdrawal or slash. Only status 0 requires a live binding.
Tab redemption is independent.

At E, 08's lazy exit ends service regardless of stored status. Use
the earlier of actual exit and E, preserving any already fixed release.
The latest service S is E−1. Even a last filing at E+15 can add 17
for expiry or 4032 for freeze, and the latest exit can add 52560, all
within u64. Check these inequalities on any successor, including old
stakes and windows. Never saturate. At E−1 delay 52560 fits, 52561
fails, and even an unexited stake can be withdrawn at E+52560.
In the registration vector A exits at 12089 with release 12109.
Slash it at 12097 for service at 12088 using that height's Release.
B starts exit at 12097 with release 12117, status becomes 1,
frozen_until=16129 and the verdict expires at 12114. Reject withdrawal
of B at 12116 and permit it at 12117 if unslashed. Never charge a
second exit on an already exiting replacement.

## 6. Node operations

These are the local rules of the node's service, tab and check
operations listed in 13. They change no consensus result.

### 6.1 Service policy, discovery and status

The host's `service/policy.json` has version 1 and optional
`provider`, `operators`, `tabs` and `checkers` parts.
`provider: {account, price_in, price_out}` gives the account in
hexadecimal and the prices as decimal strings. Those prices are the host's exact price
consent. `operators` entries name principal, network, fork, accounting
`grant`, `requests` and `expiry`, and need a `provider` entry. `tabs`
entries name principal, network, fork, client `account`, `tab`,
accounting `grant`, `requests`, a cumulative `spend` cap and an
`expiry` height. `checkers` entries name principal, network, fork,
`checker` (the checker's account), `disclose`, an optional `payment`
with `account`, `fees` and `spend`, an accounting `grant`, `requests`
and an `expiry` height (08 §11.1). Only operators need `provider`, so
a policy may hold only tabs or only checkers.

Every entry has a nonempty principal and positive `requests` and
`expiry`, and an approved checker payment has a positive `spend`. Grant
IDs are distinct across all operator, tab and checker grants. Scopes
are unique: (principal, network, fork) among operators, (principal,
network, fork, tab) among tabs and (principal, network, fork, checker)
among checkers. The node registers these grants at start. A malformed
entry makes the whole policy unverified, and no part of it applies.

`serve/providers` lists only announcements that check at the selected
block: an active provider record, matching epoch and peer key,
`valid_until` at or after the block, every listed Release equal to the
ancestor at its height on that branch and the provider-announce
signature under the record's signing key. Other quotes are dropped. A
Release the node cannot resolve returns missing-data for the whole
page, never a partial verified list. While finality is stopped these
reads return unverified. Candidate announcements come from
`quotes/*.nbe` under the approved import root, at most 256 files.
Discovery is advisory and relay discovery stays unavailable. Listed
quotes are retained as principal-scoped objects.

`serve/status` reports the ledger epoch (0 before registration) and the
provider's open tabs. It reports `enabled: true` with the applied
prices only while a service runs, otherwise `enabled: false` with the
consented prices. `serve/tabs` lists live tabs where the account is
client or provider, with the current deposit in `terms`.
`serve/earnings` reports `tab-signed` entries for the greatest verified
signed total held per open tab in `service/totals/*.nbe` and
`tab-redeemed` entries for successful tag 38 redemptions by the account
in checked history. A signed total is a claim. Only a redemption is
income. Missing history returns missing-data.

### 6.2 Service start and price

At launch every shipping build keeps the private profile closed. After
launch a shipping build may open it independently for each version
permitted by 09 §5 and 11 §5. For `serve/start`, `serve/set-price`,
`serve/request`, `serve/check-external` and `serve/paid-check`, keep
the private profile closed unless a permitted version is enabled for
the operation. In shipping builds refuse a closed profile as
unsupported immediately after the handle's scope and domain checks,
before any other check and with no debit, on every listener, the CLI
and MCP. The rules below apply to an enabled profile. Until the
profile opens, only the test-build fixture that simulates the enabled
profile reaches them, and it has no private transport (§6.3,
08 §11.2). Opening the profile for a private transport version
requires the 09 §5 gate for that version under
[16 Private session requirement](16-safety.md#private-session-requirement):
a separately published session definition pinned by the implementing
software, independent review and independent bidirectional
interoperability evidence for those exact bytes.

`serve/start` needs the caller's operator grant for the active network
(else human-action-required), `account` equal to the provider account
and `Budget.key_id = 0` with that account (else permission-denied), a
head below the grant's expiry (else expired) and an active provider
record at the head (else human-action-required, since registration is
a human action under §1). It names exactly the consented prices (else
human-action-required). The Release is an imported or scoped object on
the selected branch at or below the head (else stale-reference or
wrong-branch). A running service answers busy. Admission debits only
the request count. At dispatch the node pins the exact Release in its
local model store (missing-data if not installed), records the exact
Release and consented prices durably and completes the job with the
Service value. While the profile is enabled, restart reacquires that
pin under the same live operator grant and provider epoch on the
checked branch. A changed price policy, withdrawn grant, inactive
provider or unavailable Release leaves serving stopped on restart.
A successful reprice persists the new agreed prices. Explicit stop
clears the saved start.

To reprice, the host first writes the new prices to the policy. Then a
principal with an operator grant applies them with `serve/set-price`,
which names exactly those prices (else human-action-required). The old
prices are then refused too. `serve/set-price` has the grant, account,
expiry and active-provider checks of start. It needs a running service
of that provider account (else not-found) and returns `accepted: true`
only when the running prices change. A new price applies only to later
quotes. Announcements, open tabs, signed receipts and totals keep the
prices they were signed with.

### 6.3 Requests

`serve/request` takes imported Request and Announcement objects.
Authority is the caller's tab grant for the request's tab, with
`Budget.key_id = 0` and the grant's client account (else
human-action-required or permission-denied), before the grant's expiry.
The tab grant suffices. The paying client account needs no session key.
The client tab record has no pending request (else busy) and the
request carries the next sequence (else stale-reference).

The quote carries the request's quote ID, provider, epoch and Release
and passes the §6.1 discovery checks at the request's anchor S on the
selected branch. Each dropped reason maps to one code: malformed
invalid-argument, domain wrong-branch, inactive or bad signature
unverified, stale epoch or Release off the branch stale-reference and
expired expired. Require max_tokens ≤ quote.max_output and prompt
length plus max_tokens ≤ quote.max_context (else invalid-argument).

Each quoted price must be at most the request's own maximum (else
limit-exceeded). The worst bill is the §3 cost with max_tokens output,
rounded up once. Here `Budget.spend_cap` is a per-request ceiling, the
one exception to the cumulative Budget caps of 13 §1 and 08 §11.1. The
worst bill alone must fit it, the maximum bill the caller consents to
(else limit-exceeded). The prior signed total plus the worst bill must
fit the tab grant's cumulative spend (else limit-exceeded) and the
tab's deposit both at S and at the head, for this provider and before
expiry (else insufficient-funds, invalid-argument or expired). The
request debits no spend. The later `serve/tab-total` debits the actual
bill once, so the grant is never charged twice.

A request is protected when every quoted Release meets §§1 and 3,
the head is below the requested Release's §5 deadline so a filing can
still land, and prompt length plus max_tokens is at most 32768 IDs. Otherwise
it needs `unprotected: true` (else invalid-argument). Opting in never
waives the quote, tab or transport checks.

A closed shipping profile refuses `serve/request` under §6.2 before
these checks and debits nothing. Only the simulated enabled fixture
may reach dispatch without the required transport. It answers
unsupported after every consent check passes and consumes the
admitted request count. It writes no pending record, signs and queues
nothing and issues no transport command, so the tab stays free for a
later request. Start, repricing and stop never touch the transport.

### 6.4 Tab totals

`serve/tab-total` requires the caller's `tabs` entry, `Budget.key_id = 0`
with the entry's account, and refuses at or after the grant's expiry
height. The host keeps the fixed tab key in
`service/tab-keys/<digest>.nbe` as the 32-byte ML-DSA seed followed by
the 32-byte Ed25519 seed. The digest is BLAKE3 of the public key's NBE
bytes and must match the key stored with the tab.

Each tab has one private record in `service/tabs/`. A request is saved
as pending before it is sent. Its sequence must follow the last
acknowledgment. A second request is busy while one is pending,
including after a restart. A response must answer the pending request
exactly: duplicated fields, both hashes, the input count, an output
count that includes every stop, the quoted prices within the request
maxima, one upward rounding of the whole bill, 03 stop and reason
framing and the provider-response signature under the request epoch's
key. The new total must not exceed the tab's deposit, and the tab must
not be past its last service height. The grant is debited only the
increase. The node signs tab-total, saves the sequence, total and
signed bytes, then returns the SignedTotal. An exact retry returns the
saved total. A different response for an acknowledged sequence is
stale-reference.

### 6.5 Tab settlement

Tags 36 to 39 are reviewed as sole Master actions on the human path.
Opening a tab requires an active provider and a positive deposit
before expiry. The review shows the fixed total key digest, the last
funding height expiry−1, the last redemption height expiry+143 and the
first close height expiry+144. A top-up comes from the client by
expiry−1. A redemption comes from the provider by expiry+143 with
`0 < total ≤ deposit` and a tab-total signature under the stored key,
verified before signing. Account and provider rotations do not change
that key. A close is allowed from expiry+144.

`wallet/tab-open`, `wallet/tab-top-up` and `wallet/tab-close` also use
the approved session signer and queue, alone, inside `wallet/actions`
or in an unchanged `wallet/relay-signed` transaction. The preflight
uses the next height on the checked branch. It checks the active
provider for opening, the stored provider for top-up and the stored
client for close. The session budget reserves gross debits, including
new storage deposits, and the sender's fee reserve when self-paid.
Credits and storage returns do not offset the reservation. A missing
tab returns not-found, a provider unavailable for opening returns
unavailable, funding at or after expiry returns expired and closing
before expiry+144 returns busy. Recipient or ownership refusals return
permission-denied. Tag 38 stays on the human path.

### 6.6 Checks and disclosure

`serve/check` resolves the evidence's service anchor on the checked
branch and verifies the quote, receipt and preimages under that block's
provider key, then the receipt's counts, framing, prices and bill. It
completes a job with the Verdict and sends nothing. The disputed token
is not replayed locally.

`serve/check-external` and `serve/paid-check` run the ledger's own tag
53 evidence checks (§5 steps 1–2) for a filing at head+1 on the pinned
branch, before the checker grant counts a request, a fee or a spend.
Only the token replay is left to the checker. Reporter escrow, the
disputed stake and the repeat check belong to the filing, not to a
check. After the host's consent the request must carry
`disclose: true` (else invalid-argument), and the head must be below
the consent's expiry (else expired). Nothing private leaves before
these checks pass:

- wrong-branch for a network other than the active one;
- invalid-argument for an empty prompt or output, a position outside
  the output, prompt length plus the larger of max_tokens and the
  output count above 32768 IDs, a prompt or output ID outside the 01
  vocabulary, a quote that does not match the request's provider,
  epoch, Release, token limits and price maxima, or a causal prefix
  beyond R's context;
- expired if head+1 exceeds the requested Release's §5 deadline
- stale-reference unless the historical predicates hold at S: the
  exact Release R and service anchor S satisfying §1 on the
  selected branch, an active provider at S at the request's epoch with
  its peer, a quote not yet expired at S, the request's tab at S with
  its provider, expiry and a deposit covering the worst bill, and every
  quoted Release on the branch inside the window and protected by S;
- unverified for quote or receipt signatures that do not verify under
  the provider's key at S, and for wrong preimages;
- missing-data for a required historical snapshot or manifest the node
  does not hold (§5: missing history is pending).

A locally conforming receipt may still be checked. Only a checker
replays the token. `serve/check-external` is a local row and debits
only its request. It is admitted under the same grant and caps as the
entry's paid checks, so spent payment caps never block a
disclosure-only check.

## Parameters

| Name | Value | Range | Unit |
|---|---:|---|---|
| min_provider_bond | 100000000000 | fixed | units |
| tab_grace | 144 | fixed | blocks |
| tau_logit | 0 | fixed | raw-Q16.16 |
| tau_cdf | 0 | fixed | raw-UQ2.30 |
| max_dispute_tokens | 32768 | fixed | tokens |
| dispute_window | 16 | fixed | blocks |
| challenge_escrow | 1000000 | fixed | units |
| freeze_blocks | 4032 | fixed | blocks |
| PriceDivisor | 1000000 | fixed | tokens |
| ReporterDivisor | 2 | fixed | divisor |

For policy 2 also pin StableMax=4032 blocks. Local wait defaults
to 2016 and cannot extend filing, redemption or collateral deadlines.

## Open

- Phase 5 must exercise signing, restart, nonpayment, disclosure consent, missed redemption,
  archived anchor verification, repeat disputes, rotations, exit, split and rollback. Empty
  or otherwise unrepresentable outputs cannot be proved by this position-based format.
- Measure the 08 §7 fees, §5 challenge escrow and 03 work charge on the running network.
  Measure false positives and coverage by codec before enabling paid reliance.
  Adjudication is public in v1. The 09 §5 gate applies before each private transport
  version can be used.
