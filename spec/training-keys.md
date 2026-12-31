# Training keys

This local extension also covers payment keys for the standalone dashboard. It changes no network rule, transaction or proof format.

## 1. Dashboard requests · 13 §§1, 2, 5

Apply 13’s closed schemas, manifest, page-only guard, ticket, Origin, cookie, CSRF, live grant and host checks. Refuse bearer, generic CLI, MCP and agents. Require §1.2 identical-body one-use consent for L rows. Browser consent never authorizes Master.

| Dashboard row | Input | Result |
|---|---|---|
| R `wallet/training-machines` | `account:H` | Checked At, author, spendable, pledge, estimated registration fee, suggested limit and end, prerequisites and paged rows (§5) |
| L `wallet/training-request` | `at:At, account:H, items:[Item,16]` | `id:H, expires_ms:N` |
| L `wallet/training-join` | `id:H` | `file:bytes<16384>, fingerprint:H` for the originating session only |
| L `wallet/training-cancel` | `id:H` | Ack for an unused draft or withdrawal of a pending local install |

Require a nonempty ordered list. Each Item has a `kind` and only its variant fields. Use local or join (`label:Label, limit:A, end_ms:N, replace?:H`), import (`file:bytes<16384>`), revoke (`fingerprint:H`) or payments (`label:Label, limit:A, end_ms:N, recipients:[H,64]|null, replace?:H`). Join stands alone. For payments require either null for anyone or a nonempty list of distinct account IDs. Sort that list for the grant. Bind the dashboard principal. Resolve at most one new key for each local purpose in a request. Resolve service locally. Reject extra fields, duplicate targets, stale views, wrong domains and unverified or stopped chains. Accept no paths, commands, policies, Submit, action bytes or secrets.

Confirming saves only an immutable proposal under a random 32-byte ID in the private data root. Bind exact contents, owner, session, root identity, genesis, Net, rules, author, epoch and expiry. The ID only locates it. Claim exclusively and once. Invalidate unused drafts after 15 minutes, session end, revocation or restart, whichever comes first.

## 2. Local custody and joining · 09 §7, 12 §2, 13 §3

Add human-only `wallet join-request --id H`, `wallet approve-request --id H` and `wallet training-access`. No HTTP, MCP, deep links, page-launched processes, piped answers or approval flags. Display fixed commands substituting only lowercase hex. The person independently opens the installed CLI.

Only the originating CLI generates the 64-byte Hybrid seed from OS randomness. Stage outside signer lookup at `sessions/pending/<random>.seed` after local consent and before export or signing. Use pinned private roots, 0700 directories, 0600 files or equivalent ACLs, no links and durable exclusive writes. Never replace, transmit or log seeds. Keep abandoned seeds inert.

Freeze exclusive expiry E at checked height plus whole target block intervals until the selected UTC end. Show time zone and first invalid block. Never slide E on refresh. Suggest seven days or enough through landing if longer. Suggest current pledge plus the estimated self-paid fee for one nonstructural registration with one use, at least one base unit. Check the actual registration costs again before filing. Allow any positive representable limit and end through landing. Check arithmetic.

For every add encode a local NBE v1 request in order — fresh random 32 bytes, genesis, Net, rules hash, origin At, author, epoch, Hybrid public key, label, service principal, action mask, limit, E, requested end, optional prior key fingerprint, local plan digest and exclusive 15-minute signing deadline. Use u16 version 1, fixed 32-byte hashes, u32 network and fork, u64 height, epoch, mask and times, u128 native amounts, a 1,985-byte Hybrid key and bounded 128-byte strings. Require exact decoding. For a local payment append the optional sorted recipient set. Only joins export this record. No credentials or host paths. A file fits the 1,985-byte public key without enabling cameras, a lookup service or peer messaging.

Derive the request digest with BLAKE3 context `nacre/local/training-join/v1` over the entire file. The origin verifies its seed against the public key. Both CLIs recompute the digest independently. Show its first 20 hex digits in five groups on terminals and dashboards. Require direct terminal comparison. Escape untrusted labels. Reject invalid keys, expired or repeated requests, foreign authors, rules, epochs and non-ancestor origins. Sign the full digest as the add’s public memo, disclosing that link at review. This binds the approval without a return file. Keep names and settings off chain.

## 3. Exact review and ordering · 08 §§3–5, 8, 11.3, 11.7, 13 §3, 16 local boundaries

Acquire the foreground TTY or real Windows console and disable echo before any wait. Keep it off through cleanup. Flush type-ahead before prompts while retaining cancellation. Print and flush “Preparing, this takes about 30 seconds. Wait for the password prompt.” before wallet archive inspection. Restore the original mode on all exits. Cancel on interruption, timeout or lost foreground.

After password authentication verify network and account. Only for `needs_passphrase` ask “This wallet has a recovery passphrase. Enter it now. Do not enter recovery words.” On empty input repeat “Passphrase required. Enter it or cancel.” Verify the derived account. Wipe inputs immediately. Fold the separate `confirm_account` question into the final review only here. Keep creation and restore prompts unchanged.

Build in Rust at the published checked parent P on its next opening ledger, including first use. Check primary, rule, epoch, funds, queue and scheduled changes. Refuse unsupported signers. Never change account rules to enroll.

* Sole tag 3 uses Hybrid, no co-key, one native limit, `recipients=Some([])`, empty calls and exactly bits 47/48/49 (985162418487296) under 16’s session pledge profile, otherwise 48/49 (844424930131968) where supported. A training key permits no transfers, claims, sponsorship or delegation. A payments key instead permits only action 0 with the reviewed recipients, a single native limit and no calls or co-key. Require page consent for each send. Training proofs consume no nonce. Sole tag 4 re-resolves account, epoch, ID and full key.
* Read actual ledger entries and `session_key_next_id`, including for first enrollment. Check overflow and the 16 current-epoch slots including expired entries. Choose distinct unused session lanes from 1–15 then 0. For Master prefer idle lane 0 and use its checked next nonce. Check queued senders, sponsors and authority changes under lock. Wait on conflicts. Never infer IDs from list positions.
* Use authenticated Tx version, Master, no sponsor, zero tip, parent rate B as maximum, `valid_until=P.height+1`. Size work U with the ledger’s maximum-proof quote and recheck the finished core. Direct Budget uses author, unused key ID 0, one request, expiry one past validity, fee cap `ceil(B × U / 1,000,000)` and spend cap covering burns and positive deposits including initial auth. Price actual encoded storage. Never net refunds or copy probe constants.
* **One review, separate signatures.** 08 §3.1 forbids multiple adds in one Tx. Simulate sole-action transactions sequentially in a disposable opening ledger on one clear Master lane with consecutive nonces. Reveal initial auth once. Increment predicted IDs only after successful adds. Require all previews to succeed and fit together. Never use `wallet/actions`.

Render decoded terms and the local policy diff. Show full author address, network, branch, service, each fingerprint, powers, recipients, limit, exact end, pledge loss, maximum fees, deposits and returns, total, validity and partial-success risk. Bind mechanical fields internally. Omit lanes, nonces, numeric IDs, work prices and encodings. Ask once to sign and queue that exact list.

Recheck foreground, root, exact head equality, permissions, queue and bindings before every signature and publication. On head movement before release discard the decision, reinspect and redisplay within the same bounded foreground unlock. Require fresh yes if already answered. Never cache passwords, extend the unlock or rewrite signed bytes. Stop on authority or domain changes. Atomically consume the review before signing. Verify signed bytes in order, journal Tx IDs and publish through the locked durable queue. After any possible release stop and reconcile queue, chain and receipts before another attempt.

## 4. Host permissions and activation · 08 §11.1, 12 §§2, 4, 13 §§3–4

Before archive inspection or password entry list every missing operation for the invoking client, principal and domain. Distinguish missing handlers, grants and host refusals. Preserve stable codes. Example — “CLI operator on network 1, fork 0 lacks chain/block and chain/tx. Run nacre wallet training-access here, then reopen the dashboard.”

| Subject | Grant |
|---|---|
| Dashboard | §1 rows, `node/status`, `wallet/accounts`, `wallet/session-status`, `work/training-status`. Payment setup includes `wallet/send`. Existing Security details also need `wallet/balance`, `wallet/session-keys`, `jobs/read`. Resume or pause uses separately confirmed `work/training-control`. |
| Wallet CLI | `node/status`, `chain/block`, `chain/tx` for live inspection and reconciliation. Use pinned ledger prices, counters and receipts. CLI `wallet/storage-price` and `wallet/session-status` are needed only for separate calls. `wallet/session-key-add` and `wallet/session-key-revoke` stay local H paths. Handle grants cannot authorize them. |
| Standalone service CLI | `node/principal`, `node/sync`, `chain/head`, `chain/trials`, `exam/inventory`, `compute/budget`, `model/info`, `model/export`, `jobs/status`, `jobs/read`, `work/edit-activity`, `work/edit-capacity`, `work/build`, `work/check-local`, `work/commit-prepare`, `work/commit`, `work/reveal`, `work/release-status`, `work/results`. |

`training-access` works without a dashboard ticket. Show the precise diff, approved service, author and resource ceilings. After one host confirmation merge only reviewed rows in `grants.json`, pin `cli.json` and `dashboard.json` selectors and reattach. Keep separate service configuration for distinct CLI subjects. Never widen MCP, hosted consent, agent standing, model, payout or source rights. A joining host must preauthorize conditional installation within these limits or confirm it locally in `join-request`.

The originating CLI stages this plan from the approved service settings. Show the caps locally and respect tighter limits.

* For training only, `training/policy.json` v1 binds service principal, network, fork and author to distinct work and filing IDs, requests, fees, device time, positive opening reserve within it and expiry through landing. Pin reviewed methods and provision. Disable unapproved objectives and rebase explicitly.
* `sessions/policy.json` v1 binds that principal, domain, account and actual ID to a separate grant, requests, cumulative fees and pledge spend, no other assets and expiry at or before E. New ceilings require fresh accounting IDs. Preserve existing counters and unrelated rows.

New session ceilings allow two requests per block of the reviewed term and separate cumulative fee and spend caps of the daily limit times the number of 144-block windows, rounded up. Clamp each cap to its representable maximum. New service grants allow weight space and gradient methods, teacher provision and no additional objectives or rebase. Device time covers the requested block intervals, including one target block interval reserved per opening. Review the exact ceilings locally. Preserve existing independent service restrictions.

At startup and each published head reconcile each member separately. Require an outstanding local plan, successful checked receipt, matching add, memo, author, epoch, full public key and all terms. Tag 3 carries no chosen ID. Obtain the actual ID from the applied transition. Never reuse an ID or rebind a published seed. Reject ambiguity. Publish the seed once at `sessions/key-<account>-<id>.seed` without replacement.

Under lock, verify unchanged policy files, journal intent, stage and sync writes, reopen newly created directories, register the applicable grants and publish the active binding last. Recover interrupted installs idempotently or stay disabled. Exclude managed seeds from legacy newest-key search. Require the exact service, principal, grants, domain, author, epoch, ID and key on every use. Check funds, ring, holds, deadlines through landing and remaining budgets. Charge applicable counters once per attempt. No fallback.

## 5. Status and changes · 13 §§2, 5

Retain `node/principal.work_account` for work budgets. Label it **Local job ID — never send money here** only in diagnostics. Never format the job ID as an address. Return `training_account:H|null` for the invoking principal when its checked grant identifies an author, otherwise null. **Training account** is the ledger author in `training/policy.json` for filing and funding.

Return owner-scoped rows with label if known, locality, BLAKE3 fingerprint of the encoded public key, powers, limit, used and remaining at next inclusion, exclusive expiry and estimate, state, pending Tx and blocker. Compute usage from the checked 144-block ring including session pledges and self-paid fees once at registration. Show pending exposure, local headroom and combined limits separately. Remote service health stays unknown.

The paged read accepts optional `limit:U` and `cursor:Text`. Use the following closed result records. All amounts are native base units. UTC times are Unix milliseconds. The machine fingerprint identifies the key. The join result fingerprint identifies the entire comparison record.

```text
{at:At,author:H,spendable:A,pledge:A,registration_fee:A,suggested_limit:A,suggested_end_ms:N,minimum_end_ms:N,prerequisites:[Label,64],combined_limit:A,pending_exposure:A,items:[Machine,100],next_cursor:Text|null}
Machine = {label:Label|null,local:B,fingerprint:H,kind:Label,actions:N,recipients:[H,64]|null,limit:A,used:A,remaining:A,local_remaining:A|null,expiry:N,end_ms:N,state:Label,tx:H|null,blocker:Text|null,id:H|null,comparison:H|null}
```

Refresh on each head. Show waiting, queued, active, limit-reached, expiring, expired, revoking, revoked, displaced or incomplete. Suspend immediately on missing authority, epoch change or rollback. Recheck before resuming. Training never enables payments. A payment installation grants only its dashboard principal access via the local browser. First-time wallet inspection needs no approved session selector.

Offer **Renew** before a new trial would outlive the key. Prefill terms, generate a fresh seed on its machine and drain pending obligations through landing before reviewing revoke then add. Show possible interruption or combined exposure if only one succeeds. **Revoke** works from the wallet without the other machine. Stop local signing immediately on withdrawal. Show remote revocation pending until tag 4 takes effect, then refuse all use. Warn about lost landings without delaying revocation.
