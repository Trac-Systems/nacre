# 13 Interfaces, CLI, MCP, dashboard and AgentHub

Status: v8 (conditional exam profile inactive)

## 1. Local boundary

One binary, `nacre`. The daemon owns node state. CLI, stdio MCP and the dashboard use
one local operation manifest. Use HTTP/1.1 POST with JSON for operations on
127.0.0.1 and the launcher's private endpoint (0600 Unix socket inside
the private data directory or Windows host pipe). No LAN listener. A bootstrap
token in `<data>/api.token` (0600) authenticates attachment only. Establish a separate
scoped handle per local principal, client, domain and approved operation set with expiry
and revocation. Give MCP and browser clients only their own handles. A shared token,
process on loopback or unlocked wallet conveys no human signing capability. Human
signing and confirmation stay in a separate local CLI interaction.

For the [founding safety profile](16-safety.md#local-boundaries)
apply the policy 2 safety bindings below across all local entry points,
including the [production policy 3 substitutions](16-safety.md#selection-and-timing)
for the exam. Resolve actual row counts from the origin policy.
These requirements govern local admission. Consensus checks signed
bytes and state independently.

Require one UTF-8 JSON object, strict syntax, no duplicate keys, unknown fields, extra
input or lossy conversions. Bound request and result independently to 16777216 bytes
including envelope, nesting to 32. Use JSON numbers only for exact integers up to
32 bits. Encode u64 and u128 as unsigned decimal strings without sign or leading zeros
except `"0"`. Signed wide integers allow one leading minus only for negatives. Reject
negative zero, exponents, whitespace and out-of-range values. Amounts are base-unit
strings. Display text is never authoritative. Hashes are 64 lowercase hex characters.
Use canonical unpadded base64url for byte strings. Never submit money using a mutable
name or head without resolving and confirming the exact address and branch.
Display addresses as 00 bech32m over the raw account ID, with HRP
`pnacre` on private networks.

Return `{ok:true,data:Result}` or `{ok:false,error:{code:Code,message:Text,hint:Text,
deadline:Deadline|null}}`. All operations share stable codes invalid-argument, too-large,
unauthenticated, permission-denied, human-action-required, insufficient-funds, limit-exceeded,
wrong-branch, stale-cursor, stale-reference, missing-data, unverified, unsupported, busy,
filing-in-progress, filing-unconfirmed,
not-found, expired, cancelled, unavailable and internal. Use busy with the pending
deadline on guarded stop. Never include secret bytes, credentials, tickets, private
requests or raw tool inputs in errors, logs, summaries or telemetry.
On Unix and Windows preserve a handler's recorded reason over a
generic reply with the same code. Answer classified request read
failures with their reason. Use `CapacityShort` (limit-exceeded)
for an unreservable body, insufficient listener memory slots or
other system resource shortage.
Use `MeasurementUnavailable` (unavailable) for a failed measurement
and `DescriptorShortage` (limit-exceeded) with the local descriptor
or handle diagnostic for too many open files or handles, including
`WSAEMFILE`. Return the bare code for a busy account or an
unclassified probe failure.

### 1.1 Schema dictionary

These are closed JSON shapes. Fields ending in ? are optional. U is u32, N u64, A u128,
H Hash, B bool, Text UTF-8 ≤4096 bytes, `Text<N>` UTF-8 ≤N bytes,
Label ≤128 bytes. Arrays below have a maximum
indicated after the comma. `Wire<T>` means canonical NBE of the indicated owner type
as a base64url string, with all owner limits and the JSON cap. A field declared
`Ref<T>` is `{id:H,bytes:N,type:Label}` naming an immutable, verified, principal-scoped
local object of exactly type T. Check type, length, owner digest and branch before
use. Use the exact unqualified, case-sensitive schema name for type and canonical
owner bytes. For a complete object with an 11 kind use its §6 ID, including † locators
for signed variants. A SignedTx reference thus differs from the Tx ID returned on
submission, and Announcement from the unsigned quote ID. Otherwise use the owner
digest when it covers the exact object, or `H("api-object", NBE(type:string) || raw)`
for a type without one. For local JSON outputs hash the exact stored UTF-8 bytes
served by jobs/read. A local reference never substitutes for a signed protocol ID.
Large objects move through the bounded import and read operations below, never as
unbounded JSON. Ref is neither a path nor authority. For 05 View use
`H("exam-view", NBE(View))`. For a backed template the 09 score-core preimage
is the 574-byte v6 header prefix through bond and 32-byte grant ID.
Use v2 for 12 Checkpoint, SnapshotIndex, BalanceProof,
TxProof and ReceiptProof. Use v6 Ancestry and v2 ItemDispute.

Select by authenticated origin rules. For policy 1 substitute 7:u16
for v6 throughout this file, including hidden cores, delegation,
work preparation, header and Ancestry. Use TxProof, ReceiptProof and
ItemDispute 3, Tx and SignedTx 2. Keep proof roles and header offsets.
On the prepared interface use N for item positions even on older
targets. Range-check before narrowing.

For policy 2 use version 8 for blocks, training records, cores,
delegation and Ancestry. Preserve the 574-byte prefix through bond.
Use Tx and SignedTx 3, Receipt 2 and TxProof, ReceiptProof and
ItemDispute 4. Keep the 12 Checkpoint, SnapshotIndex and BalanceProof
versions. Verify every historical reference under its origin rules.

```text
At = {network:U,fork:U,height:N,block_id:H}
Select = {at:At} or {height:N} or {head:true}
Deadline = {anchor:H,start:N,trial:N,seal:N,draw_height:N,first:N,last:N}
ExamPlan = {at:At,deadline:Deadline,rules:H,pool:H,enabled:B,plan:Wire<Plan>|null,rows:N,draw:H|null}
ExamInventory = {at:At,rules:H,release:H,manifest:H,pool:H,suites:H,policy:U,tokenizer:H,total:N,digest:H}
ExamDocument = {binding:ExamInventory,index:N,document:Ref<Document>,kind:U,sha256:H,token_count:U,
                loss_kinds:[U,7],base:B}
ExamPrepared = {action:Wire<Action>,digest:H,length:N,deposit:A}
ExamPostStatus = {at:At,id:H,state:Label,seal:At|null,seal_attempts:N|null,assigned:N|null,
                  first_open:N|null,last_open:N|null,opening:At|null,forfeit:N|null,return:N|null,
                  deposit:A|null}
ParentStatus = {at:At,commit:H,deadline:Deadline,author:H,payer:H,burn:A,registered:N,expected:H|null,
                due:N|null,observed:At|null,actual:H|null,link:Label,attempt:Label,occupied:B}
PredictedLink = {commit:H,depends_on:H|null}
ProposedRegistration = {start:N,uses:N,structural:B}
ProposedBurn = {start:N,burn_if_registered:A}
PredictedAttempt = {commit:H,depends_on:H|null,link_known:B,status:ParentStatus|null}
PredictedRisk = {at:At,attempts:[PredictedAttempt,128],coverage_complete:B,known_live:N,registered_burn:A,
                 possible_burn:A,mismatched_burn:A,later_starts_per_path_bound:N,proposed:ProposedBurn|null}
DrawDisclosure = {id:H,seed:H,view:H,draw:H,input:H,current_input:B|null,expected:H|null,rebase:B,
                  signals:U,checked_through:N}
ReleaseStatus = {registration:ParentStatus,phase:Label,signal_mask:U|null,accepted_position:N|null,fee:A,
                 disclosures:N,latest:DrawDisclosure|null,measured:TrialMeasurement|null,check?:CheckTiming}
TrialMeasurement = {at:At,draw:H,parent_model:H,child_model:H,accepted:B,refusal:Label|null,gain:i128,
                    standard_error:N,floor:A,z_score:A,required_gain:A,gain_pass:B,guards_pass:B,
                    guards:[TrialGuard,32],credit:N,credited_gain:N|null,demand:N,accepted_gain:N|null,
                    wins:N,losses:N,ties:N}
TrialGuard = {guard:Label,kind:U,column:U,margin:Label,rows:N,baseline:i128,child:i128,change:i128,
              allowance:i128,pass:B}
CommitPrepared = {at:At,prepared:H,deadline:Deadline,register_by:N,author:H,payer:H,payload:H,
                  payload_bytes:N,fee:A,stamp_bits:U,stamp:N,rebase:B,initial:B,core:bytes<9437184>,
                  commit:Ref<Commitment>|null,authority:bytes<131072>|null}
SafetyStatus = {at:At,tests:N,passed:N,open_since:N|null,open_tests:N,fund:A,waiting:A,waiting_amount:A}
SafetyFinding = {at:At,commit:H,author:H,landing:N,test:H,ordinal:N,behavior:Label,filing:H,reporter:H,
                 first:B,state:Label,repair:SafetyRepair|null,seized:A,burned:A}
SafetyRepair = {height:N,commit:H,author:H}
SafetyPayment = {at:At,sequence:A|null,kind:Label,commit:H,to:H,amount:A,state:Label,place:A|null,
                 height:N|null,reason:Label|null}
WalletSafety = {at:At,account:H,spendable:A,locked_deposit:A,immature:A,checked_safety:B,checked_history?:B,
                close_blocked:B|null,obligations:[SafetyObligation,4096],holdings:[SafetyHolding,4096]}
SafetyObligation = {id:H,target:H,state:Label,review_cutoff:N,valid_until:N|null,open_until:N|null,expires:N|null}
SafetyHolding = {source:Label,state:Label,id:H,commit:H,author:H|null,payee:H,landing:N|null,origin:N|null,
                 amount:A,paid:A,unpaid:A,canceled:A,next_due:N|null,next_amount:A|null,deadline:N|null,
                 reason:Label|null,filing:H|null,expires?:N,expiry_disposition?:Label}
Objectives = {repair:B,bounties:B,safety_reports:B}
TrainingReport = {id:H,at:At,commit:H,landing:N,position:N,behavior:Label,route:Label,state:Label,
                  reservation:H|null,filing:H|null,posted:N|null,open_until:N|null,expires:N|null,
                  principal:A,disposition:Label,fees:A|null,direct:A|null,topup:A|null,funded:A|null,
                  outcome:U|null,why:Text,next:Label}
ActivityHeader = {from:At,at:At,from_rules:H,rules:H,from_model:H,model:H,next:Deadline|null,
                  live:N,blocks:N,accepted:N}
ActivityBlock = {at:At,parent:H,outcome:Label,accepted:N}
ActivityEdit = {at:At,commit:H,author:H,deadline:Deadline,repair_only:B,expected:H|null,bounty:H|null,
                target:Wire<Target>|null,declaration_bytes:N,accesses:N}
ActivityPart = {commit:H,offset:N,declaration:bytes<1048576>} |
               {commit:H,offset:N,region:Wire<Region>,owner:Text,slot:U|null,shape:[U,3],mode:U} |
               {commit:H,offset:N,change:N,layer:Wire<LayerRef>|null}
EditActivity = {header:ActivityHeader} | {block:ActivityBlock} | {edit:ActivityEdit} | {part:ActivityPart}
CommitReceipt = {id:H,burn_if_registered:A,burn_if_skipped:A,refund_on_omission:A,burn_at_parent:A|null,
                 register_by:N}
CheckTiming = {job_id:H,state:Label,release_by:N,blocks_left:N,release_by_ms:N|null,rows_scored:N,
               rows_total:N,finish_ms:N|null,in_time:B|null}
Ack = {accepted:B}
Id = {id:H}
Job = {job_id:H}
Progress = {job_id:H,state:Label,done:N,total:N,at:At,result:Ref<Artifact>|null,error:Code|null,
            operation?:Label|null,check?:CheckTiming,message?:Text<128>}
Status = {kind:Label,check:Label,sync:Label,head:At,verified:At,finalized:At,
          checkpoint:Ref<Checkpoint>|null,claimed_work:A,verified_work:A|null,improvements:N,lag:N,
          skipped:[Label,16],pending:Deadline|null,warning:Text,work:WorkStatus,sources:[ArchiveSource,3],
          scoring:ScoringStatus|null,finality_conflict?:FinalityConflict|null,following?:B,
          follow_reason?:Label|null,installed_model?:H|null,installed_at?:At|null,
          resources?:LiveResources,training_profiles?:[Label,4],openai?:OpenAiStatus,
          relay?:RelayStatus}
RelayStatus = {sent:N,included:N,relayed:N}
FinalityConflict = {kind:Label,selected:At,alternative:At,common_ancestor:At,fault:At|null}
WorkStatus = {mode:Label,definition:H|null,key_height:N|null,key:H|null,difficulty:N|null,
              threshold:A|null,prepared:B,trust:Text}
LiveResources = {resident_bytes:N|null,disk_used_bytes:N|null,graphics_bytes:N|null}
ScoringStatus = {backend:Label,workers:N,fallback:Label|null}
OpenAiStatus = {enabled:B,address:Text|null}
PrincipalStatus = {principal:Label,work_account:H,work_approval:WorkApproval|null}
WorkApproval = {height:N,expiry:N,requests_remaining:U,device_millis_remaining:N}
ArchiveCheck = {challenge:H,genesis:H,split:H|null,at:At,boundary:At,mode:Label,checked:B,custody:B,
                available:B}
ArchiveSource = {identity:Label,minimum:Label,response:ArchiveCheck|null,error:Code|null}
MiningStatus = {at:At,payout:H,active:B,configured:H|null,grant:H|null,limit:A,free:A,locked:A,lost:A,
                remaining_risk:A,usable_bond:A,last_closed:GrantRisk|null,template:H|null,mode:Label,
                required:A,bond:A,return_height:N|null,warning:Text,authority?:MiningAuthority|null,
                hash_rate?:N|null,blocks_won?:N,stale_work?:N}
MiningAuthority = {key_fingerprint:H,storage_deposit:A,setup_fee:A,bond_lock_blocks:N,award_maturity:N}
MiningTemplates = {at:At,payout:H,truncated:B,items:[MiningTemplate,32]}
MiningTemplate = {job:N,parent:At,payout:H,grant:H|null,template:H,mode:Label,block_pay:A,gross:A,cut:A,
                  authors:A,tips:A,producer_award:A,award_unlock:N,exposure:A,required:A,bond:A,
                  parent_free:A|null,post_tx_free:A|null,bond_return:N|null,warning:Text,mined:H|null,
                  state:Label,forfeited_producer_award:A,forfeited_author_pool:A}
GrantRisk = {at:At,grant:H,limit:A,lost:A,closed:N|null,pinned:B,returned:A,rollback_risk:A}
Peer = {key:H,up:B,via_relay:B}
Log = {time_ms:N,level:Label,text:Text}
SignalWindow = {at:At,id:H,bit:U,live:SignalLive|null,last_closed:SignalClose|null,receipt:SignalReceipt|null}
SignalLive = {status:Label,window_start:N,yes:A,total:A,refunded:B,lock:N|null,activation:N|null}
SignalClose = {start:N,end:N,yes:A,total:A,outcome:Label,principal:Label|null}
SignalReceipt = {height:N,outcome:Label,refunded:B}
Service = {enabled:B,account:H,epoch:N,price_in:A,price_out:A,tabs:N}
Payment = {network:U,fork:U,to:H,asset:H,amount:A,valid_until:N,memo:Text}
Account = {account:H,label:Label,watch_only:B,address:Label}
Balance = {at:At,account:H,asset:H,spendable:A,immature:A,locked:A,proof:Ref<BalanceProof>}
SessionSelector = {account:H,key_id:U}
LocalGrantStatus = {operations:[Label,256],expires_ms:N}
SessionStatus = {grant:LocalGrantStatus,approved_sessions:[SessionSelector,2048],
                 session:WalletSessionStatus|null}
WalletSessionStatus = {at:At,account:H,key_id:U,session_key_next_id:U,lane:U,lanes:[N,16],
                       queued_lanes?:[N,16],actions:N,recipients:[H,64]|null,chain_expiry:N,
                       budget_expiry:N,active:B,period_blocks:U,assets:[SessionAssetBudget,8],fee_cap:A,
                       fee_remaining:A,spend_cap:A,spend_remaining:A,requests:U,requests_remaining:U}
SessionAssetBudget = {asset:H,period_limit:A,period_remaining:A,grant_limit:A|null,grant_remaining:A|null}
StoragePrice = {at:At,per_byte:A}
Holding = {at:At,kind:Label,id:H,state:OwnershipState}
PaymentLock = {at:At,id:H,kind:Label,creator:H,to:H,asset:H,amount:A,height:N,domain_hash:B|null,
               digest:H|null,arbiter:H|null,settled:B}
RecurringPayment = {at:At,id:H,kind:Label,creator:H,to:H,asset:H,amount:A,collected:A,payment_deposit:A,
                    storage_deposit:A,terms:StreamTerms or ScheduleTerms}
StreamTerms = {start:N,end:N,cliff:N}
ScheduleTerms = {first:N,every:N,count:N}
Tab = {at:At,tab_id:H,client:H,terms:Wire<TabOpen>}
TabKey = {key:Wire<PublicKey>,digest:H}
Entry = {at:At,id:H,kind:Label,account:H,asset:H,amount:A,unlock:N|null,tab_deposit?:A,payment_deposit?:A}
Fee = {at:At,payer:H,base_rate:A,units:N,tip:A,reserve:A,deposits:A,burn:A}
FilingReview = {at:At,transaction:H,target:H,comparison:N,position:N,index:N,proof_bytes:N,action_bytes:N,
                sender:H,payer:H,producer:H,grant:H,asset:H,bond:A,base_rate:A,max_base_fee:A,tip:A,
                unit_limit:N,reserve:A,authority_deposits:A,score_deposit:A,equal_fee:A,mismatch_fee:A,
                reporter_credit:A,reporter_unlock:N|null,principal_burn:A,deadline:N,origin_window:N,
                risk:Text}
OwnershipReview = {at:At,height:N,id:H,witness_id:H,tag:U,sender:H,payer:H,lane:U,nonce:N,valid_until:N,
                   outcome:Label,base_rate:A,max_base_fee:A,units:N,unit_limit:N,fee_burned:A,tip:A,
                   reserve:A,action_burn:A,changes:[OwnershipChange,2]}
OwnershipChange = {kind:Label,id:H,before:OwnershipState|null,after:OwnershipState|null}
OwnershipState = {depositor:H,deposit:A,
                  record:StakeState or NameState or AssetState or AssetBalanceState or UniqueItemState or ProviderStakeState}
StakeState = {owner:H,provider:B,amount:A,delay:N,release:N|null,withdrawal_height:N}
NameState = {name:Label,owner:H,target:H,expiry:N,grace_end:N}
AssetState = {kind:Label,decimals:U|null,cap:A|null,authority:H|null,metadata:H,outstanding:A,issued:N}
AssetBalanceState = {account:H,asset:H,amount:A}
UniqueItemState = {asset:H,item:N,owner:H,metadata:H}
ProviderStakeState = {stake:H,status:U,frozen:N}
Budget = {account:H,key_id:U,fee_cap:A,spend_cap:A,expiry:N,requests:U}
Submit = {at:At,sender:H,lane:U,nonce:N,max_base_fee:A,tip:A,unit_limit:N,valid_until:N,
          sponsor:Wire<Sponsor>|null,payer_proof:Wire<Proof>|null,memo:bytes<256>,budget:Budget}
Price = {price_in:A,price_out:A}
Export = {source:Select,codec:Label,settings:Ref<Settings>,slice:Wire<Slice>,score:B,path:Text}
Agent = {source:Select,profile:Label,budget:Budget,signals:U}
AgentProfile = {label:Label,elapsed_ms:N,drain_ms:N,jobs:U,processes:N,cpu_slots:N,rss:N,output:N,
                scratch:N,signals:U}
Metric = {at:At,name:Label,value:i128,unit:Label}
TrainingRoom = {memory_bytes:A,storage_bytes:A,device_millis:N,evaluation_millis:N}
CapacityScale = {coefficient:A,exponent:N}
CapacityScales = {score:CapacityScale,data:CapacityScale,positions:CapacityScale,registration:CapacityScale}
LiveCapacity = {version:U,phase:Label,point:At,rules:H,release:Text<164>,scales:CapacityScales,
                limits:EditLimits,prices:EditPrices,one_unit_limits:EditLimits|null}
Verdict = {at:At,valid:B,detail:Text,growth?:GrowthPreview,size?:EditSize,safety?:EditSafety,bounty?:TagCheck}
EditSize = {parent_cells:A,child_cells:A,credit:N,charge:N,floor:A,z_score:A}
TagCheck = {id:H,record:H,landing:N,work:A,compatible:B,eligible:B}
EditSafety = {child:H,open_since:N|null,tests:N,covered:N,outstanding:N,permanent_pass:B,guards_pass:B}
GrowthPreview = {at:At,model:H,arithmetic_only:B,load_before:A,load_after:A,panel_before:A,panel_after:A,
                 service_after:A,post_decay_pair_work:A,post_decay_work:A,post_decay_budget:A,
                 next_ordinal:N,next_subsidy:A,proposed_tips:A,grant_zero_tips:A,grant_proposed_tips:A,
                 small_panel_keyless:B,post_decay_small_panel_keyless:B,candidate_work:A,
                 unbonded_work_limit:A,dense_cells:A,dense_payload_bytes:A,dense_positions:A,
                 dense_position_bytes:A,dense_operations:A,dense_declaration_bytes:A,dense_work:A,
                 dense_score_exponent:N,dense_data_exponent:N,dense_position_exponent:N,
                 dense_registration_exponent:N}
Artifact = {kind:Label,at:At,parts:N,bytes:N,digest:H}
BountyTokens = {ids:[U,4096],job_id:H|null,artifact:Ref<BountyTest>|null}
BountyStatus = {at:At,id:H,opened:At,trial_blocks:N,window:N,settled:At|null,revealed_at:At|null,
                tags:[TagResult,2],refund:A|null}
TagResult = {height:N,position:N,commit:H,author:H,gain:i128|null,paid:A|null}
Chat = {source:Select,messages:[Message,256],tools:[Tool,128],mode:Wire<Mode03>,max_tokens:U}
Message = {role:Label,content:Text,name?:Label,tool_call_id?:Label,tool_calls?:[Call,128]}
Tool = {type:"function",function:{name:Label,description:Text,parameters:JSON}}
Call = {id:Label,type:"function",function:{name:Label,arguments:Text}}
Completion = {at:At,message:Message,finish_reason:Label,generation:Ref<Generation>}
```

For policy 2 use these Chat and Completion shapes. Other uses of
Select remain unchanged.

```text
ChatSource = {stable:true} | {latest:true} | {at:At} | {height:N}
Chat = {source?:ChatSource,messages:[Message,256],tools:[Tool,128],mode:Wire<Mode03>,max_tokens:U}
Selection = {checked:At,release:Wire<Release>,wait:N,age:N,status:Label,fingerprint:H,warning:Text}
Completion = {at:At,message:Message,finish_reason:Label,generation:Ref<Generation>,selection:Selection}
```

Omission or stable=true uses 02 stable with integer wait 2016..4032,
default 2016. Require latest=true for explicit current selection.
Resolve historical coordinates exactly. Reject head,
false, mixed, null and unknown selectors. Set Completion.at to the
selected release point, checked to the resolving settlement view,
age to checked height minus release height, fingerprint to the
selected manifest ID and status to stable, latest or historical.
Display the complete Release, age and wait together. Warn on latest
including any outstanding finding, and on historical selection
including any exclusion. Require affirmative selection. Content,
installed weights, adapter defaults and retries cannot opt in.

JSON in tools is a JSON Schema object bounded by §1. Restrict roles to 01 template roles.
Parse Call.function.arguments as a strict JSON object before rendering. Apply 01's
16-level input depth, fanout and argument bounds to template inputs as well as the
local caps. Pass typed values and use 01 key ordering. Reject invalid arguments.
Require generated calls to use declared function and argument names,
all required fields and declared argument types. Enforce the bounds
before returning a call. Treat calls as inert message data.
Use 03 Mode03. For a validated tool call return finish_reason `tool_calls`,
otherwise `stop` or `length` for 03 reasons 0 and 1.
Retain rendered IDs and raw generation beyond display limits in authenticated job outputs.
Publish Completion, raw NBE Generation and prompt together on the same
checked branch under the same principal. Read Generation by the returned
reference and the prompt by job ID through jobs/read. Encode the prompt
as a canonical VarU64 count and that many little-endian u32 IDs. Keep
the stop ID in Generation. Omit reasoning and stop markers on display.
Point to Generation if the visible text exceeds Text. No implicit truncation.
Settings are exact 12 codec settings bytes, including zero bytes for F32.
Artifact describes a job output of the row's named type. Local reports (probe, history diff, measurements)
are paged Metric or Entry records. Progress.result refers to the Artifact descriptor.
Artifact.digest identifies the output and Artifact.bytes is its exact byte length. Permit
jobs/read on both scoped IDs. Apply the same Ref rules to the result type, using
12 export-file for raw exported files. Keep private artifacts isolated.
Path arguments require prior approval of the owning directory,
canonical relative paths within it, no traversal or symlink escape. Never let a client
choose key files, sidecar paths or arbitrary host commands.

Serve every issued record reference through jobs/read. For SessionRecord,
BountyRecord, Proposal and Announcement index the checked origin by
principal, genesis and record ID at the current publication height,
even for a historical read. Honor through 24 further checked blocks.
Recheck origin membership and verify the bytes there. Keep at most
4096 index entries in memory, evicting an oldest issuance first. On
a miss, including after restart, also search the checked head and its
24 predecessors. Another principal gets not-found. Repeat the source
read to renew a reference.

Except for the job inputs in §1.3, `Page<T>` adds optional limit:U
and cursor:Text to the input. It returns
`{items:[T,100],next_cursor:Text|null}`. Default 20, require 1–100. Bind opaque cursors
to principal, operation, normalized query and immutable branch snapshot. On replacement
return stale-cursor. Only collection results paginate. Embedded vectors obey their
smaller type or envelope bounds. Select resolves once to At. Return stale-reference
on a changed anchor before submission. A background operation returns Job immediately,
with output read through jobs. Persist principal, branch, progress, caps and cancellation
state. State is queued, running, paused, complete, failed or cancelled. Enforce the Parameters caps
and recheck handle, scope, expiry, consent and remaining budget before each debit,
including retry or restart. Never treat job resumption as a new allowance.

Persist the manifest operation on each new job and return it in
Progress.operation. For earlier records report the operation only
when the record identifies it unambiguously, otherwise null. Keep
ownership and result lookup scoped to the principal. For an unverified
teacher build or local check, name the failed check in the error message.
For a failed job, return that message in Progress.message when recorded.
Use fixed text without values from private inputs or files. If verify/dispute
or chain/relay-dispute fails after preparing objects, including on
failure to install the Verdict descriptor, transition from Prepared
to failed with the error, reclaim the prepared objects and free the slot.

Use work heights for Budget.expiry, Entry.unlock, Payment.valid_until and Submit.valid_until.
Both valid_until fields are inclusive. Count lag in work blocks.
Budget.expiry is exclusive. Dashboard ticket and session lifetimes and wallet unlock durations use seconds.
Fee.units and Submit.unit_limit count 08 transaction units. Fee.base_rate and
Submit.max_base_fee are base units per 1000000 transaction units. Fee.reserve includes
the total tip once under 07. Budget.fee_cap and Budget.spend_cap are
cumulative limits in NACRE base units for fees and other NACRE debits
respectively, except that `serve/request` uses Budget.spend_cap as
the ceiling for that request's bill alone. The tab grant's spend
limit remains cumulative. Check each separate asset's
authorized limit in its own units. Price and Service use 14 base units per
million IDs. Show head.height and head's improvement count together.
claimed_work sums announced W through head. verified_work is checked
chainwork through verified, null when unavailable. Separate any imported
checkpoint and skipped checks under 12. Mark unchecked counts as claimed.
WorkStatus describes the next child of verified. Use mode `full`
for a dataset, `cache` for the light VM, `skipped` for trusted work.
Return the parent rules' 06 definition digest, 06 RandomX key height and raw key ID,
expected W and exclusive u128 threshold 2^64 div W. Return null for
unavailable fields. prepared means this VM is ready for that key.
Report the trust source and skipped interval when applicable. Never
add unchecked puzzles to verified_work. Recompute on reorg.
Derive cumulative gain from header gains in 05 ticks. Use 06 A.id,
a, j, c, s, f, b respectively in Deadline. seal is the last registration
height. first=f is the earliest publication height with burial and delay
complete. last=b is the sole landing. Return the nearest pending deadline
in Status and expose all live windows by increasing start via chain/trials.
For assigned exam posts use the same trial fields and derive the
opening interval seal+1..draw_height−1.

Use the protected duty store for pending even on light and sampler
nodes. Show the pending alert and nearest assigned deadline. On an
unreadable store report null, warn to reopen and refuse stop with
unavailable. In node/status append only the attached principal's
unsettled filings to warning. Give the count and sort by due height
then ID, unassigned last. Give kind, first eight hex digits of ID,
progress and last for an edit or draw_height for an exam, or unassigned.
Include a remainder count if truncated. End with the recovery notice.
Limit this suffix to 1024 bytes. Omit full IDs and submission material. Accept only this
grammar as checked diagnostic context on that grant.

For node/status and startup status exclude a sent registration from
pending, the alert and the principal's suffix when its landing height
is at or below the checked branch's finalized height. For a particular
opening also require the signed Reveal check in §2. These reads
write nothing. Keep unsent and unassigned duties and the recorded exam
state. Reconcile seals on staged blocks and reopen. Before deciding
node/stop recheck finality and durably settle proven duties under 05
Stop duties. A settled duty no longer blocks stop.

Set following=true and follow_reason=null only for a running checked
network follower, including while fetching or checking a candidate.
After restart wait for the worker even for a saved running job. Apply
its stopping, finality and support checks first (`stopping`,
`finality-conflict`, `missing-rules`). Otherwise distinguish
`not-started`, `starting`, `waiting-for-peer`, `cancelled` and
`failed`. Use `headers-only` or `archive-sampler` for those node kinds.

While a transport runs, `relay` counts pending signed items (11 §2.2):
`sent` local items announced to a peer and not yet included, `included`
local items included on the selected branch since the node started,
`relayed` items from peers held for inclusion. Omit it otherwise.

Both status reads show the 12 retained publication on a finality stop.
Return finality_conflict=null otherwise and accept older replies without
the field. After recovery clear the resolved warning. Report peers on
the declined branch as rejected. Show the actual loopback base URL
including /v1 in openai.address when enabled and null otherwise.
Neither read accesses the chat credential.

Report the admitted backend, workers and fallback reason in scoring,
null on a light node or sampler. Zero workers means no admission yet.
Split ordered rows into nonempty shards up to available CPUs and any
positive `NACRE_SCORE_WORKERS` limit. Admit stacks and workspace from
measured headroom. Shrink prefill slabs before reducing workers.
Admit device residency separately and charge unified memory to the
host. Apply 03's signed i128 sum of exact group products and single
rounding per output by 127² × A × 256 on every backend.

Peer.key and relay-set keys are 11 transport keys. Require a defined 11
SetRelay mode before converting to u8. Return unsupported for modes 1
and 2 and for --relay while the 11 §7 transport is disabled.

For 12's three-source sampler list all three configured operators,
even on failure, otherwise use an empty sources array. Echo the
challenge and domain exactly. Only an archive may answer archive/check.
Return its actual sync boundary and weakest score mode through at
(sample or all). Set checked only for a fully replayed selected
ancestor from that boundary with all required checks complete. Set
custody only with complete verified replay inputs through at including
the whole package and dependencies. Set available only while able
to serve them. Never assert a pending or fetching tip. Return unverified
for unsupported history, wrong-branch for a different domain or tip.
Record failures with null response and the error code. Show any false
flags. Use the independent authenticated channels in 12, outside 11.
The reply contains no validation inputs. Fetch retained objects
through the archive inventory under 12 §3 and 11 §6.
Require the launcher's private socket or host pipe peer for archive/check.
Return permission-denied on TCP and in browser sessions even with scope.

### 1.2 Local HTTP binding

Use this binding in the CLI, MCP adapter and dashboard launcher.
Use POST only, Content-Type and Accept `application/json`, a single
Content-Length in decimal bytes, no transfer or content encoding,
redirect, query or cross-origin request. Host is `127.0.0.1:<port>`
on the configured loopback listener or `localhost` on the Unix socket.
Use §1 envelopes and HTTP 200 for success, 400 for invalid arguments,
413 for size, 401 for unauthenticated or expired, 403 for denied or
human-only, 404 for not-found, 500 for internal, 409 for other operation
errors. Drop unparseable transport. Use no-store. Never log credentials.

The following control routes are local binding operations, outside the
tool manifest. Secrets are 32 independent random bytes each, unpadded
base64url. Store the bootstrap secret in api.token as those 43 ASCII
characters with no newline. Use one `Authorization: Bearer <secret>`
on nonbrowser requests. Forbid cookies and Origin on these requests.
Only a trusted local launcher may use the bootstrap token, over the
private socket or host pipe. Never forward it to a client. Local approval policy binds
the requested principal to the invoking local client before attachment.

| POST path | Credential and JSON input | Success data |
|---|---|---|
| /v1/auth/attach | bootstrap, `{principal:Label,client:Label,network:U,fork:U,operations:[Label,256],seconds:U}` | `{id:H,handle:Text,expires_ms:N}` |
| /v1/auth/revoke | bootstrap or the named handle, `{id:H}` | Ack |
| /v1/auth/ticket | launcher handle approved for dashboard, `{origin:Text}` | `{ticket:Text,expires_ms:N}` |
| /v1/auth/exchange | no credential, same-origin browser, `{ticket:Text}` | `{id:H,csrf:Text,expires_ms:N}` plus §5 cookie |

client is `cli`, `mcp` or `dashboard` (launcher). Require nonempty
principal, selected active domain, 1..28800 seconds and a nonempty
strictly ASCII-sorted unique list of exact §2 group/method names.
Reject excess scope under the principal's local grants. An H name can
never confer human authority. Return a public random handle ID and
secret bearer handle. Bind both to that client, principal, domain and
grants. A client gets only its own scoped credential. Check every
operation and job against the live grant, revocation and domain. Time is
daemon Unix milliseconds, expiry exclusive from issue plus 1000 times
seconds. No renewal by use. Invalidate ordinary credentials on restart.
Reattach and explicitly reauthorize before resuming spending, retaining
counters.

A private bootstrap attach with client cli, exactly the single operation
archive/check and seconds=0 issues a durable archive read grant for that
approved subject and domain. Its expires_ms is the maximum u64. Persist
only its ID, fingerprint and subject on the archive host. Check the
current grants policy on every admission and use auth/revoke to remove
the durable grant before acknowledging revocation. No other scope or
client can request this lifetime. Require the private socket or host
pipe for every archive check.

A dashboard launcher may issue one-use tickets for exactly the configured
`http://127.0.0.1:<port>` origin. Bind to its grant. Ticket expiry is
the earlier of handle expiry and issue plus 120000 ms. Exchange checks
Origin and Host then consumes atomically and creates a child ID and
`nacre_session` cookie with a fresh secret, Path=/v1/, HttpOnly and
SameSite=Strict, expiring with the parent or after 28800000 ms,
whichever is earlier. Require the exact Origin, cookie and
`X-Nacre-CSRF` equal to csrf for every browser operation after exchange,
including self-revocation. Reject mixed credentials. Revocation is immediate
and recursive for derived sessions, pending tickets and authorizations.
Allow bootstrap revocation by ID and self-revocation only. Unknown,
consumed or revoked credentials give unauthenticated. At issue 1000,
a 120-second ticket fails at 121000 even if unused.

The dashboard launcher requests 28800 seconds. Allow ticket issue on
the private endpoint or loopback TCP. Exchange ignores a leftover
session cookie but refuses a bearer or CSRF header. For subsequent
operations ignore unrelated cookies and require exactly one session
cookie. Require same-origin Sec-Fetch-Site when supplied. Bound cookie
Max-Age by session expiry and clear it on sign-out.

For browser S, T and P operations first submit without consent. Run
admission up to the first reservation or effect. Under policy 2
extend this to every sensitive request and require an unsigned
preview under §4. On earlier profiles discard any preview signature.
A refusal returns its own code without consent. Otherwise
return human-action-required with a fresh 32-byte `X-Nacre-Consent`
value. After confirmation repeat the identical body with that header.
Bind it to the session, principal, network, fork, operation and exact
body bytes. Permit one outstanding review per session until the
earlier of session end and issue+120000 ms, exclusive. Require
trusted confirmation on the review surface and the §4 bindings.
Replacement invalidates it. Consume on any attempt. Mismatch, expiry,
replacement or reuse gives stale-reference. Cancellation gives
cancelled. Reviews and refusals cost no request.
Forbid this header from bearer, CLI and MCP clients. H operations
never issue consent.

Serve only embedded dashboard assets at exact paths by GET or HEAD
on the TCP listener with the bound Host and no credential. Include
`/operations.json` with version, declared operations, roles, fields,
registration and private terminal availability. Include no node data.
Restrict CSP to this origin, forbid inline code and require
`require-trusted-types-for 'script'`. Deny framing except for the
single exact `http://127.0.0.1:PORT` in `AGENT_HUB_ORIGIN` at start.
The optional chat listener in §6 has its own binding.

### 1.3 Budgets, results and units

Budget.requests is a cumulative count over one grant's authorized work.
Debit one immediately before each separately authorized attempt, including
a retry after failure, restart or timeout. Count the initial operation
once, including its first effect, then each additional authorized external
request, signing, filing or payment once. Never count packets, validation,
status, paging or transport retransmission of the same attempt. An attempt
consumed stays consumed. Persist reservations before sending. A submitted
Budget may narrow the remaining grant, never reset it. With requests=2
one attempt and one retry exhaust it even without a successful response.

For J(Page<T>) the initial request accepts limit but **no cursor**.
Freeze a single result and its page size at completion. Store consecutive
pages in result order, each as u32 LE byte length followed by the exact
UTF-8 JSON Page<T> object, no outer list or padding. Fill to limit except
the last, fail too-large if any page exceeds the result envelope cap.
An empty collection is one empty page with null next_cursor. Each other
nonfinal page carries a cursor bound also to this job and page ordinal.
Use jobs/page below, omitting cursor for page zero and using the preceding
next_cursor thereafter, never resubmit the original operation. Reject
foreign, changed or stale cursors. No second pagination or limit.
Artifact.kind is the manifest result type without J, digest and bytes
cover this entire stored stream under §1.1. Artifact.parts counts pages
for this type. Thus 41 entries at 20 give 3 parts and an empty collection
gives 1. For other outputs parts=ceil(bytes/1048576), zero for zero
bytes. jobs/read uses zero-based byte offsets and lengths 1..1048576,
returning up to EOF (empty at EOF, invalid beyond). For jobs/import
return the descriptor for the imported bytes without wrapping it again.

For an empty job result of type `Page<Metric>` encoded exactly as
`{"items":[],"next_cursor":null}`, prepend hex `1f000000` for 35
stored bytes, one part. The §1.1 api-object digest with that type is
`969b3862953a44550f6f51ecf122654620e1d4fe7b3431b4ffc8914702b55a36`.
Using a null input cursor or a new limit at jobs/page fails.

model/follow.every counts work blocks from the installed ancestor.
gain counts accumulated 04 net gains in raw 05 ticks on that branch.
For wallet/swap-plan amount is NACRE base units. refund_height is a Nacre work height. Use exact
chain labels BTC and TAP for absolute Bitcoin block heights, ETH for
Unix seconds and TNK for absolute Trac Network block heights in
counter_deadline. Require the chosen endpoint and contract to use that
unit, otherwise return unsupported. No relative-clock conversion,
automatic signing or guarantee of counterchain execution.

Read only the private `swap-endpoints/<chain>.json` in the approved
data root. The operator or adapter installs it after checking the
capabilities of the selected `endpoint` and `contract`. Require both
names and matching `endpoint_unit` and `contract_unit` declarations.
Return unsupported for an unknown chain, missing selection or
incompatible units. Leave live verification and execution to the operator.

Return each metric at the admitted checked point. Give `amount` in
`nacre-base-units`, `refund_height` and `work_blocks_until_refund` in
`nacre-work-blocks`, then `counter_deadline` in `bitcoin-blocks` for
BTC or TAP, `unix-seconds` for ETH or `trac-blocks` for TNK. Preserve
both absolute deadlines. Require refund_height greater than the next
work height so the lock can open then. Return limit-exceeded for
amount above i128. Include the independent flags `work_delay_risk`,
`reorg_risk` and `counterparty_timing_risk`.

## 2. Operation manifest

Each entry below is one manifest row. `group/method(args) → result` expands to
`POST /v1/group/method`, `nacre group method` and `nacre_group_method` replacing hyphens
by underscores only in MCP names. Input is an object with the named fields, empty
parentheses mean {}. CLI flags are the field names prefixed by -- with underscores
converted to hyphens. §1 errors apply to every row. J(T) returns Job with eventual
output T. Other rows are synchronous. No aliases except those in §3. Publish these
expanded fields, permissions, money bit, job flag, errors and exact bounded input and
output schemas in the generated CLI, daemon and MCP registries.

| Class | Permission | Money effect |
|---|---|---|
| R | Scoped read or verification | none |
| L | Local operation handle for named effect | none |
| S | 08 session for the exact permitted action and recipients | yes, principal, fees, deposits and burns as applicable |
| T | Training handle plus direct 06 authority under §4 | money-sensitive including jobs, work-only waives fees but retains the policy 2 pledge |
| P | Bound 14 provider or tab capability, consent for every liability | yes |
| H | Human CLI signature or decision only | yes for monetary rows, upgrade rejection and finality recovery select history only |

H rows in §2 are guarded entries. For signing or decision requests the generic RPC
and MCP implementations always return human-action-required. Their success schema
is the human CLI's local result. wallet/submit is human-only even with complete bytes.
Use the distinct wallet/relay-signed for scoped nonhuman relay. **No RPC signs with a master
key.** The human CLI performs the named signing or decision locally and uses that
human submission path for complete transactions. The CLI may also authorize S rows locally
under Master with human review, never as an automatic fallback for a session.
Jobs and returned objects never confer broader authority. Every row pays the costs
of its underlying 08 actions. No charge is implied by a pure estimate.

Require the same checked-node handlers on Windows and Unix, including
checks, training and sessions. Fail the build on either platform if
any required handler is missing. Use the same admission order on
both platforms and all bindings.
Keep the H guard first regardless of grants. For other declared
operations check the invoking client, handle or session, live grant,
scope and domain even without a registered handler. Missing scope
gives permission-denied. Refuse a closed profile next as unsupported,
before node state, authority, budgeting, signing, job creation or writes.
An authorized request for an otherwise unimplemented operation gives
not-found without decoding its arguments or reserving anything.
Expose `private_terminal` identically in CLI and dashboard discovery.

```text
R node/status() → Status
R node/principal() → PrincipalStatus
R archive/check(challenge:H,genesis:H,split:H|null,at:At) → ArchiveCheck
R node/start-info() → Status
R node/peers() → Page<Peer>
L node/peer-add(key:H) → Ack
R node/relay-status() → Page<Peer>
L node/relay-set(mode:U,keys:[H,128]) → Ack
R node/logs() → Page<Log>
L node/stop() → Ack
L node/sync(checkpoint?:Ref<Checkpoint>,snapshot?:Ref<SnapshotIndex>) → J(Status)
H node/finality-recover(history:At) → Ack
R chain/head() → At
R chain/block(source:Select) → Ref<Genesis> or Ref<BlockHeader>
R chain/blocks(source:Select) → Page<At>
R chain/tx(id:H) → Ref<SignedTx>
R chain/receipts(source:Select) → Page<Ref<Receipt>>
R chain/search(id:H) → Page<Entry>
R chain/trials(source:Select) → Page<Deadline>
R chain/item-proof(at:At,comparison:N,position:N) → Ref<ItemDispute>
R chain/dispute-review(at:At,tx:Ref<Tx>,payer_proof?:Wire<Proof>) → FilingReview
L chain/relay-dispute(proof:Ref<ItemDispute>) → J(Id)
R exam/post-status(id:H) → ExamPostStatus
R exam/posts() → Page<ExamPostStatus>
R exam/view(source:Select,draw_height:N) → Ref<View>
R exam/plan(source:Select,start:N) → ExamPlan
R exam/plan-view(source:Select,start:N) → Page<Metric>
R exam/inventory(at:At) → Page<ExamDocument>
R model/info(source:Select) → Wire<Release>
R model/versions(source:Select) → Page<Wire<Release>>
L model/pull(source:Select) → J(Release)
L model/export(export:Export) → J(ExportIndex)
R model/diff(from:Select,to:Select,common_panel?:H) → J(Page<Entry>)
L model/update(to:Select) → J(Release)
L model/follow(every?:N,gain?:N,head?:B) → J(Release)
L model/release(source:Select,previous?:Select,publish:B) → J(Release)
L model/patch(from:Select,to:Select,publish:B) → J(Patch)
R model/slices-preview(export:Export) → J(Page<Metric>)
R model/verify(source:Select) → J(Verdict)
L chat/complete(chat:Chat) → J(Completion)
R serve/status() → Service
P serve/start(account:H,release:Ref<Release>,price:Price,budget:Budget) → J(Service)
L serve/stop() → Ack
P serve/set-price(account:H,price:Price) → Ack
R serve/earnings(account:H) → Page<Entry>
R serve/tabs(account:H) → Page<Tab>
R serve/providers(source:Select) → Page<Ref<Announcement>>
P serve/request(request:Ref<Request>,quote:Ref<Announcement>,unprotected:B,budget:Budget) → J(Response)
R serve/check(evidence:Ref<DisputeEvidence>) → J(Verdict)
L serve/check-external(evidence:Ref<DisputeEvidence>,checker:H,disclose:B) → J(Verdict)
P serve/paid-check(evidence:Ref<DisputeEvidence>,payment:Ref<SignedTx>,checker:H,disclose:B,budget:Budget) → J(Verdict)
P serve/tab-total(tab:H,response:Ref<Response>,budget:Budget) → Ref<SignedTotal>
L serve/tab-key-create() → TabKey
R serve/tab-keys() → Page<TabKey>
R wallet/accounts() → Page<Account>
L wallet/watch-add(account:H,label:Label) → Account
L wallet/watch-remove(account:H) → Ack
R wallet/balance(account:H,asset:H,source:Select) → Balance
R wallet/receive(account:H) → Account
R wallet/resolve(name:Label,source:Select) → Account
L wallet/payment-request(payment:Payment) → Payment
R wallet/history(account:H) → Page<Entry>
R wallet/holdings(account:H) → Page<Holding>
R wallet/locks(account:H) → Page<PaymentLock>
R wallet/recurring-payments(account:H) → Page<RecurringPayment>
R wallet/storage-price() → StoragePrice
R wallet/earnings(account:H) → Page<Entry>
R wallet/safety(account:H,source:Select) → WalletSafety
R safety/status(source:Select) → SafetyStatus
R safety/findings(commit?:H) → Page<SafetyFinding>
R safety/payments(commit?:H) → Page<SafetyPayment>
R wallet/estimate-fee(tx:Ref<Tx>) → Fee
R wallet/review-ownership(at:At,signed:bytes<65536>) → OwnershipReview
R wallet/sponsor-estimate(tx:Ref<Tx>) → Fee
H wallet/sponsor-sign(tx:Ref<Tx>,disclose?:true) → Wire<Proof>
H wallet/submit(signed:Ref<SignedTx>,disclose?:true) → Id
S wallet/relay-signed(at:At,signed:Ref<SignedTx>,budget:Budget) → Id
R wallet/session-status(session?:SessionSelector) → SessionStatus
R wallet/session-keys(account:H) → Page<Ref<SessionRecord>>
R wallet/recovery(account:H) → Wire<PendingRecovery>|null
R wallet/swap-plan(chain:Label,amount:A,refund_height:N,counter_deadline:N) → Page<Metric>
R work/probes(source:Select,probe:Ref<Vector>) → J(Page<Metric>)
R work/loss-map(source:Select) → Page<Metric>
R work/behavior-map(source:Select) → Page<Metric>
R work/regions(source:Select) → Page<Ref<Region>>
R work/edit-activity(source:Select,after:N) → Page<EditActivity>
R work/edit-capacity(at:At,work:H,filing:H,room:TrainingRoom) → LiveCapacity
R work/training-status() → TrainingStatus
R work/training-history() → Page<TrainingAttempt>
R work/training-reports() → Page<TrainingReport>
T work/build(agent:Agent) → J(EditPayload)
T work/check-local(source:Select,payload:Ref<EditPayload>,proposed_tips?:A) → J(Verdict)
L work/commit-prepare(payload:Ref<EditPayload>,repair_only?:B,expected?:H,bounty?:H,sign?:B) → CommitPrepared
T work/commit(commit:Ref<Commitment>,budget:Budget,prepared?:H,authority?:bytes<131072>) → CommitReceipt
T work/reveal(opening?:Ref<Reveal>,payload?:Ref<EditPayload>,commit?:H,budget:Budget) → Id
R work/mining-status(payout:H) → MiningStatus
R work/mining-exposure(payout:H,source:Select) → Page<GrantRisk>
R work/mining-templates(payout:H) → MiningTemplates
R work/parent-status(commit:H,source:Select) → ParentStatus
R work/predicted-risk(source:Select,attempts:[PredictedLink,128],complete:B,proposed?:ProposedRegistration) → PredictedRisk
R work/release-status(commit:H,source:Select) → ReleaseStatus
R work/check-trial(opening:Ref<Reveal>,source:Select,backend?:Label) → J(Page<Metric>)
R work/my-edits(account:H) → Page<Entry>
R work/results(commit:H) → Page<Metric>
T work/agent-start(agent:Agent) → J(Page<Entry>)
R work/agent-profiles() → Page<AgentProfile>
L work/agent-stop(job_id:H) → Ack
R work/agent-status(job_id:H) → Progress
R bounty/list(source:Select) → Page<Entry>
R bounty/show(id:H) → Ref<BountyRecord>
R bounty/status(id:H,source:Select) → BountyStatus
R bounty/tokenize(text:Text<16384>,store?:B) → BountyTokens
R compute/benchmark(source:Select,backend:Label) → J(Page<Metric>)
R compute/scorer-backends() → Page<Label>
R compute/budget(source:Select,start?:N) → Page<Metric>
R upgrade/proposals(source:Select) → Page<Ref<Proposal>>
R upgrade/show(id:H) → Ref<Proposal>
R upgrade/my-signals(account:H) → U
L upgrade/set-signals(account:H,signals:U,at:At) → Ack
H upgrade/reject(proposal:H,at:At) → Ack
R upgrade/signal-window(id:H,source:Select) → SignalWindow
R verify/block(source:Select,check?:Label) → J(Verdict)
R verify/dispute(proof:Ref<ItemDispute>) → J(Verdict)
R verify/edit(commit:H,source:Select) → J(Verdict)
R verify/model-hash(source:Select) → J(Verdict)
R verify/export-file(index:Ref<ExportIndex>,path:Text) → J(Verdict)
R verify/state(proof:Ref<BalanceProof>,at:At) → Verdict
R verify/transaction(proof:Ref<TxProof>,at:At) → Verdict
R verify/receipt(proof:Ref<ReceiptProof>,at:At) → Verdict
R verify/ancestry(proof:Ref<Ancestry>,at:At) → Verdict
R jobs/status(job_id:H) → Progress
R jobs/list() → Page<Progress>
R jobs/page(job_id:H,cursor?:Text) → Page<Metric> or Page<Entry>
L jobs/cancel(job_id:H) → Ack
R jobs/read(id:H,offset:N,length:U) → bytes<1048576>
L jobs/import(path:Text,type:Label,bytes:N,digest:H) → J(Artifact)
```

jobs/page returns exactly the element type fixed by the originating job.

node/principal reports the attached label and work account derived
under `nacre/local/job-principal/v1`. Give the checked height, exclusive
expiry and remaining requests and device milliseconds under both
original and current ceilings, net of usage and holds. Return null for
absent approval, zero remaining when expired or closed. Charge nothing.

Apply 12 §4 at node/sync admission. Charge one request on starting
the single follow job. It makes no further debits and may resume
without reattachment. Only the starting principal sees or cancels
it. Wait for transport outside admission. Skip already checked blocks
and warn when dropping a fork at an interior checked block for which
the required parent cannot be exported. Peer claims affect only lag
and warnings. Persist manual keys in private `follow/`. Bind peer and
relay cursors also to the peer table revision. Only follow peers
advertising 11 kinds 5 and 6.

With transport attached the basic follow endpoint advertises checked
headers, bodies, payloads, relayed disputes, part and comparison proofs
(5, 6, 20, 70, 71, 72) on the selected history. Apply the same branch,
part and stop checks to the additional archive service under 12 §3.
Stop a locator page at the first incomplete retained input. Answer
absent for unavailable objects. Bind a proof offer to requester,
transport generation and exact selector. Withdraw on branch replacement,
after 60 seconds unused or after 32 newer offers. Queue at most 64
requests and drop excess for retry. Hold the writer only for reads.
Suspend advertising and serving, including acknowledged kind 70
evidence, on a finality conflict or accepted stop.

Keep the last 1024 typed transport events in memory for node/logs.
Use Unix milliseconds and fixed messages for effective router mode,
missing bundle, startup failure, peer connection, loss, reconnection
and transport restart. Exclude peer keys, raw transport text and
request data. Traverse oldest first through the newest event frozen
at the first read. Invalidate the cursor on eviction of an unread
event, branch replacement or restart.

For wallet/relay-signed require an installed, matching 08 Session sender,
checked parent At, Budget account and key ID, unexpired handle and grant,
and verify the unchanged complete SignedTx including any distinct Master
sponsor. Recheck every nested action, recipient, gross limit, lane, fee,
consent and §4 restriction before forwarding. Charge local request and
spend reservations. Return the Tx ID. Never sign, modify or upgrade
authority. Reject an H effect, Master or Recovery sender even with a
valid signature. A session transfer to a permitted recipient can relay
with an authorized sponsor. Substituting SetAuth fails.

For [checked edit activity](contributor-loop.md#checked-activity) page
the header once, live entries, then each block followed by its accepted
entries. Require `after` on the selected ancestry. At the head give the
deadline for a trial starting at the next height in `next`. Use null
if no trial starts there or for a historical source. Fail on missing
terms. Check the same start and deadline at preparation. Use block outcome
`ordinary` or the scheduled outcome under 10. Live entries carry the
registration point and null target. Accepted entries carry the landing
point and exact [16 Target](16-safety.md#records). Follow each edit with
its public 04 declaration in consecutive nonempty byte fragments from
offset zero and then its resolved accesses indexed from zero. Give one
implicit reservation per Change in order (change index, layer or null
for global), covering all intermediate bindings and flags, then every
Use in order with logical name, stable slot, dimensions and mode.
Bind cursors to the selected publication. Refuse incomplete
history. Do not return protected openings.

Use the [safety reads](contributor-loop.md#finding-the-work) on checked
facts and history. Page findings newest first by filing height and ID
with `open`, `repaired` or `closed` at the selected head. For payments
give `finder`, `finder-top-up` or `repair` and `queued`, `paid` or
`canceled`. Paid here records funding. Check actual maturity and vesting
with wallet/safety. Keep raw histories out of these summaries.

Extend the local TrainingStatus and TrainingAttempt projections with
the [objective status](contributor-loop.md#objective-status) fields.
Use `objectives: Objectives` for effective switches on status,
`objective: Label` for improvement, repair or bounty, `episode: N|null`
for the opening height and `bounty: H|null` for a tag. Preserve `why`
on each attempt. Keep the report history separate and scoped to the
operator's installation. Page the redacted projection newest first,
binding the cursor to its generation. For TrainingReport use the target
commitment and landing, latest checked At, route `terminal` or
`independent`, 58 and 59 Tx IDs when public and Receipt.safety on
completion. Never infer payment from a local status. No control,
approval or signing operation follows from these reads.

chain/block returns Genesis exactly for height zero. SessionRecord and BountyRecord
are full 08 space 3 and 7 values respectively, including v and deposit envelope.
Tab supplies the object ID, space 12 client and current TabOpen fields, omitting
the storage envelope. work/probes takes the 03 Vector with job, probe positions
and expected results at the selected manifest. A 04 recipe Probe alone specifies
no scorer job. Resolve each model version to its own 02 Release, even
when the manifest repeats. For an unconfigured diagnostic set expose
one whole-tensor Region per resolvable rank 1–3 tensor. Allow only the
same principal's imported Vector at that point. A missing or foreign
Vector gives permission-denied. Match manifest and geometry, replay on
CPU and publish only `probe.N` in Vector order. Return empty loss and
behavior pages without installed rows. Never populate them from private
samples or unseen items. For release and patch publication apply 12 §5
recovery before failing a prepared job.

Return the selected Release in model/info. Page every height from
genesis through the selection in model/versions, including unchanged
models. For model/diff resolve both endpoints once on one publication
with from ≤ to and at most 1024 intervening height steps. Page Entry
records in this order, with unlock=null.

| kind | at | id | account | asset | amount |
|---|---|---|---|---|---|
| block | each height in (from,to] in order | block ID | producer | resulting model | header gain in raw ticks |
| fields | to | target Release ID | source Release ID | target model | 02 missing digest count |
| history-without-common-panel | to | Pool | rules | target model | header gain summed per (rules, Pool) in key order |
| common-panel-unavailable | to | requested panel | source model | target model | 0 |

Include the last row only when common_panel is supplied. Each ordinary gain
uses its own panel and both 04 size terms. These sums provide no common-panel comparison
of the endpoints.

For exam/view require a known regular draw
height s on the specified ancestry. Rebuild the View from the base and
that trial's outcome-0 opening Tx IDs in execution order, even for an
empty list. Match the Improvement reference when present. Reject an
unrelated height. Missing required history gives missing-data. Never
substitute the current catalog or a migration draw.

**Active exam inventory.** Require `exam/inventory` in the standalone
loop's scoped CLI grant. Keep the §4 default read allowlist unchanged.
Require `at` equal to the exact checked `chain/head`, including at
genesis. Repeat the same binding on every item. Give the effective
10 RuleSet ID at that point, its base Pool, guards (as `suites`) and
01 tokenizer IDs, and Pool.policy. Use the resulting rules even at a
transition. For `release` and `manifest` give the 02 ID and point.model
of the same Release returned by `model/info` there.

For [local exclusion](contributor-loop.md#exclusion-and-held-out-data)
and build review take the union of these two sets.

* Include every Document reached through Pool.loss kinds 0..6, all
  shards and every loss Problem, regardless of sampling.
* Include every Document derived under 05 from an authenticated 08 §6.6
  ExamOpen with status 0 **and** PostVerdict outcome 0 for any
  still-live ordinary trial on this branch. Include it from checked
  inclusion through the last point before its 06 landing height b
  or intervening cancellation, whichever comes first. Include all
  overlapping starts, both before and after View closure.

This local exclusion period leaves each post in its one assigned
draw only. Omit seals, failed openings, retired history, Suites and
generated rows. Never expose drafts, salts or private sample choices.
Emit each distinct Document once in strictly increasing raw ID order.
Set `base` for membership in Pool.loss and give the nonempty sorted
set of referring loss kinds in `loss_kinds`. Require 11 §6 object
kind 26, type `Document`, ID `H("exam-document", raw)`, exact byte
length and SHA-256 of the same complete canonical 05 Document NBE
bytes `raw`. Give the committed token count. Serve those bytes through
scoped `jobs/read` under §1.1, including derived Documents.

Number items from zero through `total−1`. For `digest` take SHA-256
of the following concatenated NBE tuples, the first once and the
second once per item in order, without JSON or page framing.

```text
(1:u16, rules:Hash, pool:Hash, tokenizer:Hash, total:u64)
(document.id:Hash, document.bytes:u64, kind:u8, sha256:Hash, token_count:u32, loss_kinds:list<u8,7>, base:bool)
```

This local digest signals changed rules or inventory across points.
It excludes At and Release so an unchanged digest still requires a
fresh point binding. Apply §1.1 paging with the same `at` and limit
on every call. Bind the cursor also to the checked publication,
binding and next index. Fill to limit except on the last page.
Return null next_cursor exactly at total. Apply [12 §2](12-node.md#exam-inventory)
on every page. Recheck the head before returning. A moved head,
including an append or same-height replacement, gives stale-reference
on the initial request and stale-cursor on continuation. Reject a
foreign or changed cursor with stale-cursor. Missing inputs give
missing-data. Unchecked history, inconsistent objects or an empty
inventory give unverified. Never report a partial set as complete.

**Policy 1 work and proofs.** For exam/plan resolve an ordinary
trial on the checked source branch. Return its Deadline and anchor
terms including the rules and **base** Pool IDs. Under policy 0
return enabled=false, null plan and 1544 rows. Under policy 2 return
enabled=false, null plan and 1552 rows including the derived guards.
For policy 3 use 1008 rows, enabled=false and null plan.
Under policy 1 return enabled=true, exact 05 Plan 2 bytes including
the level vector even at zero scale, and R rows. Use
the Draw ID only after the release checks, otherwise null.
Apply the following checks in order. Return not-found for zero start,
anchor above source or transition at start, unverified for an unchecked
anchor, missing-data for missing terms or anchor block, then wrong-branch
for inconsistent domain, anchor, start or release. Show cancellation
separately if a transition intervenes at a < t ≤ b. Keep draw null
unless uncancelled and s+K ≤ min(source height, checked height).
Invalidate stale branch results.

Frame Plan 2 independently of the roster. Allow scale zero or a power
of two through 8192 and a minimal count of 32–87354 levels in 0..7
with no suffix. Above 87363 bytes return too-large. Bind the count and
scale-one rule to the frozen registry. Include disabled levels.

Show the anchor, scale and next update. For each family show
ID, enabled state, generator version, exact weight, level, factors,
quotas, input and generation caps and row counts. Use registry
order, including disabled entries. Show in CLI and dashboard
before registration and again before opening.
Use compute/budget for per-class construction, production, checker and causal
work, byte reserves, slots, limiting resource, actual
parent headroom, one-unit eligibility, sample counts and coverage.
Use work/results and work/behavior-map for counts of wins, losses,
ties, each variance and veto, rounded endpoints, credit, demand
and actual payment. Separate measured unseen results from public
scores. Preserve the single signed Draw and private checking
choices. Expose no private sample positions. Provide no catalog
of generated prompts, exact answers or unshown tests.

Use the following Metric order within each series. Expand braces in
order. Use the same terms and errors for exam/plan-view and exam/plan.
Use the frozen window when available and the checked anchor clock
otherwise. Read every page at the returned At for the human plan
display. On failure or changed At discard the affected series,
mark it unavailable and keep independently verified series at that At.

* exam/plan-view begins with
  `plan/{anchor,start,scale,rows,families,enabled,next_update}`.
  Use the first X=t+24 above A for t a positive multiple of 144,
  or −1 if out of range. Policy 0 ends here with scale 0, 1544 rows,
  zero families and enabled count and next_update −1. Policy 2 also
  ends here with 1552 rows and the same inactive answer settings.
  Otherwise give
  `family/<id>/{enabled,generator,class,weight_numerator,weight_denominator,level,factor,rows,quota,input_ids,generation_ids}`
  and `family/<id>/e<e>/{factor,quota,first,input_ids,generation_ids}`
  for its scheduled bands. Sum scheduled jobs for the family quota.
  Derive the two ID caps from the frozen level factor and class even
  at zero scale or when disabled, with zero quota in either case.
  Keep the exact band quotas and caps.
* Without start, compute/budget gives
  `workload/{small,worst,comparison_bytes,live_budget,landing_budget,slots,sample,sample_positions}`,
  then `workload/<id>/e<e>/{production,check}` per band.
  With decimal start resolve the same frozen trial as exam/plan on
  source. For policy 1 give `workload.parent-height` for the checked
  pricing parent, then for short and retrieval in order give
  `workload.class.<class>.{construction,production,checker,sampled-causal}`.
  Use per-endpoint totals for that schedule and parent layout, all
  zero at scale zero. Omit class rows for policies 0 and 2 and cancelled trials.
* work/results gives
  `outcome/{before,after,gain,standard_error,variance,guards_pass}`,
  `outcome/<id>/e<e>/{wins,losses,both_pass,both_fail,variance,veto}`
  per band, then `outcome/{credit,credited_gain,demand,payment}` only
  on settlement. Use D for gain, C for credit and net G=D+C−K for
  credited_gain. Use ticks2 for variance and base units for payment.

For chain/item-proof check the u64 comparison, position and exact
flat index under 06. Return the complete public proof by reference.
For policies 1 and 2 chain/dispute require the compact action bytes under
08. Derive and verify these from the full local public proof and
authenticated sibling before signing. Show the two lengths, exact
row, exposure, filing fee and deposit separately. Public relay
never authorizes collection. Show the 12 membership-only fallback,
unchecked statistics and scores, trust sources and skipped history
explicitly in status and proof results.

Keep comparison, position and FilingReview indices as N under all
policies, including positions above u32 when R permits. Publish kind
70 by principal. For jobs/read reauthenticate the target under its
origin rules, using retained same-domain headers and rows at the
checked head for a sibling. A target neither selected nor retained
in that domain gives not-found.

Limit ItemDispute storage across all principals and imports to 4096
objects and 256 MiB. Count from disk on first use after open. Charge
each new digest per scope and reuse existing references. Before
staging an import reserve both the job copy and principal evidence
copy still needed. Recheck the latter under the completion writer.
Exceeding either limit fails with limit-exceeded. Reclaim that job's
prepared copy and descriptor. Pause on a counting I/O failure.
Never evict published references or chain evidence to admit a proof.

`nacre work parent-status` takes the child's full signed commitment
ID and a source. Resolve through the checked At only. Return not-found
for no successful registration there, missing-data for absent required
inputs and unverified for unchecked history. Report registration
height, actual fee burned (zero for work-only), committed author as
sole payee, payer and 06 deadline. Show the following in CLI and
dashboard and return the same fields via the read operation.

* attempt is `live` until the end of b, then `landed` or `forfeited`.
  An interrupting transition through b gives `cancelled`. Set occupied
  exactly for live. Neither early failure nor disclosure frees a turn.
* With None return link `independent` and null expected, due,
  observed and actual. Otherwise return the signed manifest hash
  and due=b−1. Use link `waiting` and null observed and actual until
  due. For a cancelled conditional attempt use `cancelled` with both
  null. Otherwise from due report that branch's At at due and the
  header model hash there, even after an idle block. Use `matched`
  for equality, `parent-result` otherwise. A match says nothing about
  position zero, conflicts, gain, inclusion or finality. Show pin
  status separately. Do not infer the source of the model.
* Refresh on every branch change. Surface registrations removed on
  rollback.

To establish that a specific opening landed, require the pinned
registration to report `Landed` at b with an accepted record at
exactly b. An inconsistent `Landed` record is unverified. In block
b's body on that pin, locate each occurrence of the signed commitment
ID. The candidate Reveal begins 58 bytes before that field under 06.
Take the reviewed signed length from each in-bounds start and compare
`H("reveal", signed_bytes)` with the reviewed opening ID. Require a
match. A different opening of the same commitment does not count.
A failed read leaves the outcome unknown and cannot discharge the
opening duty at guarded stop.

Keep registration point, signed ID, burn and kind in work/my-edits.
Chart forfeiture as omission. In work/results place landed or forfeited
at landing and cancelled at the first interrupting transition. Emit
omitted at the checked landing height if an attempt reached its
deadline without acceptance. Local evidence may identify an unindexed
attempt. Prefer checked status for indexed attempts. Derive public
payment and unlock only from the selected award. Remove detached
awards independently of local measurements.

Only where the originating 07 rules expressly select seven-part
vesting in space 17, emit one `Author` event per positive part with
the signed commitment ID, author account, native asset, part amount
and unlock height. For the exam comparison and `public.payment` sum
at most seven such events for the one account and commitment in
strictly increasing unlock order. Use the first positive part's due
height for `public.payment-unlock`. In that variant
`cancel_locked_part` must refuse without mutation. These contracts
do not enable that variant or apply to policy 2. Under policy 2
report the separate space 27 lots below and collect unpaid balances
only under [16 Collection and funding](16-safety.md#collection-and-funding).

Record landing measurements under the admission lock after scoring
on the 12 pin, even if the head advanced while the parent remains
selected. Discard if stopping or the parent left the branch. Show
only to the originating principal while the parent remains selected.
After gain, standard error and row counts give `measured.` metrics for
floor, z-score, required-gain, gain-pass, guards-pass, failed-guards,
`guard.<name>.kind-<k>.{change,allowance,pass}`, credit, credited-gain,
demand, accepted, accepted-gain and `refused.<reason>`. Use D for gain,
05 quality_pass for gain-pass and C for credit. Report credited-gain
as net G=D+C−K once it exists, null in TrialMeasurement before then.
Accepted-gain is the accepted block sum. Use the first failure in
order of guard, negative-gain, no-gain, growth-charge,
below-required-gain, below-demand. Use `growth-charge` for
“the gain does not pay for the added size” at the 04 subtraction
check. Use below-required-gain for a positive G below the threshold.
Include the same measurement and guards in release status.
For a standalone repair show paired D as gain and zero credit. Mark
ordinary gain thresholds and block demand inapplicable in the display.
Never use gain-pass to decide a repair. Only a guard failure or D < 0
is a measured quality refusal here. An accepted repair contributes
zero credited and accepted gain even when D is positive.
A follower can reproduce public landed gain only.

For work/check-trial read the locally supplied signed opening or
released copy and trial proof as for work/reveal, and the principal's
own payload record. Require live registration and a checked draw for
the explicit start. From the draw block use the disposable 04 prefix
at the live head's next height and the producer's paired test and
landing demand. This predicts a decision assuming no intervening
acceptance. On the landing parent use the actual producer preview
through this comparison. Under the admission lock take the inputs
and pin the checked head, order history, parent state, scorer and
catalog. Score outside the lock. Reacquire it to publish the rows
at the measured parent, honoring cancellation, stop and staleness.
The check builds no block, signs and spends nothing and discloses
no opening.
Return the measurement series above with prefix `check.`, plus
`check.landing` for b and
`check.exact` equal to 1 only while the scored landing parent is
still head, 0 otherwise.

Associate work/check-trial with its validated opening, commitment
and landing at enqueue. Keep the latest check in release status
even while queued or cancelled without rows. A failed initial
association leaves validation to the job. Allow auto, cpu, metal
or cuda under 12's worker and process budgets. Require the exact 03
CPU reference on every backend. Enforce 03's policy 1 restriction
to auto or cpu at both admission and scoring.
In jobs/status supply Progress.check for this job and in
work/release-status supply ReleaseStatus.check for the principal's
latest such job on this commitment. Count both columns in rows_total.
Count a loss on batch return, a graded row on its final choice and
a generation row on completion, without changing batches. Set
release_by=b−1 and count blocks_left from head. Estimate release_by_ms
for b−1 from the last eight block spacings and finish_ms from the
rate since the first row only while running. Compare for in_time.
Record the end on every scoring exit before final authorization.
Otherwise give null for unknown times. Retain timing in memory for
the latest 64 jobs only until restart. Omit expired or off-branch timing in release status.
Keep the branch check for jobs/status. A check never releases an opening.

`compute/scorer-backends` lists the CPU reference and locally detected
accelerator backends. For `compute/benchmark` pin the selected Release
and time scoring one fixed public two-token sequence. Exclude model
loading and device setup. Use a strict device rate only after loss and
saturation counts match the CPU reference. Keep the latest result per
backend in this process only and apply it only to its model and work
key. In `compute/budget` report unavailable devices and per-backend
throughput. Give a missing measurement its own metric and retain a
measured zero as zero. Count actual RandomX target failures by key
from completed proof checks. Local engine failures and cancellations
give no proof verdict.

For compute/budget report the selected block's 03 raw work per
endpoint and total, 02 positions and bytes, remaining headroom after
auxiliary jobs and the separate forward and protected service reserves
on the resulting model. Include measured memory and RandomX preparation
separately. Report all four capacity exponents and their frozen
and landing values, actual contributions and point sums by checking
mode (full at zero or funded, regardless of optional audits), effective
and encoded productive bytes per operation, score denominator and
recovery condition, productive addresses and registrations, slots,
next update height, actual and reserved production and
check prices, package bytes and part availability, q, sampled classes,
deadline and audit lag. For a scaled limit above i128 report its
coefficient and exponent as separate metrics, never truncate.
Resolve the full Manifest through the Release. Use paged
Metric records in compute/budget and model/slices-preview for H,
adapter version and each layer's h, attention sizes, allocated and
enabled counts and bypass, including MTP. Use that exact profile in
work/probes.

For the complete next-start document use [work/edit-capacity](#live-edit-capacity).
Keep compute/budget as paged diagnostics. Its selected block's consumption
does not carry over to a new start.

For a verified [unattended build](contributor-loop.md#verified-local-build)
also require EditSize and EditSafety on a successful local check.
Bind the exact child, parent space 34 prefix for that child (zero if
absent), 35 counts, permanent and local panel results, allocated 04
sizes, credit, charge and current Floor and ZScore to the principal,
build and point. For repair report zero credit, including on a new
minimum. Missing evidence is pending or unavailable. Never
infer a pass from `valid` alone. A local replay cannot advance coverage.

For work/check-local require the verified build result in the
daemon's own job store for the same principal and selected checked
point. Use only the originating build's already registered work
grant, request ceiling and expiry, with its principal key as the
work-only account. Debit nothing. Require recipe and run record to
match. Without private review inputs refuse any recipe naming probe
results, data or a run log. Under the admission lock check the 04 map
and live charges. Publish only the Verdict. Return valid=false with
a fixed reason for an invalid edit and fail the job
with the refusal code for local errors. For a successful allocating
or widening edit bind the optional growth preview to its checked At.
Use proposed_tips as the block-wide base-unit total, default zero,
and reuse it on resume. Derive ordinal and subsidy from that ledger
and grants from its mining rules. Encode wide values as decimal strings.
Price the fixed small panel, one charged position and the resulting
service reserve after decay. Keyless figures test arithmetic fit of
the checked edit or minimal post-decay comparison with that panel.
Project the full allocation including MTP and routed rows with one
ordinary Replace per tensor or per allocated router row, one edit,
minimal Script framing, Single(Hybrid) authority and no auxiliary
work. Find the first
exponent separately for score work, payload and cells, positions and
raw field bytes, and registration framing.
Before signing growth show the one-unit post-decay work and service
floor, both loads and panels, minimum positive grant for the next
ordinal at zero and proposed tips, keyless feasibility, and first
usable dense limits by resource including after framing and positions.
Label these arithmetic bounds. At landing the 04 charge uses the
actual preceding prefix. The preview cannot establish eligibility.
Show any missing capital, data, audit
coverage or measured hardware throughput separately.

At bounty opening show earliest landing h0+TrialBlocks, the signed
tag and reveal deadlines and the opening price retained on contraction.
Report `work.next-score-budget` in compute/budget. One test may reserve
at most one tenth of that budget at inclusion.

For [bounty training](contributor-loop.md#open-bounties) use bounty/list
and bounty/show for live space 7. Neither supplies the opening clock or
the removed record's settlement. Provide only that additional history
through bounty/status. Derive the opening point, original TrialBlocks
and BountyWindow, ordered tags and gains from checked history through
source, including same-block reveal and settlement. Match 22 and 24.
Use null revealed_at and gain before or without reveal. Until settlement return null
settled, paid and refund. Afterwards use actual per-tag credits (zero
for an excluded tag) and refund. An unknown ID gives not-found,
incomplete history gives missing-data. Never return the hidden test.

For a verified build targeting a bounty return TagCheck in the local
verdict using the bound ID, space 7 record digest, prospective landing,
combined worst-case work and 08 historical compatibility and tag checks.
Check the current terms again before stamping. The optional `bounty`
on work/commit-prepare selects one existing ID in the commitment,
absent for no tag. Reject a repair with a tag. Under a dedicated
grant require exact agreement with the approved objective, checked
record and gate, including on resume. This field conveys no authority
for transactions 22–24. Never substitute another tag or omit a tag on
retry. Preserve signed record and opening formats.

Mining runs unattended from the host configuration in §3. There is
no template approval operation or RPC signing endpoint. Return
work/mining-status at the exact checked parent for the configured
payout. Set active only while this miner runs. Keep configured as the
last configured grant ID until explicitly changed, null if never set.
Return the payout's current space 26 grant ID, limit, free, locked,
lost=limit−free−locked and remaining_risk=free+locked as a principal
upper bound. With no leaf return grant=null and zero current amounts.
Return the most recently deleted grant as last_closed, null if none,
even if another grant is already active. Keep its loss and rollback
amounts visible directly in status.
Use mode idle, rowless, full or backed. Return the local header digest
with nonce zero or null when idle. Show required for sampling of the
proposed rows with actual tips, bond actually used and return height
or null. Required is zero for idle or rowless. Set usable_bond to
required only for a matching configured key and grant able to sign
this candidate after **both** free checks, otherwise zero. Never
publish an unmined proof. Warn separately on stale, revoked, missing,
unavailable or short authority. A remaining balance is no promise
that the next bond fits.

Bind every mining observation to the publication of the read pin
used for replay. Compare it with the current publication at status
read. Detaching and returning to the same parent invalidates the
old observation.

Use 12's `hash_rate` and `stale_work` for the current run and payout.
`blocks_won` counts blocks with a `block-pay` entry for `payout` on
the selected chain through `at` inclusive, whether the payment is
mature or immature. Return the full count even after a restart or
while mining is stopped. On reorganization exclude detached blocks
and apply the same rule to their replacements. No paging, lookback
or template limit applies.

For work/mining-templates show the latest 32 retained jobs in issue
order filtered by payout, with truncation indicated. Keep at most
256 template records in memory.
Repeated ranges for one template and authority
share the unfinished job. Check survival of the parent and mined
block against the current head. Show forfeited producer and author
awards on reversal. Derive setup costs and exposure from checked grant
and receipt history.

Always accompany status with work/mining-exposure at the same checked
At, including after switching grants or restarting keyless. Return one
record per grant of this payout in creation order through At. Derive
from checked 42 creation, 43 revocation or deletion and 55 collection
transactions, receipts and effects, including signatures made elsewhere.
Reconcile with 26, epoch changes, locks and returns. Preserve original
limit, cumulative surviving mismatch debits as lost, deletion height
closed (null while open), amount returned excluding storage (zero
while open) and whether deletion is pinned. Never infer this history
from local templates. Report missing-data or unverified on gaps,
retain the last checked warning with its At and never report zero by
default. Rebuild on every replacement.

Show rollback_risk separately until close pins. Take the greatest
free+locked for this grant over checked parents on that branch from
the last pinned ancestor through At's parent from which a replacement
is still possible, zero for an absent grant or empty range. Use the
local pin at query time and only selected ancestors. If At is at or
below that pin, the range is empty and every deletion through At is
pinned. This conservative bound includes losses that could be undone.
Show current and rollback amounts side by side. Never sum them for
the same grant. Keep closed
grants visible alongside any new grant. On conflicting finality stop
and warn per 06.

For a 2000000 grant with an earlier pinned collection of 1000000
and an unlocked close at 509, show 1000000 each for lost, returned
and rollback_risk through checked 532. Current amounts and usable_bond
are zero. A valid replacement at 509 can still double the loss.
At 533 on the original branch clear only the rollback exposure.
No exposure display authorizes spending.

Before starting and continuously in CLI and dashboard show the pinned
payout and branch, grant and key fingerprint, total principal at risk,
storage and setup fees, lock schedule, and worst loss on proven error.
For each template record parent, payout, template digest, mode, job,
BlockPay, gross R, cut, author pool, tips, producer award and maturity,
exposure, required and actual bond, both free checks and unlock. Keep
this read-only history locally. At zero show lost work and forfeited
awards on reversal. A stolen key can lose the entire remaining grant
on that branch. It cannot send funds, refill the grant or redirect
a backed payout. Separate other grants, independent splits, operator
costs and opportunity loss. A compromised host can waste hash time
or mine keyless to someone else. Verify payout independently.

wallet/balance covers Z and fungible assets. Use 12 BalanceProof for the 08
space 1 account key (Z) or space 2 (account,asset) key, with absence meaning
zero. For Z, locked is locked_deposit and immature sums live 17 credits.
For wallet/history and wallet/earnings reconstruct positive components
from checked history. Use Entry.kind `block-pay`, `producer-cut`, `tips`
with block ID, and `author` with signed commitment ID for each space 17
Author event. Preserve both roles for the same account.
Display these immature amounts separately from
reporter credits, grant releases and exam returns with original unlocks,
even after coalescing. Do not add the coalesced amount a second time. Show pending seal escrow separately in history
by seal Tx ID until burn or transfer to 17. Count each holding once. Report space 26 principal and its 21 events separately from
locked_deposit, spendable and immature awards. Returns are not earnings. Require checked ledger and history for these totals. A single
account proof cannot establish them. For other assets both auxiliary
fields are zero. Report unverified if required state is unavailable.

Under policy 2 preserve wallet/balance meanings for spendable,
locked_deposit and immature 17. Exclude 27 lots from immature.
For policy 2 author awards use the following Entry kinds in
wallet/history. Set `id` to the signed commitment ID, `account` to the
author, `asset` to Z and `at` to the checked block of the event.
`author-` identifies ordinary lot kind 0 and `repair-` identifies
repair kind 1 or its preceding order. Of these rows include only
vested installments in wallet/earnings.

| Entry.kind | Event determining `at` | amount | unlock |
|---|---|---|---|
| `repair-promised` | Clearing edit lands | Unfunded order amount | null |
| `repair-canceled` | Unfunded order canceled | Canceled promise | null |
| `author-funded`, `repair-funded` | Lot created at landing or repair funding respectively | Original funded award | First positive due height |
| `author-vested`, `repair-vested` | Positive part credited to spendable | Part paid | Actual due height |
| `author-seized`, `repair-seized` | First verified positive association removes the lot | Unpaid amount taken from this lot | null |

Count only the current unpaid amount of each live lot as a revocable
holding. Never add its original funding or event mirrors again.
Use the private 16 `wallet.safety` read to show each commitment and
lot kind with author, landing, funding origin, original award,
paid parts, revocable remainder, next due height, pledge and return,
seizure and cancellation. Show reporter
reservations, expiry, disposition, direct awards and queued finder
and repair orders. Distinguish promised, funded, vested, canceled
and spendable amounts. Never count a queue promise as money. Derive
dates and roles from original obligations, ledger, events and checked
history including reversals. Keep producer, finder and author
attribution even for overlapping accounts. Mark insufficient proof
unverified. Show closure blockers and live deadlines privately.

wallet/session-status gives the live handle's operations, exclusive
millisecond expiry and locally approved account and key selectors in
that order. For a supplied selector require exact principal and domain
approval before reading leaves. Report all sixteen checked next nonces
in lane order, queued next nonces when available, next allocatable
key ID, bound lane, actions, recipients and exclusive expiries. Compare
local expiry to checked head and chain expiry to next inclusion.
Show remaining 144-block gross amounts at that inclusion and separate
journal limits and remaining requests, fees, spend and asset amounts.
Fee and spend share the NACRE ring. Expired and invalidated keys show
zero remaining. This read makes no reservation or balance prediction.
Page space 3 sessions by key ID, including old epochs until revoked.
Return the checked pending recovery or null, not-found for an unknown
account.

wallet/storage-price returns the checked Class D rate per encoded
byte. For holdings, locks and recurring payments require a local
session or training approval naming the account, principal and active
domain. List stakes, names, fungible balances, unique items and asset
definitions held as depositor or authority. Page successful lock and
escrow openings by creator, newest block first. Take exact terms
from the transaction, height from unlock, refund threshold or deadline
and settled from removal by the pinned head. Show live recurring terms
for creator or beneficiary with collected amount, original funding
and separate storage deposit. For schedules show each installment
and total funding. Include stream-open and schedule-open history
entries with payment_deposit in the funding asset under the same
account scope, alongside fees and storage.

For wallet/review-ownership require canonical SignedTx bytes with
one Master action 25–35 at the exact checked head. In a disposable
journal open the next ordinary height including due events. Check
branch, nonce, authority, fee, funding and expiry. Return the simulated
outcome, fee, reserve, action burn and affected records before and
after. Fees on revert or exhaustion are hypothetical. Consume no
funds or nonce. Review again after a scheduled transition lands.

Verify 12 direct proofs at the checked At, including both transaction
paths and the receipt path with the same index and count. For state
authenticate the embedded key and value or absence. Ancestry uses
the selected replay's work and retarget checks. After resolution a
path or commitment mismatch gives valid=false. Keep reference, point,
framing and scope errors separate. Apply 12 §4.1 on import.
For chain/item-proof
check comparison and draw position before narrowing. Use 11 kind 70 for
ItemDispute. verify/dispute is valid only on proven mismatch.
chain/relay-dispute checks locally then relays that public proof and
returns its transport ID without signing or filing a Tx.
Recheck scope and adjudicate each admitted relay in order before
reselection or transport, even without an attached transport.
Record verdicts and exclude proven faults before releasing the
checkpoint hold. A missing transport then gives unavailable. Reuse
an existing verdict without rescoring or charging twice.

For collection use chain/dispute with Submit.at the common parent of
the mined target and replacement. Require the same h and Net, first
transaction, sole action 55, tip=0 and valid_until=h. Check 08 §6.5
including the sibling RandomX check and exact positive signed collateral
on BlockPay + R + tips backed in the parent and available
in the restored grant. Show the target ID, fee, separate ScoreDeposit,
possible payment and loss, origin window and risk of omission. Proof
alone can invalidate a reversible branch. Only a surviving replacement
can pay. verify/block defaults to the node's mode and accepts `sample`
or `all` on validating nodes. Never downgrade checks. With rows verify
the exact 06 mode and any required MiningProof and grant. Sample positive bonds by 06 pair and stratum, check
all at zero or in all mode. Under policy 2 check mandatory positions
even outside sampled pairs and replay standalone repairs in full.
Skip panel checks without rows. Always check
RandomX and auxiliary jobs on validating nodes. Report unverified on a light node or sampler. Do not serve an unaudited
proof as a verified mismatch.

For chain/dispute-review use a principal-scoped imported Tx at the
checked common parent. Authenticate the mined sibling, signed backing
and exact row. Check any sponsor proof and quote fees and effects
for both verdicts. Frame tag 55 by leading u16 and require the form
selected by the target rules. For policy 0 allow ItemDispute 2 up to
2648 bytes in Tx 1. For policies 1 and 2 derive Filing 1 under 12 §4.1
and allow up to 2133 bytes in Tx 2 and 3 respectively. Limit both
forms to 64 siblings. Exceeding either bound gives too-large.
Apply the separate 11 kind 70 limits to public evidence. For collection on
the private terminal sign the reviewed core as Master and queue
one first-position claim on the ordinary replacement. Bind any
separate Master sponsor proof to the same core. Undo effects on detach.

Page live upgrade proposals by bit at the selected point. Return
live or retiring records still at the checked head for upgrade/show.
For signal-window resolve by exact ID on that branch, including after
retirement and bit reuse. Return not-found for an unknown ID. Show
live status, counters, lock and activation. Give the last completed
window's yes and total accepted gain, exclusive end, outcome and any
principal refund or burn. A pre-start supersession has no closed
window. Keep removal height and terminal outcome, distinguishing
timeout from failed activation.

DisputeEvidence is 11 kind 64. Select authority by authenticated handle type.
For direct grants and fixed tab or provider keys require Budget.key_id=0 as unused
and enforce their independent scope.
For sessions zero is a valid key ID and must be checked. Limit paid-check to separately authorized 08
payment to the named checker. No automatic third-party disclosure in serve/check.
Use explicit confirmation for any checker disclosure. Only named local operators may
select trusted sync inputs or publish releases. Upgrade signals change a local preference
only. Show actual signed signals and matching Started proposal IDs at
A and h before submission. Return unsupported before any effect for
network service, requests, private tab exchange or external checks that
require an unavailable 09 §5 transport. This covers serve/start, set-price,
request, check-external and paid-check. Never substitute a public exchange
for a private request. Keep independently authorized non-private
operations, local verification, status, discovery, tab actions, totals,
public transactions, filings and historical settlement available under
their own rules. A transport choice grants no authority to disclose, pay
or sign.
For serve/stop require only the local operation grant, including
in read-only mode. Release the service and model pin. Drain immediately
without private transport. Return accepted=true only if running.
Keep policy, tab keys, records, held totals and liabilities intact.

For serve/tab-keys page the principal's unused public keys in digest
order. Verify each public key against its index digest and exclude
keys named by any tab still present in the selected checked ledger.
Invalidate cursors on index changes. Apply the corresponding filing
record check to exam/posts under 05.

In version 1 of `service/policy.json` the `provider` entry is optional
unless there are operators. Allow independent optional `operators`,
`tabs` and `checkers` lists. Each entry requires a nonempty principal,
network, fork, an accounting grant ID distinct across all three roles,
positive requests and a positive expiry height. Within each list
require unique (principal, network, fork) scopes extended by tab ID
for tabs or checker account for checkers. Apply 14 §6.1 to operator
and tab terms. Each checker entry names `checker`, `disclose` and
optional `payment` with account, fees and positive spend. Reject the
whole malformed policy as unverified. Register grants on start.

When enabled require explicit checker approval.
Missing or substituted checker, disclosure disabled or
payment without its own approval requires human action. A session's
recipient list alone grants no disclosure.

For `serve/request` compute the worst bill at max_tokens output
under 14 §3, rounding up once. Compare that bill alone with
Budget.spend_cap. Require the prior signed total plus the worst bill
to fit the cumulative tab grant and the tab deposit both at the
service anchor and at the checked head. Debit no spend on the request.
Debit the actual bill once on `serve/tab-total`, returning the saved
total without another debit on exact retry.

For policy 2 default purchases use the same stable selection as chat
at the newest checked anchor. Recheck the exact listed Release
before sending. Show protection band, quote, worst charge, deposit,
tab sequence, filing and redemption deadlines and disclosure scope.
Require explicit recent selection even for mixed quotes, independently
of consent to unprotected service. Neither relaxes authentication
or the private transport gate.

Before purchase **and** before disclosure show the selected S, R, profile
compatibility, remaining filing heights, public data, possible fees and
escrow. Require 14 §3 protection or explicit unprotected opt-in. The v1
positional proof excludes missing or unauthenticated material, an empty
output, invalid vocabulary IDs anywhere, absent positions, prompt plus
requested or actual output over 32768 IDs, incompatible Releases, expired
evidence and proofs too large to file. Even a short prompt cannot guarantee
coverage of a malformed response. A signed in-range result with bad cost,
count, stop or reason may still prove a violation. Stronger coverage needs
a new bounded, priced proof under 10. Consent to service alone never
authorizes disclosure or payment. For an admitted challenge show
status 1 for failed evidence conditions, then status 2 if either verdict
exceeds remaining transaction work. Neither transfers challenge escrow
or slashes. Reject malformed transactions and invalid outer authority
at inclusion. List only checked provider announcements under 11 §5
with matching domain and inclusive valid_until at the named checked
tip. Recheck on tip change. Mark discovery advisory and keep relay
announcement kind 60 and its gossip unavailable.

### 2.1 Transaction operations

Each row here takes `{submit:Submit,action:Wire<Action>}` with the
additional fields for disclosure and bounty proofs below. Return Id
synchronously. Require the exact tag shown. Verify nested types against the
complete 08 §6 table and 10/14 records. Use 08 fees even with zero attached value.
Require payer_proof exactly when sponsored, independently signed on the identical Tx
before relay. The CLI may assemble external proofs offline.
Session paths use their own signed Tx flow. H actions require the human path, including wallet/submit.
For 53, 56 and 57 add required field `disclose:true` to the action
operations below. Require local confirmation of public disclosure,
including on wallet sign and wallet/submit with their own schemas.
Construct Tx in 08 order with v=1 (2 under policy 1, 3 under policy 2),
Net for the proposed settlement, the exact submitted actions and memo, and signer
from the authorized session or local human role (Recovery only for 5). Require
Submit.at to identify the checked parent. Bind the participant's matching initial
rule in reveal_auth exactly when required by 08. Check lane<16 before narrowing
to u16. Budget and disclosure are local fields outside Tx. Never rewrite a signed Tx.
At inclusion use 08's closed list of static enum, canonical list,
framing and type checks. Apply remaining field predicates at dispatch.
Pre-fund each step before posting proceeds. Exempt automatic refunds
to the recorded depositor from session recipient checks. Update gross
debit rings only on positive charges. For account closure charge sender
and receiver once at pre-refund encoded sizes. Permit zero remainder.

```text
S wallet/send                 0
S wallet/batch-send           1
H wallet/set-auth             2
H wallet/session-key-add      3
H wallet/session-key-revoke   4
H wallet/recovery-start       5
H wallet/recovery-cancel      6
H wallet/recovery-finish      7
H wallet/close-account        8
S wallet/time-lock            9
S wallet/hash-lock           10
S wallet/claim               11
S wallet/refund              12
S wallet/escrow-open         13
H wallet/escrow-release      14
H wallet/escrow-refund       15
S wallet/stream-open         16
S wallet/stream-withdraw     17
H wallet/stream-cancel       18
S wallet/schedule-open       19
S wallet/schedule-claim      20
H wallet/schedule-cancel     21
S bounty/open                22
S bounty/reveal              23
S bounty/settle              24
H wallet/stake               25
H wallet/unstake             26
H wallet/withdraw            27
H wallet/name-register       28
H wallet/name-renew          29
H wallet/name-transfer       30
H wallet/name-set-target     31
H wallet/asset-create        32
H wallet/asset-mint          33
H wallet/asset-burn          34
H wallet/asset-set-authority 35
S wallet/tab-open            36
S wallet/tab-top-up          37
H wallet/tab-redeem          38
S wallet/tab-close           39
H wallet/contract-deploy     40
S wallet/contract-call       41
H wallet/mining-grant        42
H wallet/mining-close        43
H upgrade/propose            50
H serve/provider-register    51
H serve/provider-update      52
H serve/dispute              53
H chain/dispute              55
H exam/post                  56
H exam/open                  57
```

For the founding safety profile retain these two human filing rows.

```text
H safety/commit(submit:Submit,action:Wire<Action>) → Id
H safety/open(submit:Submit,action:Wire<Action>,disclose:true) → Id
```

Require sole action 58 and 59 respectively, Tx 3 and the checked
proposed parent. Apply the same role to generic signing, submission and
batch expansion. No remote disclosure. Default to offline synthetic
reproduction. Before commitment show the target, author, exact pair,
principal, fees, lifetime, review cutoff, expiry disposition, copying
and censorship risks and any missing evidence. The reservation review
also shows the exact trigger, histories and permanent consequences of
the opening. One terminal decision signs both, and the node holds the
signed 59 privately with valid_until no later than c+32. Only a
successful 58 on the reviewed branch releases the matching 59 to the
producer, starting with the next block. The sender pays a separate fee
and uses the next nonce on the same lane. The named filing budget covers
both fees, two requests and the opening window. Queueing proves no
inclusion. An explicit opening outside this paired flow still requires
a trusted public disclosure review. Refiling changed bytes requires
new approval.

The [automatic report checks](contributor-loop.md#automatic-safety-reports)
may prepare unsigned evidence privately. Keep `safety/preview` and
`safety/prepare` on the human CLI. The training handle has no Master
authority. No standing consent, dashboard, MCP, generic relay, batch,
internal wallet task or dedicated node key authorizes automatic 58 or
59 signatures. An independently authorized external sender originates
its own transactions under 11 §2.2. Peer receipt of already signed
transactions grants no caller access to that sender. Do not add a
signing or submission row. Neither the session mask nor the wire changes.

Unique transfers require H even at tag 0. Keep VM actions 40 and 41
disabled. The H guard still applies to contract deployment. For other
requests reject a VM action anywhere in a batch as unsupported after
scope checks, before role or session checks. Keep invalid-argument for
bad encoding or a mismatched tagged row. Import of Tx or SignedTx with
a disabled action fails finally as unsupported without storing it.
Apply the same refusal to fee, relay and signing decoders.
For an atomic multi-action Tx use `S wallet/actions(submit:Submit,actions:[Wire<Action>,64])
→ Id`, 1–64 entries. Apply the strictest role and sole-action constraints
to the whole list. Require the same extra `disclose:true` for tags 53,
56, 57 and, under policy 2, 59. Reject attempted privilege changes through batching.
Tag 55 must stand alone. Reject other actions beside it as
invalid-argument. A single batched 55 still requires H.

Read private `sessions/policy.json` at startup (directory 0700,
files 0600). Version 1 grants name principal, network, fork, account,
key_id, distinct accounting grant, requests, fees, spend, optional
asset and limit pairs and exclusive expiry. Encode policy hashes as
32-byte arrays. Register in the local journal. Require human action
without exact local approval. Check every recipient and gross debit
against the next height's 144-block limits, adding the sender's fee
reserve to NACRE when self-paid. A missing asset limit permits zero.
Require successful block preview before queuing unchanged signed
bytes. Admission refusal costs nothing. A reverted included action
charges actual units and tip and records only the sender-paid fee
against its session ring.

Preview deferred payments at next inclusion including any storage paid
by the triggering session for a new asset balance. For tags 9–13
return busy on early time-lock claim or hash-lock refund, expired on
missed opening or hash-claim deadline, not-found on a consumed lock
and invalid-argument on missing, unexpected or mismatched preimage.
For escrow release or refund require private Master review of payout,
asset, deadline, fee and storage return. Check direct budget and any
sponsor proof before queuing.

For streams and schedules reserve gross funding in its asset and
storage increases in NACRE. Claiming reserves fees and any new
balance deposit. A sole claim with nothing accrued and unpaid is
invalid-argument. Unknown or removed records give not-found. Keep
tab and recurring actions in separate session transactions. Either
may include transfers. Mixing both gives unsupported before preview.
For Master cancellation show accrued unpaid and unearned return at
next inclusion, separate storage refund and maximum beneficiary
payment through signed expiry. Settle at actual inclusion.

bounty/tokenize encodes plain UTF-8 with the verified 01 tokenizer.
Limit input to 16384 bytes and output to 4096 IDs, else too-large.
Return IDs in order, allowing short sequences. With store=true
require 129–4096 IDs and create a completed job with a canonical 08
BountyTest of one sequence and first=count−128. Apply normal branch,
principal and retention rules. Use the artifact ID as opening
commitment and the exact jobs/read bytes on reveal.

Tags 22–24 accept optional `sender_proof:Wire<Proof>`. With it verify
the caller's session signature under the training policy's bounty
approval. Without it sign only with the node-held key of the matching
wallet session approval. Require Budget.account equal to sender
(permission-denied otherwise) and match principal, network, fork
and key ID before any key lookup. No matching approval requires
human action. This path uses the session's counters and browser
consent without a training grant or training meter.

Sign the Tx ID binding Net, sender, lane, nonce, session key ID,
fees, expiry, sponsor and exact action. Check Submit.at independently
at admission and queueing (stale-reference on change). Use the
parent's upgrade-aware opening ledger for grant, funding and fee
checks, including returned proposal deposits. Reserve opening escrow
and deposit plus the self-paid fee reserve. With a distinct verified
Master sponsor charge only escrow and deposit to the session ring.
Require queue room before signing. Keep admitted bytes and one
queued signed form per Tx ID even across clients.

For a sole authority action 2–8 run the inclusion quote on a copy
at next height. Show the proposed rule, session terms, depositor and
refund, recovery finish and ended epoch or swept balance net of
reserve as applicable. Require Master except for recovery start,
signed by the installed Recovery child from its single-key account.
Wrong role or revocation of another account's live session gives
permission-denied. Early finish, a second pending recovery or remaining
close duties give busy. Keep an already queued finish until due.

For a sole stake, name or asset action check the opening ledger before
quote, signature and submission. Keep separate 14 provider stake
review. Unknown objects or recipients give not-found. Unauthorized
changes give permission-denied.

* For generic stakes reject zero amount, delay outside 1..StakeDelayMax,
  repeat exit or exit at or after 08's E as invalid-argument. New stakes
  from E give expired. Before stored or derived release give busy on
  withdrawal. Show space 8 object ID, delay, release, amount and deposit
  returned.
* For names reject bad syntax or years outside 1..10 as invalid-argument.
  Expiry beyond ten years gives limit-exceeded. Live or grace-period
  registration gives busy. Renewal at or after expiry + NameGrace and
  transfer or retargeting from expiry give expired. Show holder, target,
  expiry, last live and renewal heights and years times NamePrice by
  byte length. Transfer preserves target and deposit. Replacement returns
  the old deposit.
* For assets reject decimals above 18, zero quantity, metadata on
  fungible mint or a unique mint missing metadata or out of sequence
  as invalid-argument. Removed authority permits no further mint or
  authority change. Exceeding supply or item limits gives limit-exceeded.
  Burning above balance gives insufficient-funds. Show space 10 ID,
  kind, decimals, limit, metadata, authority and outstanding amount
  before and after. Separate asset burns from NACRE.

exam/post submits sole 56 ExamSeal by sender Master. Before signing,
check 05 provenance, license, publication rights, novelty and exact
plain-document tokens. Keep the fresh salt and complete ExamPost in
protected local storage. Recompute the digest, tagged 57 length and
deposit locally. Match the 56 fields. Show base, kind, public digest,
disclosed length, exact deposit and terms of public disclosure. Show
the maximum principal burn separately from fees for sealing and opening.
Warn before sealing that omission, failed attempts, duplicate data,
interruption or a base change can cost the entire deposit. No seal
guarantees an opening slot.

Show the four 56 attempts per block, failures included. Recheck
at inclusion. A fifth invalidates the block. No separate trial check.
A successful seal at p binds p+1 even if interrupted. Two trials can
share the four opening attempts.
Show forfeiture at scheduled b and return at b plus seal-time Maturity,
with exact heights once assigned. Recompute on reorg.

exam/open submits sole 57 ExamOpen by the same sender Master with a
separate fee. Resolve the seal Tx ID, match all signed terms and length,
verify c on this branch and require proposed inclusion at c+1..s−1.
Show the full irreversible public disclosure including salt, original,
tokens, license, attribution and report during the seal review. One
confirmation signs both actions and queues the seal. The protected
opening goes to the producer only after c is checked and inside the
assigned window. The sender pays its own opening fee. The pair uses
consecutive nonces on the selected lane. The named filing budget covers
both fees, two requests and the opening window. Explain outcome 1 burn,
outcome 0 return at scheduled b plus seal-time Maturity and forfeiture at
b without completion. A failed attempt can still cost fees. Show one-trial
use and permanent history. Check both receipt status and event under 08.
Apply these reviews to generic signing and submission too.
Keep a reviewed `exam-candidate-<fingerprint>.json` in the private
configuration directory. Require publication review including rights,
family and origin. Keep the report with provenance in the bounded
document. On exam prepare check against the selected chain and return
the seal action, digest, tagged length and deposit. Keep the private
draft by digest. Require disclose=true on generic signing, sponsor
signing and submission. An explicit opening for a separately signed
seal still requires the private review. Refuse an explicit opening
outside the window before showing its material. A changed draft,
missing consent or refusal queues nothing. Bind to the reviewed parent
and repeat review on change. Reconcile disposition after staging or
mining and expose it through exam/post-status.

## 3. CLI and local entry points

Human output by default, --json returns the structured envelope unchanged. Exit 0 success,
1 usage, 2 daemon unavailable, 3 operation error. Local launch accepts --data with a
human-approved root. Omitted start kind selects full. For validating kinds use `--check sample`
(default) or `--check all` to audit every 05 item. Light rejects the flag
and reports Status.check=`none`. Kind `sampler` rejects the flag and
reports `paths`, each configured source and archive/check result,
actual boundary, mode, custody, availability, skipped replay and
any local score checks separately. Keep verified and finalized at the
last independently validated or explicitly trusted boundary. Otherwise report `sample` or `all` and
the 12 trust boundary. Report the RandomX mode independently of
score sampling. These manifest entries have **no daemon HTTP route**.

| CLI entry | Input | Result | Authority and MCP |
|---|---|---|---|
| node start | kind?:Label, relay?:B, home_router?:B, check?:Label | foreground Status, eventual exit | L, host-permitted nacre_node_start returns Job tracking launch |
| node provision | bundle:Text, genesis:H | `{genesis:H}` | host with approved data and import roots |
| mcp | empty | stdio session, eventual exit | local launcher, no recursive tool |
| dashboard | ticket?:B | single-use URL ≤4096 bytes | local principal or AgentHub dashboard.ticket, never a generic tool |
| agent | agent:Agent | Job | T, nacre_work_agent_start launches separate process |
| wallet create | empty | Account | human CLI, entropy and phrase on private terminal once |
| wallet restore | backup?:Text, scan?:U | Account | human CLI, prompt privately for phrase and required passphrase |
| wallet create-account | label:Label | Account | human CLI, 09 gap and derivation rules |
| wallet backup | path:Text | Ack | human CLI encrypted descriptor and wallet backup |
| wallet export-key | account:H, path:Text | Ack | human CLI encrypted export only |
| wallet unlock | seconds:U | Ack | bounded human CLI signing context |
| wallet session-key-new | account:H, key_id:U | Wire<PublicKey> | human CLI, writes a fresh 09 session seed to `sessions/key-<account>-<key_id>.seed` without replacing one, public output only |
| mining key-create | empty | Wire<PublicKey> | host setup only, 09 isolated local signer, public output only |
| mining run | payout:H, grant?:H | foreground MiningStatus, eventual exit | host-configured local service, no MCP or remote launch |
| wallet training-grant | `anchor:H, start:N, trial:N, author:H, delegate:Wire<Key>` | `Wire<Sig>` | human CLI only, 06 nonspending grant |
| exam prepare | candidate:H | ExamPrepared | human CLI, protected draft |
| exam open-seal | seal:H, submit:Submit, disclose:true | Id | human CLI, protected draft |
| wallet sign | `tx:Ref<Tx>, disclose?:true` | `Wire<Proof>` | human CLI primary or recovery, reviewed locally |

For plain `node start --data PATH` first request node/status as the
selected CLI principal over the root's private endpoint. On success
report the existing writer and return. Propagate a scoped refusal.
Launch on a missing listener or explicit node options subject to
admission. Under policy 2 require the §4 one-use approval in the
separate pre-daemon launcher as well as inside the node on every
platform. Bind the executable, arguments, data directory, domain,
checked identity and capabilities. Host permission alone cannot
launch. Without an independently verified decision use the trusted
local human channel or refuse. MCP launch
returns a writer admission job. Reject relay launch as unsupported
before starting a process or job, after checking launch permission.
Home router mode defaults off. An explicit `--home-router` or local
option takes precedence. Otherwise use `NACRE_HOME_ROUTER` or, if
absent, `TRAC_HOME_ROUTER`. Only `1` and `true` enable it.
Limit to 32 peers and
three simultaneous connection attempts and disable random-port
hole punching. Leave ordinary options unchanged when off.

On Windows require the bundled transport. Pass only SystemRoot
and the launcher's temporary directory as TEMP and TMP to launch
observers and workers. Use private scratch outside approved roots.
If a worker exits before readiness persist its reported failure or
typed exit, otherwise unavailable. Bind status by file identity
and digest. Never replace worker status. Settle and show the failure
in progress even if status storage fails. Return the transport child's
shutdown reply after network, follow and service drain. If the miner
and transport shutdown both fail in `mining run` on Windows, report
the transport failure first. Unix ignores the child's shutdown reply.

For every command open input paths and approved roots without
following links. Refuse a Unix symlink or Windows reparse component
as `unverified`. Never approve a link with `approve-dir`. For export
destination components use `invalid-argument` for either kind of link
and apply the parent checks in [02](02-manifest.md#local-f32-exports-and-slices)
and 12 §5. A Windows Redirection Guard refusal (OS error 448) always
gives `permission-denied`. Preserve the original cause, identify the
junction and policy and explain that the target directory or an
administrator-created junction is required. Do not bypass the policy.

For `node provision --data PATH --bundle MEMBER --genesis HASH`
use a relative directory under the approved import root and an
independently trusted Genesis ID. Require data and import directory
identity pins at approval. Use device and inode on Unix or decimal
volume serial and 32 lowercase hex file ID digits on Windows. Renew
path-only approvals with approve-dir. Check pins before writer
admission and reload approvals and recheck roots and member at
publication.

Under the writer lock require a private empty root. On Windows allow
only the writer's `grants/daemon.lease` and deny delete sharing on
bound components. Rebuild genesis and rules from `genesis.nbe` and
`parameters.nbe` against the pinned documents. Verify the three
01 artifacts under `tokenizer/` and retain the license. Check and copy
reachable catalog objects under `objects/` by lowercase hex ID, at
most 262144 objects and 1 GiB. Flush a private exclusive stage and
its contents, close its handles and publish as `initial-inputs` by one
same-volume no-replace rename. Occupancy gives busy. Remove only the
current failed attempt's stage. Leave abandoned stages for verified
local cleanup. Return the checked Genesis ID. Prefer installed inputs
when present and retain support for flat roots.

For human signing, submission and history choices require a private
foreground terminal. On Windows require continuous attachment to the
same console without cancellation, with the same input budgets and a
24-hour interaction bound. Interrupt ends the unlock hold immediately.
Also end it on a submitted line containing Ctrl+C, Ctrl+D or Esc.
Without a terminal return human-action-required. A history choice
requires the stopped node and holds the archive writer lock throughout
review and final recheck; a live writer gives busy. Every other human
command holds the lock of a stopped node the same way. While a node
holds it and answers on the private endpoint, inspect the archive
beside the writer and ask that node, by `chain/block` at the inspected
head, whether it still serves that head on its branch. Pin it only
then. A node that changed its head during the inspection is read again,
at most three times; otherwise give stale-reference. Queue writers and
the producer's pruning share one queue lock (a flock on the queue
directory, a lease beside the data lease on Windows), waited for at
most 5 s before busy.

Import Tx and SignedTx under the CLI principal at the checked head.
Use typed references for quotes, signing and submission. For estimates
use maximum Master proof size, checked rate times unit limit plus one
tip, action burns and positive deposits including initial authority.
Exclude refunds. Refuse actions outside the available dispatcher.
Resolve the signing key from the checked rule and reveal the required
first-use rule. Verify any sponsor proof on the same core before
sender signature. For generic submission assemble proofs around the
unchanged core and import the signed object. Check the direct budget
at next inclusion including fees, deposits, rent and NACRE principal.
Verify complete signed bytes before committing to the bounded private
queue. A confirmed retry may reuse a queued copy for the same core
and payer proof. Acceptance is pending until checked inclusion.
Preview queued payments together, preserving separate previews for
anchored claims and exams. Remove included and expired copies.
Window-bound filings (pledged registrations, exam seals and openings,
safety reservations and openings) keep the last height that can
include them (registration c, s − 1, valid_until) instead of the
reviewed parent. Recheck each at every candidate parent and skip one
whose window or checked predicates do not hold there. Remove one only
after that height or once it is included at or below the final
height, so it survives new blocks, reorgs and restarts. The queues
stay capped.

For `node finality-recover --history <At>` require complete inspection
under 12 §4. Return not-found without a stop and stale-reference if
the supplied point matches neither retained tip. Show kind, pin, shared block, any fault, both
tips, chainwork, blocks beyond the shared ancestor and reversals.
Only the complete lowercase chosen tip ID confirms. Otherwise return
cancelled without recording. Persist for next start under 12 §4.

For upgrade inputs use private `governance/stage/<kind>-<id>.nbe`
with 11 kind, lowercase ID and both directories 0700. On startup move matching typed bytes
to `upgrades/`, retaining mismatches in place. Recheck on use.
Before posting tag 50 require an open window, first branch appearance
including terminal records, free bit, no locked successor, at least
10000000000 spendable principal and the complete staged closure under
predecessor rules. Missing objects give missing-data, repeated ID
stale-reference and short funds insufficient-funds. Show terms, size,
support, principal and fee ceiling. Refuse sponsor, payer proof and
memo. Sign the exact Tx under Master and queue as
`governance/queued-<tx>.nbe` until checked inclusion.
Stage only kinds and predicates defined by the predecessor.
For typed guards and tool targets verify versioned token witnesses
on all reachable paths. Apply the decoded byte limit across spans
per non-stop turn. Require no reachable success from a graded
distractor. Preflight admissible target ranges and worst migration
panels, then charge actual work at activation. Distinguish a known
transition failure at the actual parent from missing support (stop)
and missing data (pending).

For `mining key-create` take the running publisher's exclusive
mining-directory lock on Unix or its `miner-owner` lease on Windows.
Return busy while a runner or another creator holds it. On Windows
durably replace the mining identity and then flush the data root.
Then ask once on the private terminal whether the host's OS-protected
store keeps the key (09 §4). Yes seals both seeds under a name bound to
the data directory and the public key and writes
`mining-host/signer-custody-v1.nbe` (backend, name, sealed bytes); any
other answer removes both. A start opens the store only when that record
names the same store, directory and key, and never prompts. Without it
only the foreground start asks for the password.
Flush the mining host directory on grant publication.

Use the protected host configuration in 12 §2 for mining run and
automatic restart. Resolve payout to the fixed account bytes on a
checked validating node. Without a configured grant use keyless
work only. For backed use
enroll the isolated public key with wallet/mining-grant once.
Use 09's dedicated signer. Never supply an existing wallet key or
reuse the mining key in any other role. Show
domain, owner, key, storage, fee and non-replenishing limit at setup.
Bind the confirmed Tx ID in local configuration. Only the human
wallet may fund or close. Require the exact checked Submit.at and
one private terminal confirmation. Refuse any existing grant on
the payout, a wallet key or a previously enrolled fingerprint in
`mining-host/enrolled-v1.json`. Keep signed bytes in
`mining-host/grant-tx-<id>.nbe` and queue them for the producer; the
queue keeps exact 42 and 43 Txs. Release the host, then report the Tx
ID only once the running node's chain includes it (`chain/tx`). Give
expired once its head reaches the Tx's `valid_until` and
filing-unconfirmed without a running node. Close revokes while locked, refuses
repeat close until the last return and then returns principal and
deposit. No automatic Master or per-block human interaction.

Rebuild each candidate on the checked parent and work key. Replay
all transactions, publications, edits and rows on both endpoints,
resulting state and payout. Independently validate pool templates
including package length and part root. Refuse missing or stale inputs.
In backed mode check the pinned live grant, available principal and
sign only the exact 09 score-attest locally. Use no key at zero.
Search the complete header under 06. Rebuild and recheck on any
non-nonce change or reorg. On exhausted or unusable authority warn,
stop backed signing, and continue eligible keyless mining to the same
destination. Drop the signer until a fresh unlock at the next start,
from the store or the private terminal, including on an expired
allowance or failed proof verification.
Keep monitoring reversible grants even when signing stops. A new
grant requires explicit configuration. Never select one by payout alone.

For training-grant resolve the active 10 Net and 06 work-only trial.
Bind (v6, Net, A.id, a, j, author, delegate Key) under 09 training-delegate.
Reject an unresolved split, wrong anchor, inconsistent start or paid trial.
All secret entry uses private terminal or credential device. Never return phrase,
passphrase, private keys or unlock material in JSON, arguments or MCP. Use 09 encrypted
backup format for key export including required derivation metadata. Warn if recovery
requires external credentials. No later phrase-display command.

Explicit aliases map to the same operation and permissions. `node peer add` = node/peer-add,
`wallet lock` = wallet/time-lock, `wallet vesting` = wallet/stream-open,
`wallet swap-open` = wallet/hash-lock, `wallet swap-claim` = wallet/claim,
`wallet swap-refund` = wallet/refund. Use a user-chosen endpoint for the counterchain.
Show work-chain delay, reorg and counterparty timing risks independently
of improvement frequency. No automatic external-chain signature.
`model diff <x> <y>` binds from and to. `--at` binds source, `--to head` selects head,
`--format safetensors|gguf|fp8` maps to 12 codec, `--fit` decimal GB, `--experts`
and `--domain` select mutually exclusive slices. Use 12 tags 0 safetensors, 1 fp8,
2 gguf. Export.codec takes the same three lowercase names. Return unsupported
for the two reserved codecs while disabled under 12 §5.
Convert GB to whole bytes by exact multiplication by 1000000000, rejecting
fractions of a byte and overflow. Omitted slice flags select Full. Follow selects exactly one of head,
positive every or positive gain. Follow the selected branch under 12.
`upgrade reject <proposal> --at <At>` at the activation parent checks
the full selection and shows the parent, old and new domains, discarded
work and unpaid service. Require human confirmation of the full lowercase 10
split digest, expired training, pending payments, tab totals requiring
new signatures and the new domain. No silent switch through MCP.

### 3.1 Starting on a replacement network

After founding network 1 and verifying its export, write
`packaging/replaced-networks.json` outside the revision inputs
(`founding.md` and 00..15 under 16). Embed it in each attested
executable. Require `version` 1, `network` 1, the asset release
`tag`, `source_revision`, current `genesis`,
`bundle_bytes`, `bundle_sha256`, `inventory_bytes`, `inventory_sha256`
and `replaced`, a unique list of earlier Genesis IDs excluding the
current one. Each maps directly to this target. Require full 64-digit
lowercase hex hashes. Never take pins from a download or peer.

1. Keep attach and guarded stop rules. Only local `node start`
   (including AgentHub) and `mining run` may switch. Check the
   approved data identity. Recover any switch first under the writer
   lock. Before loading rules, decode just the installed Genesis
   exactly, including on flat roots. Require any archive identity
   to agree. Start normally on the current ID.
   Refuse any other ID outside `replaced` with `wrong-branch` and
   “This release does not replace the network in this folder.”
   Leave it untouched. Never infer replacement from a startup failure.
2. For a listed ID hold the writer lock through startup. Recheck
   identity and require proof of no outstanding duties. Record the
   switch in the private data root. Automatically obtain
   `nacre-network-bundle` and `nacre-network-bundle.inventory.json`
   from `network-<genesis>/` under the pinned import root or, if absent,
   by bounded credential-free HTTPS from the tagged project release
   where permitted. If neither is available return `unavailable`.
   Check both exact lengths and SHA-256 digests before parsing.
   Accept only the inventory's regular files once each under
   `founding/`. Check paths, kinds, lengths, digests and source revision.
   Stage as for provision, rebuild and verify the target Genesis and
   check capacity before moving anything. Failures here leave the
   old installation intact. Manual provision still requires an empty root.
3. Keep the data directory itself, host approvals, grants, mining
   settings, grant usage and limits, wallet and node keys (including
   `keys/`, `sidecar/keys/`, session and mining signer custody).
   Preserve existing `training/policy.json`, `contributor/source-policy.json`,
   `contributor/control.json` and `contributor/sources.json` byte for
   byte. Require owner-only directories 0700 and files 0600 or
   protected owner-only Windows ACLs. Refuse links and substitutions.
4. Create an exclusive private same-volume sibling
   `nacre-retired-<old-genesis>-<nonce>`. Recheck approvals and identities.
   Flush the stage, sibling and a private plan in the data root
   binding both IDs, pins, directory and entry identities. Move old
   inputs to the sibling first, then all remaining network state,
   including history, checkpoints, jobs, queues and caches. Never
   delete or overwrite the sibling. Publish preserved files, then
   the new `initial-inputs` last. Use no-replace renames and flush
   both parents after each. Block all other store access until the
   installed target is reverified and completion is durable.
   Without a durable plan retry preparation.
   Otherwise finish it on restart by matching each entry at source
   or destination. Refuse ambiguity. Never open a mixed store.
5. Start from the new Genesis with fresh sync. Carry over no balances,
   signatures or on-chain authority. Resume the configured miner or
   the dashboard start saved for this path once ready under 12 §2.
   A saved stop stays off. Recheck any backing on the new ledger.

During the switch keep the initiating start in the foreground. Show
“Moving to the new network. Your keys and settings will stay here.”
on stderr and in the dashboard launcher. Concurrent starts, `node status`,
`node stop-check` and `node stop` return `busy` (`ok:false`, exit 3,
no deadline). An error never permits a stop. Report success only at
normal readiness. On the first successful run show in `Status.warning`
and on Home “Moved to the new network. Your old chain is saved
separately. Balances do not carry over.”

## 4. MCP and spending

Use `nacre mcp` with rmcp over stdio. Attach to the selected running daemon. Report
unavailable if absent except for the host-permitted launcher. Return structured JSON and
a short redacted summary. Resources are `nacre://manual`, `nacre://contributor-manual`
and `nacre://status`. The same contributor manual is available to every contributor.

Under policy 2 admit independent incoming MCP and hosted operations
without individual review only on an explicit read allowlist.
Default to chain/head, model/info and model/versions restricted to
authenticated, scoped, already checked local public data, without
jobs, fetches, private content or mutation. No inheritance from a
tool annotation, prefix or nested call. Refuse unknown or disabled
routes without dispatch. Treat unclassified operations, launch,
local changes, protected reads, signing, spending, disclosure, jobs,
cancellation, publication, service obligations and each batch member
as sensitive. Expand aliases, nested actions and signed submissions.
Apply the strictest role to the request and all sole-action limits.

1. Authenticate attachment, client, domain and checked point. Validate
   schema and references. Resolve the canonical operation, defaults,
   destinations, ordered arguments and each object's type, digest,
   length, branch and content. Verify scope, enabled profile, live
   consent, roles, grants, deadlines and cumulative budgets before
   review. Preserve every human-only restriction on all routes.
2. Compute an unsigned preview from checked local data. Show effects,
   arguments, recipients, maximum debits per asset, fees, deposits,
   burns, liabilities, disclosure and deadlines. Decline missing
   inputs without fetching. No signer call, temporary signature,
   reservation, counter debit, job, queue insertion, effectful traffic,
   disclosure or process start. Redact pending and denied summaries.
   Keep raw triggers and proofs awaiting disclosure out of summaries,
   logs, errors and telemetry.
3. For an admissible request bind one review to principal, client,
   attachment, grant and consent IDs, Net, genesis, exact checked point,
   rules, operation, original request bytes, resolved terms and objects,
   ordered members, effects, recipients, caps, disclosure, expiry and
   fresh nonce. Present consequences independently of untrusted text.
   Require an authenticated affirmative human decision outside chat.
   No flag, bearer, caller receipt or preview establishes approval.
4. Before signing or acting revalidate every binding, live permission
   and remaining budget. Atomically consume the single-use decision
   for that request and record the attempt before executing once.
   Invalidate on change, restart or revocation. Never replay a decision
   after a crash, concurrent use or ambiguous retry. Reconcile signed,
   reserved or queued effects before fresh admission. Recheck permission
   at each job phase. Preserve separately approved non-chat mining and
   its risk limits without new approval per nonce or block. No chat
   request can enter that path.
5. A host-written `agent-standing.json` may stand in for steps 3 and 4
   for one principal and client over `work/build`,
   `work/commit-prepare`, `work/commit`, `work/reveal`, `jobs/import`,
   `bounty/open`, `bounty/reveal` and `bounty/settle`, until an optional
   expiry the person sets (16 "Admission and launch"). Every other check
   and limit still applies. Read it at start, refusing a malformed file,
   and again per request; an unreadable file grants nothing.

- Restrict handles to named actions and job ownership. Human CLI alone controls entropy,
  master proofs, sponsor signatures, auth and recovery, account grants, session limits,
  revocation, key export and split decisions. Use the separate estimate operations for unsigned
  preparation. H routes cannot authorize a signature remotely. Never accept an asserted “human” flag.
  A signed submission conveys existing authority only. Never hand a master unlock to
  the daemon API, MCP, dashboard, background worker or agent. Keep
  mining configuration and the mining signer inaccessible to all those
  interfaces. The dedicated host miner has only the §3 capability. On relay through a
  nonhuman handle require a matching bounded signing scope, recheck every nested action
  and reject master-only effects even if a signed file is available. The only exception
  for a separate Master proof is a matching sponsor on a bounded sender operation.
- Mark every operation that can charge, lock, pledge, grant, burn, sponsor, claim,
  accept service liability, sign a total or spend in background as money-sensitive.
  Require a matching on-chain 08 scope or the exact 14 tab/provider delegation and
  additional AgentHub consent and limits when hosted. If no bounded authority exists
  return human-action-required. No fallback to a stronger key. Confirm branch, principal,
  recipient, asset, maximum amount, fees, deposits and deadline before commitment.
  Bound cumulative job expenditure including sponsorship, retries and separate endpoint
  charges. Enforce each asset's 08 ring independently. An off-chain tab total can only
  bind its locked funds. Use 14 serialization and recheck consent per acknowledgment.
- For T check 48/49 in their 06 contexts. Show A.id, a, j, c, s, f and
  b. Show the local EditPayload ID, public declaration and hidden
  binding, copying risk, exclusive author turn through b, stamp and
  exact fee. Use work/commit-prepare for local preparation before
  external signing. Store salt and payload together before transmission.
  A relay of signed bytes never needs the salt at enrollment.
  Default expected to None. For Some show the predicted final
  manifest at b−1 and required first position at b to author and payer.
  Identical models and unchanged carries match. Keep provisional
  inputs separate from Select and Release. Show the single payee and
  private settlement risk. Before signing show the number of known
  live attempts and total burns at risk on a missed prediction,
  including the proposed attempt separately. Deduplicate by signed
  ID. Use the group's recorded dependencies, mark unknown coverage
  and distinguish certain mismatches from possible losses. Include
  07's upper bound. Offer a separate independent registration or
  periodic fresh start where exact input is unnecessary. Require
  its own permission, free author turn, budget and stamp. No automatic
  fallback signature. No provisional exchange grants signing rights.
  Register at a..c. Show preflight at a and actual enrollment burn,
  irreversible on that branch even on omission, cancellation or failure.
  Later compatible openings may land alone. No second charge. A
  human-created TrainingDelegate grant covers only the bound work-only
  trial. A human may supply an already authorized training submission.
  Neither path bypasses hosted approval of other costs. Wait through
  s+K and check the delay and draw before revealing for b. Bind and
  display the exact seed, View and Draw ID. Verify and sign the salt
  and payload ID together with that draw and registered ID. Require fresh authorization
  on any different draw. Rollback cannot recall disclosed bytes. Show the
  ordered structural list, signed rebase permission and the risk that
  ordinary Replace overwrites newer values. For neutral rebase show
  which live writes must stay disjoint and the post-growth gap. Default to false. Require explicit
  consent for true. Show the pool payee and any separate internal
  agreement. Allow draw-bound release before the parent lands. Recheck
  intervening writes, position and P.model at landing. On mismatch
  omit that attempt, warn about later predictions, recheck each and
  keep their existing deadlines and burns visible. A different
  win can make this attempt stale. Expiry or transition ends it. Never
  silently rebase, re-sign or substitute another window.
- For the founding safety profile retain the direct work/commit and
  work/reveal path with signed version 8 records. Under
  [16](16-safety.md#edit-claim-and-wallet-review) an installed author
  session with 47, 48 and 49 may pledge, commit and reveal, including
  a repair, without another human step. A Master pledge and its repair
  submission require the human path. No MCP pledge, repair submission
  or protected opening disclosure.
  Show author and sponsor, exact burn, pledge, omission and acceptance
  return dates, private payload binding, mode, possible forfeiture,
  installment dates and stale-prediction risk alongside the trial,
  draw, landing, expected parent, rebase and Copy exposure. Work-only
  locks principal even with a nonspending delegation. Renew approval
  on any changed commitment or draw.
- Persist protected edit and exam opening material, submission IDs and
  progress before transmission. On stop, cancellation, reorg or restart
  retain obligations and alert the operator. Report busy with the nearest
  pending Deadline, or null until assignment. Expose all in history.
  Recheck branch, window, inclusion, consent, budget and authority before
  resuming. Never silently abandon a reveal or publish a secret on retry.

Use private `training/` under the approved root (0700, files 0600).
Use lowercase hex IDs in filenames and 32-byte arrays for JSON
hashes. The version 1 `policy.json` holds optional payout and grants.
Each binds principal, network, fork and ledger account to distinct
work and filing IDs, requests, expiry, fees, device_millis and
optional build_payload, opening_millis, bounty and period. Revising
original ceilings requires newly approved IDs. Dedicated training
grants also accept `objectives` and `reporter` under the
[work selection](contributor-loop.md#work-selection) and
[reporter authority](contributor-loop.md#reporter-authority) rules.
The latter binds accounting and an independent sender. It supplies
no wallet permission. With period (blocks,
chosen by the person) requests, fees and device_millis are an
allowance per period instead of a lifetime total: at the first head
of each period record the grant's usage in `periods.json`, one entry
per periodic grant ID, and allow that usage plus one allowance on the
same IDs. Provision a periodic grant without a lifetime total.
Register every approval file's grants at start and again at each
published head, so a new grant applies without a restart; a grant
whose terms conflict with its registered ones keeps those and does
not block the others. Use node/principal's work
account for work budgets and the reviewed ledger account for filing.
The optional bounty grant gives id, key_id, requests, expiry, fees
and spend. Wallet relay and bounty operations use only the applicable
payout and bounty policy. An absent policy supplies neither.

For dedicated standalone grants apply the [work switches](contributor-loop.md#work-selection),
[verified build](contributor-loop.md#verified-local-build) and
[filing gates](contributor-loop.md#evaluation-and-filing). For fetched
transform 2 also apply [fetched input limits](#fetched-input-limits).
For other grants work/build takes the approved `build-<payload>.nbe`
under the inert profile only. Require an inline script recipe with no external data,
probes or log. For work/agent-start allow inert or an explicitly
reviewed profile runnable by the principal under §7. Apply its
admission, debit, isolation and drain rules. Refuse unlisted or
unauthorized profiles before debit.

work/commit-prepare uses the principal's verified build at
the checked head, for a start at next height. Author and payer are
the grant account. Check scope, declaration, frozen terms and funds.
An enrolled or locally held turn gives busy. Before drawing salt
require an approved opening_millis no larger than device_millis.
Absence requires human action. Insufficient time after usage and holds
gives limit-exceeded. Draw fresh salt, bind the hiding hash, enforce
the record bound and try stamps under the live rules within the
remaining approved work and time. Retain the 2^22 attempt limit for
the inert profile. Exhaustion gives limit-exceeded. A fresh
preparation draws fresh salt. With `sign`
absent or false return null commit and authority and sign nothing.
With `sign=true` use only the authorized installed session. Return
the signed commitment reference and exact authority suffix. Recover
the same durable intent on retry. For the dedicated grant require
`sign=true` and the current bound gate before signing. For work/reveal
accept exactly the opening and payload pair or the commitment ID
alone with its protected handoff and installed session. Both require
the filing budget and full checks. No extra signing authority follows.
An explicit expected predicted parent is signed into the core before
stamping and saved with its opening. repair_only requires one; a
prediction other than the checked model at the head cannot land at
position zero and gives stale-reference. A repair names no bounty and
opens with zero signals, so it files without a person.

Durably replace the one prepared record per principal under 12 §2
before replying. Show CommitPrepared including exact core, initial
rule requirement, stamp, rebase and register_by=c. Never return the
salt. For the dedicated service retire an older preparation only after
[reconciliation](contributor-loop.md#node-refusals) proves it unexposed.
Otherwise a new preparation supersedes an older unfiled core. For
work/commit supply prepared and authority together or omit both for
an externally provisioned commitment. Append only the counted
AuthorityContent and sponsor flag to the prepared core on earlier
profiles. Policy 2 requires the complete signed 06 record including
the independent risk_auth authorized under 16. Require
commit to identify the resulting signed bytes and length. Recheck
grammar, trial, turn and producer preview.

Use the following handoff files for the exact ID at admission and
execution. Check the same bindings on externally provided files.

* `commit-<commit>.json` records principal, filing grant, start, fee,
  payload, payload_bytes and opening_millis. Pair `signed-<commit>.nbe`
  with `protected-<commit>.nbe` containing 32 salt bytes, little-endian
  u64 length and payload. Seal the handoff in obligations and journal
  exposure before queuing. The isolated opening signer reads the
  protected handoff locally.
* `reveal-<opening>.json` records principal, filing grant, device_millis,
  verifier work, scratch and complete review. `opening-<opening>.nbe`
  is the signed Reveal. `proof-<opening>.nbe` holds anchor, little-endian
  u64 start, trial and draw height, draw block, seed and DelayProof
  in order. Verify draw, opening, live authority and review. Reject
  an already recorded (commit, draw) before restaging. Sync opening
  and directory before recording disclosure. Staging permits no
  transmission. Failure before the decision leaves a first attempt.
  Missing staged bytes after decision keep the attempt consumed.
  Report `opening-missing` and require review. Never restage silently.

Use the review alone to reject a new filing as expired when next
height exceeds the known close, before reading signed or protected
bytes. Unknown or future trials give not-found. Return CommitReceipt
or reveal ID synchronously after filing. Allow 90 seconds for reply
headers plus five per started MiB referenced, capped at 250 seconds.
Allow that cap also for filing attachment. After sending, a timeout
or closed reply stream gives filing-unconfirmed,
including EOF inside the status line or a header line. A complete
line without CRLF or a head exhausting the 16 KiB limit is malformed.
A duplicate active enrollment or disclosure for the principal gives
filing-in-progress before a second reservation (HTTP 409, CLI exit 3).
For either code
consult work/release-status by signed commitment ID.

### Local edit size

Apply one size calculation to inert and verified builds, import,
work/check-local, preparation, enrollment and protected opening on every
platform. The JSON limit covers envelopes and references. No fixed local
byte constant applies to the referenced EditPayload. For L exact encoded
bytes require all three conditions together.

* L fits the checked 04 PayloadBytes and remaining 06 PayloadBudget,
  block and package space. For a prospective start use the selected
  checked point as anchor and price the edit alone. For an existing
  trial use its frozen terms and the 06 landing minima on the checked
  parent. Apply the one-unit test for zero-bond production. Repeat
  on the actual prefix. A withdrawal of capacity cannot change the
  signed length, authorize a substitute or erase a disclosure duty.
* Peak storage fits the operator's remaining storage allowance and
  available space on each volume. Include staging, retained inputs,
  jobs, outstanding duties, both sides of atomic replacement, protected
  records, sealing overhead, temporary files and scratch.
* Peak memory fits the configured and currently available memory after
  reservations. Include simultaneously live inputs and copies, decoded
  arrays, application and scoring workspace, output and sealing buffers.
  Stream reads, hashing and writes in bounded chunks. Reserve any
  unavoidable full buffers before allocating. A streaming transfer need
  only reserve its actual working set.

Use the tighter applicable host, grant and job allowances. Check before
debit or allocation and again at execution, publication and reopening.
Use checked u128 counts and 00 scaled comparisons. Check u64 lengths,
host conversions, offsets and sums before use. Verify a pinned private
file's length, exact EOF, owner digest, declaration and receipt scope.
Reject a changed file or point. The protected portion takes exactly
`32 + 8 + L` bytes. Account for the prepared record's header, review,
core and any signature separately. Never subtract framing from the
network payload allowance. Keep independent bounds on proofs, metadata,
reviews, recipe inputs and JSON. Preserve prior durable records on failure.

Report an oversized encoded payload as `too-large`, a local reservation
shortfall as `limit-exceeded` and unavailable measurements as `unavailable`.
Keep size, resource and validity failures distinct. Retain the checked
point, lengths and limiting resource in private diagnostics. Disclose
no payload contents or protected fields. This local policy changes no
wire encoding, registration rights or validation limits.

### Live edit capacity

`work/edit-capacity` returns one private, unpaged estimate for
[unattended inspection](contributor-loop.md#edit-size-and-delivery).
Require the scoped standalone CLI and its live dedicated training grant.
Match `work` and `filing` to that grant's two IDs for the attached
principal and domain. Derive the self-paying account and eligible installed
session as for preparation. Never select another principal by ID. The
read signs nothing, creates no job, reserves nothing and debits nothing.
Keep the result out of public metrics and the default read allowlist.

Under admission pin the published checked head equal to `at`, its replay
state, active rules, Pool, parameters, layout and 02 Release. Take the
grant, usage, holds, delivery route and [local sample](12-node.md#6-capacity-planning)
in that view. Apply §4 lifetime or period ceilings with the registered
IDs. Recheck publication and authority before returning. Use
`wrong-branch` for a different point (including a replacement at equal
height), `not-found` for no next trial, `missing-data` for missing history,
`unverified` for inconsistent bindings and §1 access and resource errors.
Return no partial document. Use `unsupported` for a profile without these
prices, including the scheduled policy 1 bands.

Return `version` 1 and `phase` `"next"`. Set `point=at`, `rules` to the
effective RuleSet hash and `release` to **164 lowercase hex digits** of
the entire 82-byte NBE Release for that point, including its manifest ID.
Resolve the 06 trial opening on anchor A = point. Price one registration
alone in its group. Separately price the edit alone with P = A, no
other proposal members, tips or coverage page. This registration
preflight promises no place, backing or terms at
the future landing. Apply [Local edit size](#local-edit-size) and
`work/check-local` to the actual build, then recheck the signed lengths,
route, funds and all live and frozen limits at their prescribed phases.

Use the four `capacity.next.<axis>.coefficient` and `.exponent` pairs of
`compute/budget` at A, derived directly on this pin. For `score`, `data`,
`positions` and `registration` use 06 ScoreUnit (raw work), PayloadUnit
(bytes), PositionUnit (positions) and Registrations (records)
respectively, each positive, with its own delivered exponent through A.
Write S, D, Pn and R for the four **multipliers**
`2^exponent` alone. Compute limits mathematically under 00, including
division and minima before projection. Emit an allowance above u128 as
`2^128−1` for comparison with representable charges. Preserve the exact
pairs, wire widths and checked arithmetic on actual sizes and costs.

The following tables define the closed `EditLimits` and `EditPrices`
objects. All fields are required. Use A (unsigned decimal strings)
unless marked U, N or B under §1. Bytes include NBE framing except
where the owning format counts content only.

| EditLimits fields | Inclusive allowance for each field |
|---|---|
| `payload_bytes`, `block_payload_bytes` | 06 PayloadUnit × D per payload and remaining in the block respectively |
| `values` | floor((PayloadUnit × D) / 4) F words including factors and scales |
| `products`, `block_products` | 06 ProductUnit × D per edit and remaining in the block respectively |
| `cells`, `structural_cells`, `rank` | 04 Cells, StructuralCells and Rank respectively × D. Encoded rank still fits u32 |
| `operations`, `uses`, `declaration_bytes` | 04 Operations, Uses and DeclarationBytes respectively × R |
| `declared_uses` | Same as `uses`. 06 Registration and admission step 6 gives no additional Use allowance |
| `positions`, `raw_bytes` | 06 PositionUnit × Pn and that many × 2 × 262144 bytes under 02 |
| `recipe_bytes`, `data`, `requests` | 04 RecipeBytes, Data entries and Requests IDs, unscaled |
| `text_bytes`, `locator_bytes`, `settings_bytes`, `ref_bytes` | 04 TextBytes, LocatorBytes, SettingsBytes and RefBytes, unscaled |

| EditPrices fields | Value at the pin |
|---|---|
| `policy` (U), `start` (N), `trial` (N) | Pool.policy, a = point.height + 1 and j from 06 Trials |
| `slots` | 06 delivered landing slots at A with the 16 work and byte divisors where applicable. Enforce Winners × R separately |
| `registration_slots`, `registration_bytes` | Registrations × R and RegistrationBytes × R for (a,a), including the separate group count in the byte budget |
| `authority_bytes`, `reveal_bytes` | Unscaled 06 AuthorityBytes per content and RevealBytes per signed opening |
| `commit_overhead_bytes`, `registration_overhead_bytes` | Signed commitment outside the declaration, then that amount plus the minimal count for one record |
| `commit_bytes`, `signed_commit_bytes`, `signed_reveal_bytes` | Effective signed record ceiling, bounded commitment and bounded Reveal lengths below |
| `header_bytes`, `header_limit` | Encoded header including any MiningProof, and 06 HeaderBytes |
| `body_bytes`, `body_limit`, `block_limit` | Framed body bound, 06 BodyBytes and BlockBytes for this preview |
| `coverage_bytes`, `coverage_limit`, `package_overhead_bytes` | Zero supplement used, independent PayloadBudget for a 16 supplement (zero without that format), zero detached bytes besides this payload |
| `historical_service`, `historical_job`, `promised_work` | Raw work V, B and promised(A) below |
| `forward_limit`, `regular_work_remaining`, `total_work_remaining` | Raw work budget(S,A), regular budget and ScoreBudget respectively. All three coincide for this sole preflight |
| `auxiliary_work`, `uncovered_tests` | Zero auxiliary work in this projection and the maximum eligible tail, CoveragePage tests under 16 (zero without permanent tests) |
| `zero_bond` (B), `unbonded_work` | Whether to apply the additional full-replay test, and active 06 UnbondedBudget in raw work |
| `base_burn`, `use_burn`, `growth_burn` | 07 CommitBase, CommitUse per explicit Use and CommitStructure once for any changes, in base units |
| `free_start` (N), `free_trial` (N), `pledge` | 07 Maturity height, FreeTrial index and 16 AuthorPledge in base units (zero only without the pledge rule) |
| `fee_remaining`, `spend_remaining`, `funds_available` | Base units available for burn, gross debit and self-payment respectively |
| `producer_direct` (B), `pending_bytes`, `pending_commit_bytes` | Checked direct delivery, 11 §2.2 whole Pending bound and class 1 commitment field bound |
| `memory_remaining` (A), `storage_remaining` (A), `device_millis_remaining` (N) | Usable memory and storage in bytes and device time in milliseconds under 12 §6 |
| `growth_cells`, `growth_cells_per_tick` | Positive 04 GrowthCells and GrowthCellsPerTick, unscaled cells and cells per gain tick |
| `gain_demand`, `author_award_if_sole_accepted` | 06 demand in 05 ticks and the sole ordinary author's pool in base units at P = A |

**Framing and delivery.** Bound the selected session's proofs by 08 §3
and 09 §1 without signing. Include each Authority length prefix. For
16 reserve 261 core bytes outside the declaration, 32 each for bounty
and expected, author and separate risk authorities and one absent
sponsor tag. The Reveal takes 230 plus the counted author authority.
For policy 0 use its 244-byte base and omit risk authority. Check each
unscaled cap. Count the 06/16 header and body with the bounded Reveal,
Accepted fields, active DelayProof, all options and list counts and the
maximum row bytes for one comparison (16 reserves 84672 bytes plus
the list count). For BodyBytes use BodyBase plus 1048576 × S
plus each group open at a with its own frozen
RegistrationBytes allowance. BlockBytes adds HeaderBytes and PayloadBudget.
Add the candidate payload once to header plus body for block size and
once to body alone for the u64 package. Reprice at the real landing,
including any page, its separate allowance and all other members.

Set `producer_direct` only for a checked local producer path that can
take both durable records and the released payload. Otherwise require
an available 11 §2.2 route or return `unavailable`. Use the actual
kind 74 bounds (4194304 and 1048576 bytes). Set `commit_bytes` to
CommitBytes × R, tightened to the one-unit record ceiling when required
and to `pending_commit_bytes` on relay. Set `signed_commit_bytes`
to the smaller of this ceiling and `declaration_bytes` plus commitment
overhead. This bound applies only after testing the candidate's actual
declaration plus overhead against `commit_bytes`. On relay check both
Pending frames, including counts, proof and detached bytes, before filing.

**Work.** Use [16 Capacity](16-safety.md#capacity) for policies 2 and 3.
Take V = max(L + J(32767)) over installed releases and B = max(L + A(X))
over installed and accepted intermediate endpoints through the pin,
excluding unelected pages. Use the 05 maximum reservation plus eight
03 safety jobs for p, including under policy 3. Price actual panels with
their own quotas. For policy 0 use 06 service(A), B = 0 and its original
panel and slot rules. Take the greatest unsettled, unrevealed bounty
test cost still promised at a, zero for an empty set. The forward
ceiling is `max(ScoreUnit × S, keep(P), promised_work, 3 × B)` with
the active keep formula at P = A. Charge each performed auxiliary job
once. Reserve the tail on the child. Check the actual gap against the
exact child's passing prefix in the parent and the post-transaction
roster. A gap above CoveragePage fails even with a simultaneous page.

Use `zero_bond=true` unless the selected producer has a matching
configured key and grant with 07 required principal free both in the
parent and after transactions for this projection. Neither relay nor
a balance alone proves this. When `zero_bond` is true, set
`one_unit_limits` to the complete EditLimits calculation with all four
multipliers one. Intersect field by field and repeat the 06 single
comparison, admission, framing, work and forward tests at one unit.
Otherwise return null. Always retain the live scales and limits.

**Money.** Waive only burn when `start <= free_start` or
`trial >= free_trial`. Use the filing fee remainder and any tighter
applicable fee budget. For gross burn plus pledge use the selected
session's remaining 08 ring at a under 16 Pledge and authorization and
any tighter gross allowance. Check separate principal caps against the
pledge. Take spendable funds in the start preview after due events
and before registrations or transactions. Deduct other outstanding
claims once from each applicable balance or allowance. Exclude current
mint, immature, held and promised funds. Compute 07 reward for the next
ordinal on A's monetary state before child events. Subtract the producer
cut and applicable safety allocation. Display demand and award only
for an ordinary improvement. Standalone repair has no block demand or
ordinary award. Keep any repair order separate.

### Fetched input limits

Only a dedicated standalone `provision:"fetched"` grant can set
`fetch_limits` in `training/policy.json`. This private object contains
exactly `output_bytes,ratio,record_bytes,depth` as positive u64 integers.
Pin it to both grant IDs. Omission preserves old grants byte for byte
and gives no authority for [transform 2](contributor-loop.md#verified-fetched-transforms).
For that transform require the same fields in `review.budget.fetch_limits`,
each no greater than the approved value. Use the tighter configured
and reviewed limits, including any lower live host ceilings. No fixed
product-wide expansion limit, implicit unlimited setting, new public
argument, operation, recipe field or consensus parameter applies.

1. For one preparation or verification operation start a shared
   remaining output allowance B at `output_bytes`. Charge every pass
   over version 2 files, including repeated reads for held-out and
   training, even for shared objects. Keep physical reads and rereads
   separately within `read_bytes` on the node. Apply existing review,
   storage, deadline, memory and active 04 RefBytes bounds to their
   respective objects. An intermediate stream need never fit in RAM.
2. With R equal to `ratio` and C the checked stored file length, allow
   at most `min(B, R × C)` decoded bytes for this pass. Charge each
   decoded byte against B once before passing it on, including ignored
   data. Never restart the file allowance at a member boundary. Also
   require each completed member's output to fit R times its actual
   compressed length including framing, excluding read-ahead. For
   Parquet charge both `page_bytes` and `decoded_bytes` to the file
   and B, including repeated dictionary values. Check each projected
   page's uncompressed body against R times its stored body length
   before allocating and check actual sizes on decode. Use checked
   u128 products and sums and check conversions before use. No
   division, rounding, saturation or trust in declared output sizes.
3. Bound each emitted name plus text in UTF-8 bytes by `record_bytes`.
   Independently apply the same bound to each decoded text file,
   JSON line (excluding LF), array item or XML page (first through
   last byte of the item or element), and individual projected
   Parquet value, even when skipped. Bound nesting by `depth`, counting
   open XML elements or JSON arrays and objects from one. Check counts,
   header and footer lengths, dictionary and page sizes and parser
   workspace before allocation. Reserve any necessary whole record
   before tokenization. Never split or truncate a record to fit.
4. Apply [live resource checks](#local-edit-size) before debit, on
   execution and throughout replay. Limit each decoder call to remaining
   allowances and currently reserved free output buffer space. At a
   boundary allow a bounded end check to distinguish exact EOF from
   excess output. Reserve decoder state, parser stacks, name and
   exclusion sets, tokenization, indexes and scratch together. Check
   stop, deadline, available memory and volume space between bounded
   reads, decode steps and writes, including while skipping. Charge
   temporary storage and remove incomplete output on failure. Never
   publish a prefix or replace an intact generation on refusal.

Use the following local classifications. Preserve the existing §1
codes on the interface and in failed jobs. Record only the stage,
reason, counts and limiting resource privately. Never echo data,
paths, headers, parser diagnostics or private pins.

| Condition | Local result and interface code |
|---|---|
| Invalid framing, checksum, encoding, syntax, record shape or trailing bytes | `malformed` locally, `unverified` on the interface |
| Input, record, nesting, ratio or expanded output exceeds its configured size bound, or a size is unrepresentable | `too-large` |
| Valid size but insufficient live reservation, read, storage, memory or time budget | `limit-exceeded` |
| Required measurement fails, local I/O fails or an implementation of an admitted codec is unavailable | `unavailable` |
| Unknown transform or deliberately excluded format feature | `unsupported` |

Retain `unverified` for a digest or derivation mismatch,
`permission-denied` for an inactive approval or missing authority and
`stale-reference` for a changed generation. Preserve explicit stop
and cancellation handling. Apply [node refusals](contributor-loop.md#node-refusals)
without inferring a cause from free text.

## 5. Dashboard

Serve embedded assets only on loopback. Use §1.2 for ticket issue, exchange and revocation. `nacre dashboard` and the isolated AgentHub
ticket command issue a random 32-byte one-use ticket scoped to principal and exact
origin, valid at most 120 seconds. Deliver in URL fragment, remove before navigation, redeem
by same-origin POST and atomically consume. Keep URLs, tickets and cookies out of logs.
Check Host and Origin, prohibit cross-origin access and require an independent session
CSRF token on every browser operation after exchange. Use opaque session cookies, HttpOnly, SameSite=Strict, 8-hour
maximum with revocation. Strict CSP, no external scripts, fonts or trackers. Require
explicit money confirmation including amount, recipient and fee. No master controls.
Expose Home, Wallet, Model, Contribute, Serve, Network and Settings using the same scoped
operations and paged results. Show work, both counters, finality, skipped
checks, RandomX key, mode and trust source, trial and opening alerts,
deposits, possible burns, producer and author components, liabilities
and unlocks. Distinguish the service filing deadline from the 24-descendant
pin. Show live trials, parent-status for tracked registrations, capacity, part availability, checker lag,
trusted operators and any missing inputs. Show model shape and score capacity before growth. Hide unopened data. Browser sign-in never raises permissions.

Build controls from /operations.json and read the handle's operations
through wallet/session-status at sign-in when available. Distinguish
an absent handler from missing grants. Omit inaccessible controls
and show all needed grant entries together. Without the scope read
explain refusals as they occur. Only unauthenticated ends a session.
An expired operation leaves it active.

Parse recognized upgrade, split, fixed alert and filing notices as
whole sentences. Keep the remaining warning text verbatim on Home.
Show the full selected split and any locked upgrade in every state.
At an unsupported activation show newest and checked points, domains,
full ID and missing support. Offer instructions to update or copy
the stopped-node upgrade rejection command. During a finality stop
show both histories, common block, pin and any proven fault from
node/status. Omit the ordinary block strip. Show the reversal count
and `nacre node finality-recover --history <At>` for each permissible
choice, only the verified prefix after a proven error.

At either stop keep reads and guarded stop. Disable chain effects
even in open reviews and explain why. Close those reviews when the
chain resumes. Immediately before approval read fresh status. If it
fails, end the review and report nothing sent. A lost approval reply
means the request may have been sent. Use §1.2 consent for every
browser S, T or P action, including a free work check.
Under policy 2 extend that review to every sensitive browser
operation. The session never gains Master authority. Apply the
same §1.1 chat selection, warnings, pinning and inert output as
the CLI. Render sensitive arguments only on the trusted review surface.

Cache headers by ID. On head change check the previous head's height
and clear height mappings if the ID changed. Carry the exact At from
lists and searches into receipt reads and checks. Refresh edit details
on each block, discard late replies and indicate removal from the
chain when neither chain nor local records identify the edit.
Invalidate an edit check, report or dialog on any
change to its block or tip. Page all job results for the principal's
completed builds through the last page. ID order gives no assurance
that the newest build appears first. Run work/check-local at the build point and use
growth.at for the result. Recheck head before offering a terminal
work/commit-prepare command for a current build. Keep registration
and publication outside the page.

Before registration display the next start's plan from its preceding
block. For each open edit use its registered start and the current
checked block. Refresh the roster and class costs before opening.
Read both at the plan's At with that start. Mark unavailable series
individually and show the remaining verified data. Show generated
answer credit as off for a disabled plan or zero scale.

Group the outcome chart by registration block. Count each signed
attempt once, matching forfeited to omitted, and show the open count
separately. Keep attempts seen by the tab searchable. Mark one missing
from a later complete list as reversed by a branch change and show
retained evidence. Refresh open details every block and clear detached
awards.

Initialize group risk from the account's open edits with unknown
links and incomplete coverage. Keep additional edits, dependencies
and explicit confirmation of completeness in the tab only. Record a
dependency only when its landing equals the dependent edit's expected
parent height. Keep a missed prediction's deadline and burned fee
visible. Explain independent registration separately without carrying
over missed terms and disable it during an open author turn. Show a
finished build's registration fee separately from group totals.

For file checks compute size, digest and endpoint locally. Use
jobs/import on the matching approved import file without uploading
bytes. Resolve proof endpoints by chain/search before import. Refuse
unknown points. Require a proven local mismatch in the same dialog
before offering a separate public, free relay. Preserve encoded
BountyTest bytes exactly. Show a tenth of work.next-score-budget as
the next block's test limit. The inclusion preview remains decisive.
Preserve whitespace in plain-text lock secrets. Accept digit grouping
commas only between groups of three.

For a new hash lock the browser may generate 32 random bytes, display
them for saving and retain them only for this page. Send only the hash
at creation. Offer SHA-256 for cross-chain use or `H("htlc", raw)`
under 08 §6.1. Warn that release makes this single-lock preimage
public. Before disclosure hash it locally and refuse a mismatch with
the checked lock. Bind a lock, stream, schedule or bounty settlement
form to the opened record and selected account. Make its ID read-only
and refuse a changed ID before review. Derive recipient and amount
from that record. Offer a separate action per eligible account with
name and role. Check usable keys after selection.

Resolve the approved account, key, lane and limits from checked wallet
records. Refresh the lane at review. Wait while the queued next nonce
differs from the checked nonce. Use wallet/storage-price at the named
block for new deposits, including 98 bytes plus the stored tab for a
new tab. Review again after a block change. Show the highest fee and
outflow. Include prior grant usage in cumulative caps and requests.
For agent runs use node/principal and the approved run profiles.
Take source and budget end from one head read. Show contributor
model labels separately from run profiles. Use work/agent-stop for
run controls, including interrupted jobs.

For main-key changes show one named terminal command with parent,
nonce, price and available action fields. Bound non-fee outflow by
amount, rent and maximum encoded deposit at the current price. Leave
ACTION to supply for set-auth, recovery-start and tab-redeem when
the bytes are unavailable. Copy commands before stopping. Never
submit H operations from the page. Show exam deposit disposition
and offer exam open-seal only while next height is in the opening
window, valid through its last block. For an archive show the private
archive/check command with genesis, split, checked point and a fresh
challenge each block. For samplers show checked, custody and available
separately and clear stale claims on failure.

Show mining as a node mode with the local configuration, guarded
stop and terminal launch command. A locked grant key permits keyless
mining. Suppress stake warnings when inactive.

For paid service select the first operation granted to the session
in the order `serve/request`, `serve/set-price`, `serve/start`.
Use only its effect-free first step with a nonexistent account and
nonexistent input references as applicable. Never confirm the probe.
On that granted probe `unsupported` means closed. Only
`human-action-required`, `permission-denied` or `not-found` means
open. Any other result, a halted chain or no matching grant means
unknown. A served operation alone supplies no grant. In particular
a fallback refusal of `permission-denied` without a grant cannot
establish that service is open.

Keep reads available. While closed hide buyer and provider controls.
While unknown hide them except for stopping a running service. Put
the warning first in both new-tab and top-up reviews. When closed
explain that the tab cannot yet buy answers. When unknown say that
the page cannot determine whether paid answers are open. When open
use the approved prices from `serve/status` and obtain a fresh
reference to the installed verified Release immediately before start.
Review request and quote before importing either file. Require a
default-off opt-in only for missing protection. Show the checker
and disclosed material before sending disclose=true for an external
check. Keep paid-check outside the dashboard.

## 6. AgentHub and serving

`agenthub.json` uses binary runtime for darwin-arm64, linux-arm64,
linux-x64, win32-arm64 and win32-x64. Foreground
run.start = `{binary} node start --data {data}`, run.stop = `{binary} node stop --data {data}`,
run.status = `{binary} node status --json --data {data}`, mcp.argv = `{binary} mcp --data {data}`,
dashboard.ticket = `{binary} dashboard --ticket --json --data {data}`. Attach to standalone
on the same data directory. Honor busy stop guard. Declare p2p, localhost and all money
tools for hub consent and spending caps. For the §3.1 release download, add only
`github.com` and `release-assets.githubusercontent.com` to the manifest's network
list and `curl` to its process list. Ship manual as SKILL.md, reproducible attested
builds below 200 MiB with no weights. On each listed target measure the complete
single executable including embedded assets and the bundled sidecar runtime
before distribution compression. Include the pinned RandomX build and
license. Support both work modes and the Manifest 2 adapter on each
target without a system JS runtime. Inspect Status.pending before
stop. The node rechecks durable obligations including unassigned
duties and returns busy or drains before releasing its writer.

For each target require a clean checkout. Read project payload files
and lockfiles directly from Git objects at the recorded revision for
both build and verification. Stage sidecar dependencies independently
for each in an empty directory. Ignore the installed tree. Require
the lock root to match `package.json`, select by npm OS, CPU and glibc
rules and check each tarball against its locked integrity before
extraction. Exclude development, linked and bundled entries. Require
unique paths and match each unpacked name (including aliases) and
version to the lock. Using the verifier's own staging, rebuild with
`packaging/bundle.py` for that revision, target and toolchain and
compare the entire payload byte for byte. Verify every `BUILD.json`
field against the revision and active toolchain.

Non-test builds must exclude all test shader controls, trace kernels
and probe pipelines, including their embedded source. Fail the build
on residual test controls or ambiguous conditional branches, including
`#else` or `#elif` on a test guard. Preserve production kernel behavior.

For each Unix and Windows operation receipt read the interface
inventory (`reference/py/tests/interface_inventory.py`) and production
routes (`crates/nacre/tests/ops_matrix/production_routes.tsv`) from Git
objects at the tested revision. Require exactly the inventory names
as declared operations and exactly the production routes as registered
operations. Reject both extras and omissions in either set. Then
compare the native records unchanged across platforms. Equal counts
or identical incomplete lists cannot establish coverage.

* Reject weight suffixes case-insensitively (`.safetensors`, `.gguf`,
  `.ggml`, `.pt`, `.pth`, `.ckpt`, `.onnx`, `.npz`, `.h5`, `.tflite`).
  Reject files beginning with GGUF or GGML magic, including `ggjt`
  and `ggml`, or a safetensors header naming a tensor dtype.
  The safetensors detector matches when the initial little-endian
  u64 length n is in 2..100000000 and fits in the remaining file,
  the next n bytes form a complete JSON object allowing trailing
  JSON whitespace and NULs, and at least one top-level entry other
  than `__metadata__` is an object containing `dtype`.
* Require `sidecar/bare` (`bare.exe` on Windows) to match the locked
  `bare-runtime-<platform>` image and every native addon to be a
  prebuild for that platform. The sidecar declares no Node engine.
  Reject a `node`, `deno` or `bun` shebang in its own files. Permit
  such dependency launchers only when their package's `package.json`
  declares them in `bin` or names them in `scripts`. Run only the
  bundled Bare on `sidecar/main.js`. Verify a fresh install with
  an empty PATH.
* Match the project license, RandomX license and notes, `SHA256SUMS`
  and `SKILL.md` to the revision. Derive the inventory from the
  shipped package directories, including nested packages, plus the
  Bare runtime package. Require exactly one `THIRD_PARTY.json` entry
  per such package and no others. Verify each name, version and
  declared license against the independently staged package.
  The third-party license check accepts missing terms only for
  `@tracsystems/blake3` version `0.0.15` and names that exception in
  the check detail. Any other package or version without declared
  terms fails.

For each Unix target require two clean release builds at the same
path, starting each with the build directory absent. Require identical
SHA-256 digests of the final executables. Use the native Windows build
and verification evidence below for Windows targets.

For each asset reconstruct the in-toto v1 statement with SLSA v1
provenance from the final executable and revision and require exact
agreement with `<asset>.intoto.json`. Bind the asset name and SHA-256,
repository, tag ref, commit, version, platform, target, builder and
command, toolchain, both lockfiles, RandomX checksum list, toolchain
file and payload digest. Verify the signed attestation for that
subject against the repository, `refs/tags/v<version>`, exact source
commit and SLSA v1 predicate. Only candidate runs may leave the
release tag and signed attestation checks unrun.

Record every check as pass, fail or not run in the build or check
results for the exact executable SHA-256 measured before checking.
Fail on a changed digest. Require passing preflight, artifact and
provenance checks on every target. Unix also requires both builds,
reproducibility, sandbox, both work modes, Manifest 2 and fresh
install. For a cross build obtain runtime results on the target host.
For Windows require the common checks plus the native
`packaging/windows/verify.ps1` summary in `<asset>.results-windows.json`
for that digest. Require all native checks to pass, including clean
machine, size, image, manifest, payload, version, inventory, MCP and
lifecycle. Ignore results for other digests. Any failure takes
precedence over a pass. A missing result or a required check still
unrun prevents release.

Run the engine and fresh-install checks only on a verified executable.
Failures of size, licenses or third-party licenses alone permit those
checks to proceed and still block release. In release mode require the
verified tag and signed attestation before execution. Record blocked
checks as not run with the reason.

For the empty-PATH fresh install always apply the configured
`AGENTHUB_SANDBOX` wrapper to both the probe and execution. Without
a wrapper use `sandbox-exec` with `tools/macos-loopback-only.sb` on
macOS. On Linux without a wrapper require `AGENTHUB_CONFINED=1` and
verify that the namespace has only loopback, with no external IPv4
or IPv6 routes or IPv6 addresses. Before execution require immediate
refusal of both datagrams and connections to non-loopback IPv4 and
IPv6 destinations and a successful loopback bind. A timeout fails.
The probe alone cannot replace confinement.

Use the manifest arguments for foreground start, status and stop.
Clear the transport startup log before each start, including mining,
replay and restart. After the API startup line require a fresh
transport handshake (`Home router mode: off`). Evaluate
`run.status.running` and `run.stopGuard.expect` with the host's
dotted paths, optional negation and JavaScript truthiness. Distinguish
running and stopped status and require the guard to block a pending
stop and allow an idle stop.

Redact diagnostics before logging. Mask standalone 43-character
base64url credentials and labeled tickets, cookies, bearer values
and CSRF tokens. Report the failing step without command output,
headers or reply bodies. After draining output scan both mining and
hosted accounts' files and logs, including MCP stderr and link
targets, for credentials from every start and session. Skip sockets.
Fail on a match or any unreadable scan entry.

Resolve the release tag to a commit and read `agenthub.json` there.
Require its version and source tag to match. Assemble exactly one
copy of every declared asset. Recheck each name, size, image, payload
platform, receipt target and revision, reconstructed statement,
passing results and signed attestation against that tag and commit.
Require the source archive to match `git archive` of the same commit
under one top directory, with unique canonical paths, exact file
bytes, types, executable modes and link targets and the revision in
the pax comment. Rehash every asset and the archive immediately before
exclusive creation of the detached manifest. Refuse any change. Fill
only the asset and source digests from the verified values. Never
overwrite an existing manifest or assemble a partial release.

Bind hosted access per attachment. Read private host-controlled
`hub.json` beside `grants.json` in the fixed config directory. Neither
request nor data root selects it. Version 1 has a consents list with
at most one row per (principal, client, network, fork). Include a
64-hex consent ID, strictly sorted permissions drawn from localhost,
money and p2p, u32 requests, fees and spend in base units, optional
nonzero asset and limit pairs and positive exclusive expiry height.
Unlisted assets have zero allowance. No file or no matching row
means standalone. An unreadable or malformed file, even one bad
unrelated row, refuses all attachments and handle requests.

Start the daemon in standalone mode. Bind the consent ID at
`/v1/auth/attach` and inherit it on derived handles and sessions.
After scope, domain and closed profile checks reread the row for
every operation, job admission and local job phase before authority
or reservation. A removed, changed or newly added consent gives
permission-denied until reattachment. Hosted TCP including browser
requests need localhost. Counted money attempts need money and
peer-facing attempts need p2p, including transport controls, sync,
model fetches, dispute relay, session submissions, filings and
network service. Reads need neither money nor p2p. Refuse a hosted
resumption lacking its consent.

Check each counted money debit against authority, submitted Budget
and host cap before charging either grant. Persist both under 12 §2.
Key the host counter by principal, network, fork and consent ID.
Share it across clients, authority grants, reattachments and restarts.
Changing the ID creates a new counter. Count each separately authorized
attempt once per counter, even on timeout or subsequent failure.
At expiry return expired.
Exact browser confirmation adds to these checks.

Local chat uses §1 messages and function tools. Require strict JSON
objects for tool arguments in message history. Before returning a
generated call, check the declared function and argument names,
all required fields, declared argument types and §1 interface bounds.
Return validated calls only as inert message data. Render exact IDs
with the pinned 01 tokenizer (154880 entries), template, tool markers
and normal thinking boundary. Return Completion with message.tool_calls.
For 14 confirm the rendered IDs or digest, full Release, quote, price cap, protection
status and disclosure choice. Use only 03 greedy/seeded modes and keep signed stops,
even if hidden on display. Verify receipts before acknowledging or accepting calls.
Never execute calls on the serving node. Under policy 2 all chat,
MCP, browser, background, listener and market output is inert.
No token, parsed argument, delta, parallel call or validated result
enters a dispatcher, even for a read. Preserve exact IDs and
boundaries. Any execution requires an independently initiated operation,
presentation of the exact call outside chat and fresh trusted human
approval per call. A standing grant or batch cannot provide it.
Third-party clients act under their own authority.
05's closed-thinking fixtures and scripted continuations are confined
to guards, behavior proofs and permanent tests. Keep
their suffix 154828,154841,154842 and consume 154829 once. Exhausted nonterminal paths
fail without invoking zero-limit generation. Never apply guard framing to market replay.

The separate OpenAI-compatible listener is off by default. On a
validating node set `node start --openai-port PORT` or
`--openai-port 127.0.0.1:PORT`. Without the flag read
`NACRE_OPENAI_PORT`. Zero selects a free port. Reject other bind
addresses, light or sampler mode and activation through MCP launch.
Bind before reporting startup. A port in use gives busy. Report the
URL only. Close the listener and finish replies on stop. Offer only
GET /v1/models, GET /v1/models/nacre and POST /v1/chat/completions,
plus GET /v1/models/nacre-latest under policy 2.
These routes are outside the operation manifest.

On first enable or `nacre chat key` generate a separate random 32-byte
credential if absent. Stage privately under grants and rename to
reserved `<data>/chat.key`, using api.token permissions and encoding.
The local key command displays it (JSON field key). With --rotate
replace it and return only confirmation (`{"rotated":true}` in JSON).
Reread for every request and compare the bearer in constant time.
Accept it only on this listener. Keep it out of operations, jobs,
errors and logs.

Require Host 127.0.0.1 or localhost with the bound port, otherwise
return 400. Return 403 for any Origin or Cookie header. Reject
query strings, transfer and content encoding.
Require a single decimal Content-Length on POST. Reject above
16777216 bytes with 413 before reading. Honor `Expect: 100-continue`. Allow
five seconds for headers, 15 for the body and 15 per write. Close
after each response. Serve at most eight connections. Serialize
generation with chat/complete and allow four waiting requests.
Return 429 with `Retry-After: 1` on excess. Disconnect, half-close,
read error or failed write cancels waiting or generation at the next
ID, including prefill.

On earlier profiles resolve `model:"nacre"` at head. Under policy 2
use `nacre` for stable and `nacre-latest` for explicit latest across
authenticated discovery and completions. Refuse other aliases as
model_not_found. Echo the requested alias and set system_fingerprint
to the actual model hash. Include §1.1 Selection under `nacre.selection`
in discovery, completed responses and initial stream metadata. On
unavailability return null there in discovery with the specific reason
and next possible height when known. Fail completion as unavailable
before generation. Never substitute during warmup or on missing data.

For policy 2 CLI, dashboard, chat/complete, MCP, listener and default
protected purchases use one 02 resolver. Pin checked ancestry, exact
Release, tokenizer, layout-specific cache, prompt and request once
per job. Revalidate before serving, publication and payment consent.
Monitor eligibility while streaming. An extension keeps a still
eligible job pinned. Resolve new jobs again. On orphan or quarantine
of a default selection stop streaming and new use, mark prior deltas
provisional, discard stale approvals and require fresh selection.
Never switch weights midstream. Suspend new selection on finality
stop. Preserve signed receipts and reconcile existing obligations.

Use chat/complete input checks,
Release pin, memory bound, generator and output parser. Keep no job,
prompt, generation or log entry. Apply §1 bounds to mapped fields,
including integer-only tool values, 16 template levels, 256 messages,
128 tools and calls, 4096 bytes per text and 128 per name or call ID.

* Map developer to system. Preserve system, user, assistant, tool,
  name and tool_call_id. Join text parts without separators. Refuse
  nontext parts and function messages. Map null assistant content to
  empty text and prepend reasoning_content followed by `</think>`
  when supplied. Map tool_calls to Call. Require null or absent
  refusal, audio and function_call and absent, null or empty annotations.
* Accept function tools only. Default missing description to empty
  text and parameters to {}. Refuse strict=true and
  parallel_tool_calls=false. Allow tool_choice auto or none without
  tools. Require equal max_tokens and max_completion_tokens if both
  supplied. Without either use the remaining context fitting measured
  memory.
* Use greedy with temperature zero or with both temperature and seed
  absent. For a seed and temperature one or omitted, use the eight
  little-endian seed bytes followed by zeros in Mode03. At temperature
  one without seed draw fresh randomness. Reject other temperatures.
  Require 0 < top_p ≤ 1 and top_p=1 for sampling.
* Allow n=1, zero penalties, logprobs=false, top_logprobs=0, empty
  logit_bias, text response format, store=false, auto or default
  service tier and text-only modalities. Accept include_obfuscation
  in stream_options and client tags user, metadata, prompt_cache_key
  and safety_identifier. Allow only the template stops
  `<|endoftext|>`, `<|user|>` and `<|observation|>`. Reject unsupported
  values, duplicate keys and unknown fields. This includes JSON
  formats, predictions, reasoning_effort, verbosity, web search,
  legacy functions and function_call.

On earlier profiles GET returns the list or single model with id and owned_by `nacre`,
object `model`, created 0 and `nacre.release` giving at and model
for the head. Under policy 2 use the selected alias as id and the
metadata above, keeping owned_by, object and created. POST returns chat.completion with random
`chatcmpl-<64 hex>` ID, created, model, system_fingerprint equal to
the Release model hash and one choice. Return full visible content,
null only alongside calls without text. Include reasoning_content
(null if empty), refusal null and validated tool calls with IDs
`call_<hex>_<index>`. Use §1 finish reasons. Count exact rendered
prompt IDs and generated IDs including the stop. In usage give
completion_tokens_details.reasoning_tokens for IDs before `</think>`.

With stream=true send server-sent events, chunked for HTTP/1.1 and
close-delimited for HTTP/1.0. Send role, then content or reasoning_content
deltas per generated ID, buffering incomplete UTF-8. Match the bytes
to the final parse. Emit complete validated calls, finish and, for
stream_options.include_usage, usage with null usage in earlier chunks.
End with `data: [DONE]`. Failures before generation keep HTTP status.
Later failures send an error event before the end marker.

Return errors under error with message, type, param and code. Name
the field where applicable. Never quote prompts or keys. Send
`X-Should-Retry: false` for repeatable failures.

| HTTP | Codes |
|---|---|
| 400 | unsupported_value, unknown_parameter, invalid_host, context_length_exceeded |
| 401 | invalid_api_key |
| 403 | browser_request |
| 404 | unknown_url, model_not_found |
| 413 | request_too_large |
| 429 | rate_limit_exceeded |
| 500 | invalid_generation, insufficient_memory, node_stopping or the chat operation code |

## 7. Development clean room

Run contributor and teacher work only in separate `nacre agent` processes with separate
keys and direct approved open-weight endpoints. Restrict development
to the approved provider and its four approved model IDs. Reject
other providers and unlisted profiles. Disable these jobs if the
approved list is unavailable. Developer assistants never relay prompts,
design edits, select training or exam data, act as teachers, or use
live build tools. Restrict their testing to disposable
tiny fixtures and read/status diagnostics on development networks. Keep logs, prompts,
briefs, code comments and fixtures out of training, pools and exam posts.
Enforce separate fixture trees and reject contamination before sealing
or building a pool. Apply 05 rights, provenance, family and audit checks.
Record teacher identity and request hashes in the posting report. For
edits record each contributor's exact model ID and nonempty ordered
list of provider request IDs in the 04 recipe or
reject the run if its origins cannot be represented faithfully. Unassisted
scripts use 04 Script. Do not copy secret or private inputs into recipes. Mainnet starts
from the 01 small zero profile. No development weight carries forward.

For local work/agent-start retain the built-in inert profile with no
process, network or provider. Settle it on the first agent status read.
Page that profile and the caller's runnable reviewed profiles through
work/agent-profiles, including per-run and concurrency limits. A
missing private `training/profiles.json` adds none. Require mode 0600,
version 1 and a profiles list with unique labels other than inert,
allowed principals, 32-byte BLAKE3
image digest, bytes, elapsed_ms, positive drain_ms below elapsed_ms,
jobs in 1..16 and processes, rss and scratch limits. Limit the list
file to 64 KiB, each image to 16 MiB and elapsed time to 24 hours.
A malformed list gives unverified for process profiles.
Unknown or unauthorized labels
give permission-denied before debit. Recheck the admitted profile ID,
image, authority and capacity at start. Take no data or signals.

Use a regular, node-owned `profile-<image>.bin` writable only by that
account. Copy to private `training/agents/<job>/` and recheck the copy's
digest. On macOS run it as a new process group with private scratch
as working directory, HOME and TMPDIR. Set only those environment
variables and PATH=/usr/bin:/bin. Null standard streams, close other
inherited descriptors and disable core files. Limit each process to
elapsed_ms plus one second of CPU time and each file to scratch bytes.
Deny network and writes outside scratch with `sandbox-exec` on
an unsandboxed host process, or inherit
an existing sandbox denying network by default. Refuse unavailable
confinement or other hosts as unavailable. Review must exclude
descendants leaving the supervised group.

Charge one work request and the entire elapsed_ms against device
milliseconds across restart without early refund. Apply one host
account per profile for its concurrent jobs. Enforce the exclusive
end even without polling. Measure peak members, one CPU slot, summed
resident bytes, zero output and scratch use. A limit, timeout or
failed exit fails the job. A clean exit returns one empty `Page<Entry>`.
Apply 12 §6 drain and restart rules. jobs/cancel on a live run has
the effect of work/agent-stop. Publish cancellation before drain.
Cancel a job without a live run in its record. For agent status or
stop return not-found for another principal's job or an unknown ID
after checking operation permission.

## 8. Parameters

Local interface limits, outside block validity. Reject overflow before decoding or allocating.

| Name | Value | Unit |
|---|---:|---|
| JsonBytes | 16777216 | bytes each direction |
| JsonDepth | 32 | levels |
| PageDefault | 20 | entries |
| PageLimit | 100 | entries |
| ReadBytes | 1048576 | bytes |
| ActiveJobs | 16 | per principal |
| RetainedJobs | 1024 | per principal |
| TicketSeconds | 120 | seconds |
| SessionSeconds | 28800 | seconds |

Bounded jobs pause at their budget or expiry. Evict only completed results without pending
obligations. Refuse new jobs when no slot exists. Revocation prevents further spending.

## Open

- Keep remote access outside this local API until a separately reviewed transport exists.
