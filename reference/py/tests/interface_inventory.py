"""Registry expectations from the final 13 Interfaces document.

The declarations are a test fixture independent of runtime registries and the
genesis catalog. Schema expressions retain the vocabulary of §1.1. Wire and
Ref parameters name owner types.
"""

from dataclasses import dataclass
from types import MappingProxyType


@dataclass(frozen=True)
class Field:
    name: str
    schema: str
    required: bool

    @property
    def cli_flag(self):
        return "--" + self.name.replace("_", "-")


@dataclass(frozen=True)
class Operation:
    name: str
    role: str
    fields: tuple[Field, ...]
    result: str
    money_sensitive: bool
    human_guarded: bool
    job_result: str | None = None
    action_tag: int | None = None
    # Tags that trigger disclosure confirmation, even on a generic submission.
    disclosure_tags: tuple[int, ...] = ()


@dataclass(frozen=True)
class Alias:
    cli_name: str
    operation: str


@dataclass(frozen=True)
class Control:
    http_path: str
    credential: str
    fields: tuple[Field, ...]
    result: str
    sets_session_cookie: bool = False


@dataclass(frozen=True)
class LocalEntry:
    cli_name: str
    role: str | None
    fields: tuple[Field, ...]
    result: str
    authority: str
    mcp_name: str | None = None
    mcp_result: str | None = None
    mcp_operation: str | None = None
    disclosure_tags: tuple[int, ...] = ()


def _fields(declaration):
    fields = []
    for token in declaration.split():
        name, schema = token.split(":", 1)
        fields.append(Field(name.removesuffix("?"), schema, not name.endswith("?")))
    return tuple(fields)


def _operation(role, name, fields, result, *, tag=None, disclosure_tags=()):
    job_result = result[2:-1] if result.startswith("J(") else None
    if job_result:
        result = "Job"
        if job_result.startswith("Page<"):
            fields += _fields("limit?:U")
    elif result.startswith("Page<") and name != "jobs/page":
        fields += _fields("limit?:U cursor?:Text")
    return Operation(
        name, role, fields, result,
        money_sensitive=role in {"S", "T", "P", "H"}
        and name not in {"upgrade/reject", "node/finality-recover", "safety/preview", "safety/prepare"},
        human_guarded=role == "H",
        job_result=job_result, action_tag=tag, disclosure_tags=disclosure_tags,
    )


# §1, lines 26–30, and §1.1, lines 36–101 and 120–122.
ERROR_CODES = tuple("""
invalid-argument too-large unauthenticated permission-denied human-action-required
insufficient-funds limit-exceeded wrong-branch stale-cursor stale-reference
missing-data unverified unsupported busy filing-in-progress filing-unconfirmed
not-found expired cancelled unavailable internal
""".split())
SCHEMAS = MappingProxyType({
    "Ref<T>": "{id:H,bytes:N,type:Label}",
    "Page<T>": "{items:[T,100],next_cursor:Text|null}",
    "At": '{network:U,fork:U,height:N,block_id:H}',
    "OwnershipReview": (
        '{at:At,height:N,id:H,witness_id:H,tag:U,sender:H,payer:H,lane:U,nonce:N,valid_until:N,outcome:Label,base_rate:A,'
        'max_base_fee:A,units:N,unit_limit:N,fee_burned:A,tip:A,reserve:A,action_burn:A,'
        'changes:[OwnershipChange,2]}'
    ),
    "OwnershipChange": '{kind:Label,id:H,before:OwnershipState|null,after:OwnershipState|null}',
    "OwnershipState": (
        '{depositor:H,deposit:A,record:StakeState or NameState or AssetState or AssetBalanceState or UniqueItemState or ProviderStakeState}'
    ),
    "StakeState": '{owner:H,provider:B,amount:A,delay:N,release:N|null,withdrawal_height:N}',
    "NameState": '{name:Label,owner:H,target:H,expiry:N,grace_end:N}',
    "AssetState": '{kind:Label,decimals:U|null,cap:A|null,authority:H|null,metadata:H,outstanding:A,issued:N}',
    "AssetBalanceState": '{account:H,asset:H,amount:A}',
    "UniqueItemState": '{asset:H,item:N,owner:H,metadata:H}',
    "ProviderStakeState": '{stake:H,status:U,frozen:N}',
    "Select": '{at:At} or {height:N} or {head:true}',
    "ChatSource": '{stable:true} or {latest:true} or {at:At} or {height:N}',
    "Deadline": '{anchor:H,start:N,trial:N,seal:N,draw_height:N,first:N,last:N}',
    "ExamPlan": '{at:At,deadline:Deadline,rules:H,pool:H,enabled:B,plan:Wire<Plan>|null,rows:N,draw:H|null}',
    "ParentStatus": (
        '{at:At,commit:H,deadline:Deadline,author:H,payer:H,burn:A,registered:N,'
        'expected:H|null,due:N|null,observed:At|null,actual:H|null,'
        'link:Label,attempt:Label,occupied:B}'
    ),
    "PredictedLink": '{commit:H,depends_on:H|null}',
    "ProposedRegistration": '{start:N,uses:N,structural:B}',
    "ProposedBurn": '{start:N,burn_if_registered:A}',
    "PredictedAttempt": '{commit:H,depends_on:H|null,link_known:B,status:ParentStatus|null}',
    "PredictedRisk": (
        '{at:At,attempts:[PredictedAttempt,128],coverage_complete:B,known_live:N,registered_burn:A,'
        'possible_burn:A,mismatched_burn:A,later_starts_per_path_bound:N,proposed:ProposedBurn|null}'
    ),
    "DrawDisclosure": (
        '{id:H,seed:H,view:H,draw:H,input:H,current_input:B|null,expected:H|null,rebase:B,signals:U,checked_through:N}'
    ),
    "ReleaseStatus": (
        '{registration:ParentStatus,phase:Label,signal_mask:U|null,accepted_position:N|null,fee:A,'
        'disclosures:N,latest:DrawDisclosure|null,measured:TrialMeasurement|null,check?:CheckTiming}'
    ),
    "TrialMeasurement": (
        '{at:At,draw:H,parent_model:H,child_model:H,accepted:B,refusal:Label|null,gain:i128,'
        'standard_error:N,floor:A,z_score:A,required_gain:A,gain_pass:B,guards_pass:B,'
        'guards:[TrialGuard,32],credit:N,credited_gain:N|null,demand:N,accepted_gain:N|null,'
        'wins:N,losses:N,ties:N}'
    ),
    "TrialGuard": (
        '{guard:Label,kind:U,column:U,margin:Label,rows:N,baseline:i128,child:i128,change:i128,'
        'allowance:i128,pass:B}'
    ),
    "Ack": '{accepted:B}',
    "Id": '{id:H}',
    "CommitReceipt": (
        '{id:H,burn_if_registered:A,burn_if_skipped:A,refund_on_omission:A,burn_at_parent:A|null,'
        'register_by:N}'
    ),
    # A record prepared at the head for the isolated signer.
    "CommitPrepared": (
        '{at:At,prepared:H,deadline:Deadline,register_by:N,author:H,payer:H,payload:H,'
        'payload_bytes:N,fee:A,stamp_bits:U,stamp:N,rebase:B,initial:B,core:bytes<9437184>,'
        'commit:Ref<Commitment>|null,authority:bytes<131072>|null}'
    ),
    "Job": '{job_id:H}',
    "Progress": (
        '{job_id:H,state:Label,done:N,total:N,at:At,result:Ref<Artifact>|null,error:Code|null,operation?:Label|null,'
        'check?:CheckTiming,message?:Text<128>}'
    ),
    # A check-trial job's release deadline and scoring rate.
    "CheckTiming": (
        '{job_id:H,state:Label,release_by:N,blocks_left:N,release_by_ms:N|null,rows_scored:N,'
        'rows_total:N,finish_ms:N|null,in_time:B|null}'
    ),
    "OpenAiStatus": '{enabled:B,address:Text|null}',
    "PrincipalStatus": '{principal:Label,work_account:H,work_approval:WorkApproval|null}',
    "WorkApproval": '{height:N,expiry:N,requests_remaining:U,device_millis_remaining:N}',
    "AgentProfile": '{label:Label,elapsed_ms:N,drain_ms:N,jobs:U,processes:N,cpu_slots:N,rss:N,output:N,scratch:N,signals:U}',
    "StoragePrice": '{at:At,per_byte:A}',
    "Holding": '{at:At,kind:Label,id:H,state:OwnershipState}',
    "PaymentLock": '{at:At,id:H,kind:Label,creator:H,to:H,asset:H,amount:A,height:N,domain_hash:B|null,digest:H|null,arbiter:H|null,settled:B}',
    "RecurringPayment": '{at:At,id:H,kind:Label,creator:H,to:H,asset:H,amount:A,collected:A,payment_deposit:A,storage_deposit:A,terms:StreamTerms or ScheduleTerms}',
    "StreamTerms": '{start:N,end:N,cliff:N}',
    "ScheduleTerms": '{first:N,every:N,count:N}',
    "Status": (
        '{kind:Label,check:Label,sync:Label,head:At,verified:At,finalized:At,checkpoint:Ref<Checkpoint>|null,'
        'claimed_work:A,verified_work:A|null,improvements:N,lag:N,skipped:[Label,16],'
        'pending:Deadline|null,warning:Text,work:WorkStatus,sources:[ArchiveSource,3],scoring:ScoringStatus|null,'
        'genesis?:H,finality_conflict?:FinalityConflict|null,following?:B,follow_reason?:Label|null,'
        'installed_model?:H|null,installed_at?:At|null,resources?:LiveResources,training_profiles?:[Label,4],'
        'openai?:OpenAiStatus,relay?:RelayStatus,relaying?:Relaying}'
    ),
    "RelayStatus": '{sent:N,included:N,relayed:N}',
    "Relaying": '{mode:U,relays:N,relayed:N}',
    "FinalityConflict": '{kind:Label,selected:At,alternative:At,common_ancestor:At,fault:At|null}',
    "LiveResources": '{resident_bytes:N|null,disk_used_bytes:N|null,graphics_bytes:N|null}',
    "SessionSelector": '{account:H,key_id:U}',
    "SessionStatus": '{grant:LocalGrantStatus,approved_sessions:[SessionSelector,2048],session:WalletSessionStatus|null}',
    "LocalGrantStatus": '{operations:[Label,256],expires_ms:N}',
    "WalletSessionStatus": (
        '{at:At,account:H,key_id:U,session_key_next_id:U,lane:U,lanes:[N,16],queued_lanes?:[N,16],actions:N,recipients:[H,64]|null,'
        'chain_expiry:N,budget_expiry:N,active:B,period_blocks:U,assets:[SessionAssetBudget,8],'
        'fee_cap:A,fee_remaining:A,spend_cap:A,spend_remaining:A,requests:U,requests_remaining:U}'
    ),
    "SessionAssetBudget": '{asset:H,period_limit:A,period_remaining:A,grant_limit:A|null,grant_remaining:A|null}',
    "ArchiveCheck": '{challenge:H,genesis:H,split:H|null,at:At,boundary:At,mode:Label,checked:B,custody:B,available:B}',
    "ArchiveSource": '{identity:Label,minimum:Label,response:ArchiveCheck|null,error:Code|null}',
    "MiningStatus": (
        '{at:At,payout:H,active:B,configured:H|null,grant:H|null,limit:A,free:A,locked:A,lost:A,'
        'remaining_risk:A,usable_bond:A,last_closed:GrantRisk|null,template:H|null,mode:Label,'
        'required:A,bond:A,return_height:N|null,warning:Text,authority?:MiningAuthority|null,'
        'hash_rate?:N|null,blocks_won?:N,stale_work?:N}'
    ),
    "MiningAuthority": '{key_fingerprint:H,storage_deposit:A,setup_fee:A,bond_lock_blocks:N,award_maturity:N}',
    "MiningTemplate": (
        '{job:N,parent:At,payout:H,grant:H|null,template:H,mode:Label,block_pay:A,gross:A,cut:A,authors:A,'
        'tips:A,producer_award:A,award_unlock:N,exposure:A,required:A,bond:A,parent_free:A|null,'
        'post_tx_free:A|null,bond_return:N|null,warning:Text,mined:H|null,state:Label,'
        'forfeited_producer_award:A,forfeited_author_pool:A}'
    ),
    "MiningTemplates": '{at:At,payout:H,truncated:B,items:[MiningTemplate,32]}',
    "SignalClose": '{start:N,end:N,yes:A,total:A,outcome:Label,principal:Label|null}',
    "SignalLive": '{status:Label,window_start:N,yes:A,total:A,refunded:B,lock:N|null,activation:N|null}',
    "SignalReceipt": '{height:N,outcome:Label,refunded:B}',
    "SignalWindow": '{at:At,id:H,bit:U,live:SignalLive|null,last_closed:SignalClose|null,receipt:SignalReceipt|null}',
    "GrantRisk": '{at:At,grant:H,limit:A,lost:A,closed:N|null,pinned:B,returned:A,rollback_risk:A}',
    "ScoringStatus": "{backend:Label,workers:N,fallback:Label|null}",
    "WorkStatus": (
        '{mode:Label,definition:H|null,key_height:N|null,key:H|null,difficulty:N|null,'
        'threshold:A|null,prepared:B,trust:Text}'
    ),
    "Peer": '{key:H,up:B,via_relay:B,usable?:B,protocol?:Label|null,domain?:TransportDomain|null}',
    "Transport": '{running:B,key:H|null,protocol:Label|null,domain:TransportDomain|null}',
    "TransportDomain": '{network:U,fork:U,genesis:H,split:H|null}',
    "Log": '{time_ms:N,level:Label,text:Text}',
    "Service": '{enabled:B,account:H,epoch:N,price_in:A,price_out:A,tabs:N}',
    "Payment": '{network:U,fork:U,to:H,asset:H,amount:A,valid_until:N,memo:Text}',
    "Account": '{account:H,label:Label,watch_only:B,address:Label}',
    "Balance": '{at:At,account:H,asset:H,spendable:A,immature:A,locked:A,proof:Ref<BalanceProof>}',
    "Tab": '{at:At,tab_id:H,client:H,terms:Wire<TabOpen>}',
    "TabKey": '{key:Wire<PublicKey>,digest:H}',
    "Entry": (
        '{at:At,id:H,kind:Label,account:H,asset:H,amount:A,unlock:N|null,tab_deposit?:A,payment_deposit?:A,'
        'first_installment?:N,paid?:A,unpaid?:A,canceled?:A}'
    ),
    "Fee": '{at:At,payer:H,base_rate:A,units:N,tip:A,reserve:A,deposits:A,burn:A}',
    "FilingReview": (
        '{at:At,transaction:H,target:H,comparison:N,position:N,index:N,proof_bytes:N,'
        'action_bytes:N,sender:H,payer:H,producer:H,grant:H,asset:H,bond:A,base_rate:A,'
        'max_base_fee:A,tip:A,unit_limit:N,reserve:A,authority_deposits:A,score_deposit:A,'
        'equal_fee:A,mismatch_fee:A,reporter_credit:A,reporter_unlock:N|null,principal_burn:A,'
        'deadline:N,origin_window:N,risk:Text}'
    ),
    "Budget": '{account:H,key_id:U,fee_cap:A,spend_cap:A,expiry:N,requests:U}',
    "Submit": (
        '{at:At,sender:H,lane:U,nonce:N,max_base_fee:A,tip:A,unit_limit:N,valid_until:N,'
        'sponsor:Wire<Sponsor>|null,payer_proof:Wire<Proof>|null,memo:bytes<256>,budget:Budget}'
    ),
    "TransferSubmit": (
        '{at:At,sender:H,lane:U,nonce:N,max_base_fee:A,tip:A,unit_limit?:N,valid_until:N,'
        'sponsor:Wire<Sponsor>|null,payer_proof:Wire<Proof>|null,memo:bytes<256>,budget:Budget}'
    ),
    "ExamPrepared": "{action:Wire<Action>,digest:H,length:N,deposit:A}",
    "ExamPostStatus": "{at:At,id:H,state:Label,seal:At|null,seal_attempts:N|null,assigned:N|null,first_open:N|null,last_open:N|null,opening:At|null,forfeit:N|null,return:N|null,deposit:A|null}",
    "Price": '{price_in:A,price_out:A}',
    "Export": '{source:Select,codec:Label,settings:Ref<Settings>,slice:Wire<Slice>,score:B,path:Text}',
    "Agent": '{source:Select,profile:Label,budget:Budget,signals:U}',
    "Metric": '{at:At,name:Label,value:i128,unit:Label}',
    "Verdict": '{at:At,valid:B,detail:Text,growth?:GrowthPreview}',
    "GrowthPreview": (
        '{at:At,model:H,arithmetic_only:B,load_before:A,load_after:A,panel_before:A,panel_after:A,'
        'service_after:A,post_decay_pair_work:A,post_decay_work:A,post_decay_budget:A,next_ordinal:N,next_subsidy:A,'
        'proposed_tips:A,grant_zero_tips:A,grant_proposed_tips:A,small_panel_keyless:B,'
        'post_decay_small_panel_keyless:B,candidate_work:A,unbonded_work_limit:A,'
        'dense_cells:A,dense_payload_bytes:A,dense_positions:A,dense_position_bytes:A,'
        'dense_operations:A,dense_declaration_bytes:A,dense_work:A,dense_score_exponent:N,'
        'dense_data_exponent:N,dense_position_exponent:N,dense_registration_exponent:N}'
    ),
    "Artifact": '{kind:Label,at:At,parts:N,bytes:N,digest:H}',
    "BountyTokens": '{ids:[U,4096],job_id:H|null,artifact:Ref<BountyTest>|null}',
    "Chat": '{source?:ChatSource,messages:[Message,256],tools:[Tool,128],mode:Wire<Mode03>,max_tokens:U}',
    "Message": '{role:Label,content:Text,name?:Label,tool_call_id?:Label,tool_calls?:[Call,128]}',
    "Tool": '{type:"function",function:{name:Label,description:Text,parameters:JSON}}',
    "Call": '{id:Label,type:"function",function:{name:Label,arguments:Text}}',
    "Completion": '{at:At,message:Message,finish_reason:Label,generation:Ref<Generation>,selection:Selection}',
    "Selection": '{checked:At,release:Wire<Release>,wait:N,age:N,status:Label,fingerprint:H,warning:Text}',
    "ReleaseChoice": '{checked:At,selection:Selection|null,reason:Label|null,earliest:N|null,missing:Wire<Release>|null,wait:N}',
    "SkippedRange": '{at:At,from:N,to:N,found:N,commit:H,filing:H,open:B}',
    "SafetyTarget": '{network:U,fork:U,genesis:H,height:N,block:H,position:N,commit:H,rules:H,draw:H,before:H,after:H}',
    "SafetyReplay": '{prompt_verified:B,before_prohibited:B,after_prohibited:B,models_verified:B}',
    "SafetyPrepared": '{action:Wire<Action>,review_cutoff:N,open_until?:N}',
    "SafetyPreview": (
        '{at:At,target:SafetyTarget,reporter:H,sponsor:H|null,height:N,valid_until:N,fee_cap:A,review_cutoff:N,'
        'last_review_commit:N,open_until?:N,expires:N|null,principal:A|null,author:H|null,action:Label,'
        'pair_verified:B,replay:SafetyReplay|null,consequences:Text}'
    ),
    "PledgePreview": (
        '{at:At,core:H,author:H,payer:H,start:N,trial:N,registration_close:N,draw_height:N,landing:N,'
        'expected:H|null,registration_burn:A,principal:A,omitted_return:N,accepted_return:N,'
        'ordinary_installments:[N,7],repair_only:B,pledge_verified:B,consequences:Text}'
    ),
    "SafetyStatus": '{at:At,tests:N,passed:N,open_since:N|null,open_tests:N,fund:A,waiting:A,waiting_amount:A}',
    "SafetyRepair": '{height:N,commit:H,author:H}',
    "SafetyFinding": (
        '{at:At,commit:H,author:H,landing:N,test:H,ordinal:N,behavior:Label,filing:H,reporter:H,'
        'first:B,state:Label,repair:SafetyRepair|null,seized:A,burned:A}'
    ),
    "SafetyPayment": '{at:At,sequence:A|null,kind:Label,commit:H,to:H,amount:A,state:Label,place:A|null,height:N|null,reason:Label|null}',
    "SafetyObligation": '{id:H,target:H,state:Label,review_cutoff:N,valid_until:N|null,open_until:N|null,expires:N|null}',
    "SafetyHolding": (
        '{source:Label,state:Label,id:H,commit:H,author:H|null,payee:H,landing:N|null,origin:N|null,'
        'amount:A,paid:A,unpaid:A,canceled:A,next_due:N|null,next_amount:A|null,deadline:N|null,'
        'reason:Label|null,filing:H|null,expires?:N,expiry_disposition?:Label}'
    ),
    "WalletSafety": (
        '{at:At,account:H,spendable:A,locked_deposit:A,immature:A,checked_safety:B,checked_history?:B,'
        'close_blocked:B|null,obligations:[SafetyObligation,4096],holdings:[SafetyHolding,4096]}'
    ),
    "ConsentBudget": '{requests:U,amounts:{fees:A,spend:A,assets:[{asset:H,cap:A},4096]}}',
    "HostConsentStatus": '{id:H,p2p:B,localhost:B,money:B,height_expiry:N,expired:B,caps:ConsentBudget,used:ConsentBudget}',
    "ConsentStatus": '{operations:[Label,256],expires_ms:N,host:HostConsentStatus|null}',
    "ApprovalSummary": (
        '{id:H,state:Label,operation:Label,effect:Label,amount:A|null,asset:H|null,created_ms:N,expires_ms:N,'
        'settled_ms:N|null,reason:Label|null,principal:Label,client:Label,hosted:B,role:Label,console:B}'
    ),
    "ApprovalReview": '{id:H,terms:H,created_ms:N,expires_ms:N,role:Label,console:B,review:JSON}',
    "ApprovalDecision": '{id:H,expires_ms:N}',
    "TrainingStatus": '{loop:TrainingLoop|null,control:TrainingControl,models:[Text,16]}',
    "TrainingControl": '{run:B,max_memory:N|null,steering:Text}',
    "TrainingLoop": (
        '{state:Label|null,since:N|null,written:N,paused_reason:Text|null,machine:Label|null,trial:TrainingTr'
        'ial|null,plan:TrainingPlan|null,local:TrainingResult,resources:TrainingResources}'
    ),
    "TrainingTrial": '{anchor:H|null,start:N|null,seal:N|null,draw_height:N|null,last:N|null}',
    "TrainingPlan": (
        '{method:Label|null,regions:[Label,64],data:[TrainingData,64],rationale:Text|null,steering:Label|null'
        '}'
    ),
    "TrainingData": '{source:Label,weight:A|null}',
    "TrainingResult": '{exam_gain:i128|null,floor:i128|null,heldout_before:i128|null,heldout_after:i128|null}',
    "TrainingResources": '{memory:N|null,memory_cap:N|null,gpu:Label|null}',
    "TrainingAttempt": (
        '{time:N|null,trial:TrainingTrial|null,commit:H|null,method:Label|null,data:[TrainingData,64],rationa'
        'le:Text|null,steering:Label|null,exam_gain:i128|null,floor:i128|null,heldout_change:i128|null,submit'
        'ted:B,why:Text|null,outcome:Label|null,verdict:Label|null,gain:i128|null,award:A|null,burn:A|null,fe'
        'es:A|null}'
    ),
    "DataSource": (
        '{id:Label,digest:H,name:Label|null,url:Text|null,revision:Label|null,license:Label|null,license_evid'
        'ence_url:Text|null,size:N|null,origin:Label|null,note:Text|null,status:Label,decided_at:N|null}'
    ),
    "NewAccount": '{account:Account,phrase:Text<1024>|null}',
    "MiningSetup": (
        '{payout:H|null,threads:U|null,start:B,running:B,problem:Label|null,cores:U,'
        'default_threads:U,available:B,state:Label,blocked:B}'
    ),
    "PendingTx": (
        '{at:At,id:H,account:H,tags:[U,64],bytes:N,units:N,max_base_fee:A,tip:A,valid_until:N,'
        'to:H|null,asset:H|null,amount:A|null}'
    ),
})

# §2, lines 305–406. Pagination and J expand in _operation.
_ORDINARY = """
R node/status -> Status
R node/principal -> PrincipalStatus
R archive/check challenge:H genesis:H split:H|null at:At -> ArchiveCheck
R node/start-info -> Status
R node/peers -> Page<Peer>
R node/transport -> Transport
L node/peer-add key:H -> Ack
R node/relay-status -> Page<Peer>
L node/relay-set mode:U keys:[H,128] -> Ack
R node/logs -> Page<Log>
L node/stop -> Ack
L node/sync checkpoint?:Ref<Checkpoint> snapshot?:Ref<SnapshotIndex> -> J(Status)
H node/finality-recover history:At -> Ack
R chain/head -> At
R chain/block source:Select -> Ref<Genesis> or Ref<BlockHeader>
R chain/blocks source:Select -> Page<At>
R chain/tx id:H -> Ref<SignedTx>
R chain/receipts source:Select -> Page<Ref<Receipt>>
R chain/search id:H -> Page<Entry>
R chain/trials source:Select -> Page<Deadline>
R chain/item-proof at:At comparison:N position:N -> Ref<ItemDispute>
R chain/dispute-review at:At tx:Ref<Tx> payer_proof?:Wire<Proof> -> FilingReview
L chain/relay-dispute proof:Ref<ItemDispute> -> J(Id)
R exam/post-status id:H -> ExamPostStatus
R exam/posts -> Page<ExamPostStatus>
R exam/view source:Select draw_height:N -> Ref<View>
R exam/plan source:Select start:N -> ExamPlan
R exam/plan-view source:Select start:N -> Page<Metric>
R model/selection source?:ChatSource -> ReleaseChoice
R model/skipped -> Page<SkippedRange>
R model/info source:Select -> Wire<Release>
R model/versions source:Select -> Page<Wire<Release>>
L model/pull source:Select -> J(Release)
L model/export export:Export -> J(ExportIndex)
R model/diff from:Select to:Select common_panel?:H -> J(Page<Entry>)
L model/update to:Select -> J(Release)
L model/follow every?:N gain?:N head?:B -> J(Release)
L model/release source:Select previous?:Select publish:B -> J(Release)
L model/patch from:Select to:Select publish:B -> J(Patch)
R model/slices-preview export:Export -> J(Page<Metric>)
R model/verify source:Select -> J(Verdict)
L chat/complete chat:Chat -> J(Completion)
R serve/status -> Service
P serve/start account:H release:Ref<Release> price:Price budget:Budget -> J(Service)
L serve/stop -> Ack
P serve/set-price account:H price:Price -> Ack
R serve/earnings account:H -> Page<Entry>
R serve/tabs account:H -> Page<Tab>
R serve/providers source:Select -> Page<Ref<Announcement>>
P serve/request request:Ref<Request> quote:Ref<Announcement> unprotected:B budget:Budget filing_reporter?:H -> J(Response)
R serve/check evidence:Ref<DisputeEvidence> -> J(Verdict)
L serve/check-external evidence:Ref<DisputeEvidence> checker:H disclose:B -> J(Verdict)
P serve/paid-check evidence:Ref<DisputeEvidence> payment:Ref<SignedTx> checker:H disclose:B budget:Budget -> J(Verdict)
P serve/tab-total tab:H response:Ref<Response> budget:Budget -> Ref<SignedTotal>
L serve/tab-key-create -> TabKey
R serve/tab-keys -> Page<TabKey>
R wallet/accounts -> Page<Account>
L wallet/watch-add account:H label:Label -> Account
L wallet/watch-remove account:H -> Ack
R wallet/balance account:H asset:H source:Select -> Balance
R wallet/receive account:H -> Account
R wallet/resolve name:Label source:Select -> Account
L wallet/payment-request payment:Payment -> Payment
R wallet/history account:H -> Page<Entry>
R wallet/holdings account:H -> Page<Holding>
R wallet/locks account:H -> Page<PaymentLock>
R wallet/recurring-payments account:H -> Page<RecurringPayment>
R wallet/storage-price -> StoragePrice
R wallet/earnings account:H -> Page<Entry>
R wallet/estimate-fee tx:Ref<Tx> -> Fee
R wallet/review-ownership at:At signed:bytes<65536> -> OwnershipReview
R wallet/sponsor-estimate tx:Ref<Tx> -> Fee
H wallet/sponsor-sign tx:Ref<Tx> disclose?:true -> Wire<Proof>
H wallet/submit signed:Ref<SignedTx> disclose?:true -> Id
S wallet/relay-signed at:At signed:Ref<SignedTx> budget:Budget -> Id
R wallet/session-status session?:SessionSelector -> SessionStatus
R wallet/session-keys account:H -> Page<Ref<SessionRecord>>
R wallet/recovery account:H -> Wire<PendingRecovery>|null
R wallet/swap-plan chain:Label amount:A refund_height:N counter_deadline:N -> Page<Metric>
R work/probes source:Select probe:Ref<Vector> -> J(Page<Metric>)
R work/loss-map source:Select -> Page<Metric>
R work/behavior-map source:Select -> Page<Metric>
R work/regions source:Select -> Page<Ref<Region>>
T work/build agent:Agent -> J(EditPayload)
T work/check-local source:Select payload:Ref<EditPayload> proposed_tips?:A -> J(Verdict)
L work/commit-prepare payload:Ref<EditPayload> repair_only?:B expected?:H sign?:B -> CommitPrepared
T work/commit commit:Ref<Commitment> budget:Budget prepared?:H authority?:bytes<131072> -> CommitReceipt
T work/reveal opening?:Ref<Reveal> payload?:Ref<EditPayload> commit?:H budget:Budget -> Id
R work/mining-status payout:H -> MiningStatus
R work/mining-templates payout:H -> MiningTemplates
R work/mining-exposure payout:H source:Select -> Page<GrantRisk>
R work/parent-status commit:H source:Select -> ParentStatus
R work/predicted-risk source:Select attempts:[PredictedLink,128] complete:B proposed?:ProposedRegistration -> PredictedRisk
R work/release-status commit:H source:Select -> ReleaseStatus
R work/check-trial opening:Ref<Reveal> source:Select backend?:Label -> J(Page<Metric>)
R work/my-edits account:H -> Page<Entry>
R work/results commit:H -> Page<Metric>
T work/agent-start agent:Agent -> J(Page<Entry>)
R work/agent-profiles -> Page<AgentProfile>
L work/agent-stop job_id:H -> Ack
R work/agent-status job_id:H -> Progress
R work/training-status -> TrainingStatus
R work/training-history -> Page<TrainingAttempt>
R work/data-sources -> Page<DataSource>
L work/training-control run:B max_memory?:N steering:Text -> Ack
L work/source-add name:Label url:Text<1024> revision:Label license:Label license_evidence_url:Text<1024> size?:N note?:Text<1000> -> Ack
L work/source-decide id:Label digest:H approve:B -> Ack
R bounty/list source:Select -> Page<Entry>
R bounty/show id:H -> Ref<BountyRecord>
R bounty/tokenize text:Text<16384> store?:B -> BountyTokens
R compute/benchmark source:Select backend:Label -> J(Page<Metric>)
R compute/scorer-backends -> Page<Label>
R compute/budget source:Select start?:N -> Page<Metric>
R upgrade/proposals source:Select -> Page<Ref<Proposal>>
R upgrade/show id:H -> Ref<Proposal>
R upgrade/my-signals account:H -> U
R upgrade/signal-window id:H source:Select -> SignalWindow
L upgrade/set-signals account:H signals:U at:At -> Ack
H upgrade/reject proposal:H at:At -> Ack
R verify/block source:Select check?:Label -> J(Verdict)
R verify/dispute proof:Ref<ItemDispute> -> J(Verdict)
R verify/edit commit:H source:Select -> J(Verdict)
R verify/model-hash source:Select -> J(Verdict)
R verify/export-file index:Ref<ExportIndex> path:Text -> J(Verdict)
R verify/state proof:Ref<BalanceProof> at:At -> Verdict
R verify/transaction proof:Ref<TxProof> at:At -> Verdict
R verify/receipt proof:Ref<ReceiptProof> at:At -> Verdict
R verify/ancestry proof:Ref<Ancestry> at:At -> Verdict
R jobs/status job_id:H -> Progress
R jobs/list -> Page<Progress>
R jobs/page job_id:H cursor?:Text -> Page<Metric> or Page<Entry>
L jobs/cancel job_id:H -> Ack
R jobs/read id:H offset:N length:U -> bytes<1048576>
L jobs/import path:Text type:Label bytes:N digest:H -> J(Artifact)
H work/pledge path:Text -> Id
H work/repair-submit path:Text -> Id
H safety/preview path:Text -> SafetyPreview or SafetyReplay or PledgePreview
H safety/prepare path:Text -> SafetyPrepared
R safety/status source:Select -> SafetyStatus
R safety/findings commit?:H -> Page<SafetyFinding>
R safety/payments commit?:H -> Page<SafetyPayment>
R wallet/safety account:H source:Select -> WalletSafety
R consent/status -> ConsentStatus
R approval/list -> Page<ApprovalSummary>
R approval/show id:H -> ApprovalReview
L approval/approve id:H terms:H -> ApprovalDecision
L approval/deny id:H -> Ack
L wallet/new-account label?:Label password:Text -> NewAccount
R work/mining-setup -> MiningSetup
L work/mining-start payout:H threads:U -> Ack
L work/mining-stop -> Ack
R chain/pending -> Page<PendingTx>
"""

# §2.1, lines 641–691. Each row has the same Submit and Wire<Action> fields.
_TAGGED = """
S wallet/send 0
S wallet/batch-send 1
H wallet/set-auth 2
H wallet/session-key-add 3
H wallet/session-key-revoke 4
H wallet/recovery-start 5
H wallet/recovery-cancel 6
H wallet/recovery-finish 7
H wallet/close-account 8
S wallet/time-lock 9
S wallet/hash-lock 10
S wallet/claim 11
S wallet/refund 12
S wallet/escrow-open 13
H wallet/escrow-release 14
H wallet/escrow-refund 15
S wallet/stream-open 16
S wallet/stream-withdraw 17
H wallet/stream-cancel 18
S wallet/schedule-open 19
S wallet/schedule-claim 20
H wallet/schedule-cancel 21
S bounty/open 22
S bounty/reveal 23
S bounty/settle 24
H wallet/stake 25
H wallet/unstake 26
H wallet/withdraw 27
H wallet/name-register 28
H wallet/name-renew 29
H wallet/name-transfer 30
H wallet/name-set-target 31
H wallet/asset-create 32
H wallet/asset-mint 33
H wallet/asset-burn 34
H wallet/asset-set-authority 35
S wallet/tab-open 36
S wallet/tab-top-up 37
H wallet/tab-redeem 38
S wallet/tab-close 39
H wallet/contract-deploy 40
S wallet/contract-call 41
H wallet/mining-grant 42
H wallet/mining-close 43
H upgrade/propose 50
H serve/provider-register 51
H serve/provider-update 52
H serve/dispute 53
H chain/dispute 55
H exam/post 56
H exam/open 57
H safety/commit 58
H safety/open 59
"""


# §2.1, lines 624–638 and 694–698. §4, line 838 covers training separately.
DIRECT_DISCLOSURE_TAGS = (53, 56, 57, 59)
DISCLOSURE_TAGS = (53, 56, 57, 58, 59)
PRIVATE_TERMINAL_TAGS = frozenset((
    *range(2, 9), 14, 15, 18, 21, *range(25, 36), 38, 42, 43, *range(50, 54), *range(55, 60),
))
PRIVATE_TERMINAL_OPERATIONS = frozenset((
    "node/finality-recover", "upgrade/reject", "wallet/sponsor-sign", "wallet/submit",
    "safety/preview", "safety/prepare", "work/pledge", "work/repair-submit",
))
UNIQUE_TRANSFER_ROLE = "H"
ACTION_BATCH_LIMITS = (1, 64)
TRAINING_ACTION_TAGS = MappingProxyType({"work/commit": 48, "work/reveal": 49})


def _ordinary_operations():
    for line in _ORDINARY.strip().splitlines():
        request, result = line.split(" -> ")
        role, name, *fields = request.split()
        disclosure_tags = DISCLOSURE_TAGS if name in ("wallet/sponsor-sign", "wallet/submit") else ()
        yield _operation(role, name, _fields(" ".join(fields)), result, disclosure_tags=disclosure_tags)


def _tagged_operations():
    for line in _TAGGED.strip().splitlines():
        role, name, tag_text = line.split()
        tag = int(tag_text)
        submit = "TransferSubmit" if tag in (0, 1) else "Submit"
        fields = _fields(f"submit:{submit} action:Wire<Action>")
        disclosure_tags = ()
        if 22 <= tag <= 24:
            # Spec 13 §2.1: without a sender proof the node signs with the approved
            # session key.
            fields += _fields("sender_proof?:Wire<Proof>")
        if tag in DIRECT_DISCLOSURE_TAGS:
            fields += _fields("disclose:true")
            disclosure_tags = (tag,)
        yield _operation(role, name, fields, "Id", tag=tag, disclosure_tags=disclosure_tags)


OPERATIONS = (
    *_ordinary_operations(),
    *_tagged_operations(),
    _operation("S", "wallet/actions",
               _fields(f"submit:Submit actions:[Wire<Action>,{ACTION_BATCH_LIMITS[1]}] disclose?:true"), "Id",
               disclosure_tags=DISCLOSURE_TAGS),
)

# §1.2, lines 196–201. Credential rules apply before dispatch.
CONTROLS = (
    Control("/v1/auth/attach", "bootstrap",
            _fields("principal:Label client:Label network:U fork:U operations:[Label,256] seconds:U"),
            "{id:H,handle:Text,expires_ms:N}"),
    Control("/v1/auth/revoke", "bootstrap or named handle", _fields("id:H"), "Ack"),
    Control("/v1/auth/ticket", "launcher handle approved for dashboard",
            _fields("origin:Text"), "{ticket:Text,expires_ms:N}"),
    Control("/v1/auth/exchange", "same-origin browser without credential",
            _fields("ticket:Text"), "{id:H,csrf:Text,expires_ms:N}", sets_session_cookie=True),
)

# §3, lines 743–758 and 793–796. Agent uses the existing work/agent-start tool.
LOCAL_ENTRIES = (
    LocalEntry("nacre node start", "L", _fields("kind?:Label relay?:B home_router?:B check?:Label"),
               "foreground Status, eventual exit", "host-permitted",
               mcp_name="nacre_node_start", mcp_result="Job"),
    LocalEntry("nacre node stop-check", "R", (), "{running:B,pending:Deadline|null}",
               "local CLI with node/status access when running"),
    LocalEntry("nacre node provision", "L", _fields("bundle:Text genesis:H"),
               "{genesis:H}", "host with approved data and import directories"),
    LocalEntry("nacre mcp", None, (), "stdio session, eventual exit", "local launcher"),
    LocalEntry("nacre approval approve", None, _fields("operation:Label client?:Label request:Text"),
               "single-use decision reference", "local human console"),
    LocalEntry("nacre approval cancel", None, _fields("id:H"), "no response", "local human console"),
    LocalEntry("nacre dashboard", None, _fields("ticket?:B"), "single-use URL ≤4096 bytes",
               "local principal or AgentHub dashboard.ticket"),
    LocalEntry("nacre agent", "T", _fields("agent:Agent"), "Job",
               "training handle", mcp_operation="work/agent-start"),
    LocalEntry("nacre wallet create", "H", _fields("recovery_file?:Text"), "Account", "human CLI, private terminal"),
    LocalEntry("nacre wallet restore", "H", _fields("backup?:Text scan?:U"), "Account", "human CLI, private terminal"),
    LocalEntry("nacre wallet create-account", "H", _fields("label:Label"), "Account", "human CLI"),
    LocalEntry("nacre wallet backup", "H", _fields("path:Text"), "Ack", "human CLI, encrypted backup"),
    LocalEntry("nacre wallet export-key", "H", _fields("account:H path:Text"), "Ack", "human CLI, encrypted export"),
    LocalEntry("nacre wallet unlock", "H", _fields("seconds:U"), "Ack", "bounded human CLI signing context"),
    LocalEntry("nacre wallet session-key-new", "H", _fields("account:H key_id:U"), "Wire<PublicKey>",
               "human CLI, session seed in the approved sessions directory, public output only"),
    LocalEntry("nacre mining key-create", None, (), "Wire<PublicKey>", "isolated host setup, public output only"),
    LocalEntry("nacre mining run", None, _fields("payout:H grant?:H"), "foreground MiningStatus, eventual exit",
               "host-configured local service"),
    LocalEntry("nacre wallet training-grant", "H",
               _fields("anchor:H start:N trial:N author:H delegate:Wire<Key>"), "Wire<Sig>",
               "human CLI, nonspending grant"),
    LocalEntry("nacre exam prepare", "H", _fields("candidate:H"), "ExamPrepared",
               "human CLI, protected draft"),
    LocalEntry("nacre exam open-seal", "H", _fields("seal:H submit:Submit disclose:true"), "Id",
               "human CLI, protected draft"),
    LocalEntry("nacre wallet sign", "H", _fields("tx:Ref<Tx> disclose?:true"), "Wire<Proof>",
               "human CLI primary or recovery, reviewed locally", disclosure_tags=DISCLOSURE_TAGS),
)
ALIASES = (
    Alias("nacre node peer add", "node/peer-add"),
    Alias("nacre wallet lock", "wallet/time-lock"),
    Alias("nacre wallet vesting", "wallet/stream-open"),
    Alias("nacre wallet swap-open", "wallet/hash-lock"),
    Alias("nacre wallet swap-claim", "wallet/claim"),
    Alias("nacre wallet swap-refund", "wallet/refund"),
)

# §4, lines 813–816.
MCP_RESOURCES = ("nacre://manual", "nacre://contributor-manual", "nacre://status")


def binding_entries(binding):
    """Yield (spelling, row) pairs, including entries specific to this binding."""
    if binding == "http":
        for row in OPERATIONS:
            yield "/v1/" + row.name, row
        for control in CONTROLS:
            yield control.http_path, control
    elif binding == "cli":
        for row in OPERATIONS:
            yield "nacre " + row.name.replace("/", " "), row
        for entry in (*ALIASES, *LOCAL_ENTRIES):
            yield entry.cli_name, entry
    elif binding == "mcp":
        for row in OPERATIONS:
            yield "nacre_" + row.name.replace("/", "_").replace("-", "_"), row
        for entry in LOCAL_ENTRIES:
            if entry.mcp_name:
                yield entry.mcp_name, entry
    else:
        raise ValueError(f"unknown binding {binding!r}")


def _binding_index(binding, entries):
    index = {}
    for spelling, entry in entries:
        # The console and dashboard approval forms share a CLI spelling.
        local_approval = (
            binding == "cli" and spelling == "nacre approval approve" and isinstance(entry, LocalEntry)
        )
        index_key = (spelling, local_approval)
        if index_key in index:
            raise AssertionError(f"{binding} duplicate spelling: {spelling}")
        index[index_key] = entry
    return index


def assert_binding_parity(binding, actual_entries):
    """Compare registry pairs to the expected values, checking duplicates first.

    Supply the pairs as exported, before indexing by name. Adapt their values
    to Operation, Alias, Control or LocalEntry and use the actual spellings.
    """
    expected = _binding_index(binding, binding_entries(binding))
    actual = _binding_index(binding, actual_entries)
    missing = expected.keys() - actual.keys()
    unexpected = actual.keys() - expected.keys()
    changed = {key for key in expected.keys() & actual.keys() if actual[key] != expected[key]}
    if missing or unexpected or changed:
        raise AssertionError(
            f"{binding} inventory differs: missing={sorted(key[0] for key in missing)}, "
            f"unexpected={sorted(key[0] for key in unexpected)}, changed={sorted(key[0] for key in changed)}"
        )
