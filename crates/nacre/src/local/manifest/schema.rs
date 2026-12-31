//! Closed shapes, primitive bounds, and the shared response envelope in spec 13.

/* Keep bounds that appear in a shape expression in sync with their numeric
 * values. Array maxima count elements, and bytes<N> counts decoded bytes. */
macro_rules! bounded_shape {
    ($bound:ident = $value:literal, $shape:ident = $prefix:literal + $suffix:literal) => {
        pub(in crate::local) const $bound: usize = $value;
        pub(super) const $shape: &str = concat!($prefix, stringify!($value), $suffix);
    };
}
macro_rules! submit_shape {
    ($units:literal) => {
        concat!(
            "{at:At,sender:H,lane:U,nonce:N,max_base_fee:A,tip:A,",
            $units,
            ",valid_until:N,sponsor:Wire<Sponsor>|null,payer_proof:Wire<Proof>|null,",
            "memo:bytes<256>,budget:Budget}"
        )
    };
}
bounded_shape!(
    PAGE_MAX = 100,
    PAGE_SHAPE = "{items:[T," + "],next_cursor:Text|null}"
);
bounded_shape!(
    ACTION_BATCH_MAX = 64,
    ACTION_BATCH_SHAPE = "[Wire<Action>," + "]"
);
bounded_shape!(READ_BYTES = 1048576, READ_SHAPE = "bytes<" + ">");

pub(crate) const JSON_BYTES: usize = 16777216;
pub(in crate::local) const JSON_DEPTH: usize = 32;
pub(in crate::local) const PAGE_MIN: usize = 1;
pub(in crate::local) const PAGE_DEFAULT: usize = 20;
pub(in crate::local) const READ_MIN: usize = 1;
pub(in crate::local) const ACTION_BATCH_MIN: usize = 1;
pub(in crate::local) const TEXT_BYTES: usize = 4096;
pub(in crate::local) const LABEL_BYTES: usize = 128;
pub(in crate::local) const HASH_HEX_CHARS: usize = 64;
pub(in crate::local) const TEMPLATE_FANOUT: usize = 4096;
pub(in crate::local) const TEMPLATE_DEPTH: usize = 16;
pub(in crate::local) const TEMPLATE_ARGUMENTS: usize = 128;
pub(in crate::local) const F32_SETTINGS_BYTES: usize = 0;
pub(in crate::local) const SUBMIT_LANES: usize = 16;
pub(in crate::local) const ACTIVE_JOBS: usize = 16;
pub(in crate::local) const RETAINED_JOBS: usize = 1024;
pub(in crate::local) const TICKET_SECONDS: usize = 120;
pub(in crate::local) const SESSION_SECONDS: usize = 28800;

pub(in crate::local) const PRIMITIVES: &[(&str, &str)] = &[
    ("U", "u32 JSON integer"),
    ("N", "u64 canonical unsigned decimal string"),
    ("A", "u128 canonical unsigned decimal string"),
    ("i128", "i128 canonical signed decimal string"),
    ("H", "fixed-length lowercase hexadecimal string"),
    ("B", "JSON boolean"),
    ("Text", "bounded UTF-8 string"),
    ("Text<N>", "UTF-8 string, at most N bytes"),
    ("Label", "bounded UTF-8 string"),
    (
        "bytes<N>",
        "canonical unpadded base64url, at most N decoded bytes",
    ),
    (
        "Wire<T>",
        "canonical unpadded base64url of canonical NBE, subject to the owner limits for T",
    ),
    ("JSON", "JSON Schema object subject to local JSON bounds"),
    ("Code", "shared error code"),
];

// Label fields with enumerated values in §1.1, including the 01 template roles.
pub(in crate::local) const ENUM_VALUES: &[(&str, &[&str])] = &[
    ("TrainingReport.route", &["terminal", "independent"]),
    (
        "ActivityBlock.outcome",
        &["ordinary", "active", "failed", "rejected"],
    ),
    ("ArchiveCheck.mode", &["sample", "all"]),
    (
        "Completion.finish_reason",
        &["tool_calls", "stop", "length"],
    ),
    ("Export.codec", &["safetensors", "gguf", "fp8"]),
    ("Message.role", &["system", "user", "assistant", "tool"]),
    (
        "Progress.state",
        &[
            "queued",
            "running",
            "paused",
            "complete",
            "failed",
            "cancelled",
        ],
    ),
    ("verify/block.check", &["sample", "all"]),
    (
        "work/check-trial.backend",
        &["auto", "cpu", "metal", "cuda"],
    ),
    ("WorkStatus.mode", &["full", "cache", "skipped"]),
    ("SignalLive.status", &["defined", "started", "locked-in"]),
    (
        "SignalClose.outcome",
        &["continued", "locked-in", "timed-out", "superseded"],
    ),
    ("SignalClose.principal", &["refund", "burn"]),
    (
        "ApprovalSummary.state",
        &["pending", "approved", "used", "denied", "expired", "stale"],
    ),
    (
        "SignalReceipt.outcome",
        &["active", "failed", "rejected", "timed-out", "superseded"],
    ),
];

pub(in crate::local) const SCHEMAS: &[(&str, &str)] = &[
    ("Ref<T>", "{id:H,bytes:N,type:Label}"),
    ("Page<T>", PAGE_SHAPE),
    ("At", "{network:U,fork:U,height:N,block_id:H}"),
    ("Select", "{at:At} or {height:N} or {head:true}"),
    (
        "ExamInventory",
        "{at:At,rules:H,release:H,manifest:H,pool:H,suites:H,policy:U,tokenizer:H,total:N,digest:H}",
    ),
    (
        "ExamDocument",
        "{binding:ExamInventory,index:N,document:Ref<Document>,kind:U,sha256:H,token_count:U,loss_kinds:[U,7],base:B}",
    ),
    (
        "EditActivity",
        "{header:ActivityHeader} or {block:ActivityBlock} or {edit:ActivityEdit} or {part:ActivityPart}",
    ),
    (
        "ActivityHeader",
        "{from:At,at:At,from_rules:H,rules:H,from_model:H,model:H,next:Deadline|null,live:N,blocks:N,accepted:N}",
    ),
    ("ActivityBlock", "{at:At,parent:H,outcome:Label,accepted:N}"),
    (
        "ActivityEdit",
        "{at:At,commit:H,author:H,deadline:Deadline,repair_only:B,expected:H|null,bounty:H|null,target:Wire<Target>|null,declaration_bytes:N,accesses:N}",
    ),
    (
        "ActivityPart",
        "{commit:H,offset:N,declaration:bytes<1048576>} or {commit:H,offset:N,region:Wire<Region>,owner:Text,slot:U|null,shape:[U,3],mode:U} or {commit:H,offset:N,change:N,layer:Wire<LayerRef>|null}",
    ),
    ("Objectives", "{repair:B,bounties:B,safety_reports:B}"),
    (
        "TrainingReport",
        "{id:H,at:At,commit:H,landing:N,position:N,behavior:Label,route:Label,state:Label,reservation:H|null,filing:H|null,posted:N|null,open_until:N|null,expires:N|null,principal:A,disposition:Label,fees:A|null,direct:A|null,topup:A|null,funded:A|null,outcome:U|null,why:Text,next:Label}",
    ),
    (
        "BountyStatus",
        "{at:At,id:H,opened:At,trial_blocks:N,window:N,settled:At|null,revealed_at:At|null,tags:[TagResult,2],refund:A|null}",
    ),
    (
        "TagResult",
        "{height:N,position:N,commit:H,author:H,gain:i128|null,paid:A|null}",
    ),
    (
        "ChatSource",
        "{stable:true} or {latest:true} or {at:At} or {height:N}",
    ),
    (
        "Deadline",
        "{anchor:H,start:N,trial:N,seal:N,draw_height:N,first:N,last:N}",
    ),
    // Policy 0 returns enabled=false, a null plan and 1544 rows. The draw
    // stays null until the release checks pass and for a cancelled trial.
    (
        "ExamPlan",
        "{at:At,deadline:Deadline,rules:H,pool:H,enabled:B,plan:Wire<Plan>|null,rows:N,draw:H|null}",
    ),
    (
        "ParentStatus",
        "{at:At,commit:H,deadline:Deadline,author:H,payer:H,burn:A,registered:N,\
        expected:H|null,due:N|null,observed:At|null,actual:H|null,link:Label,attempt:Label,occupied:B}",
    ),
    ("PredictedLink", "{commit:H,depends_on:H|null}"),
    ("ProposedRegistration", "{start:N,uses:N,structural:B}"),
    ("ProposedBurn", "{start:N,burn_if_registered:A}"),
    (
        "PredictedAttempt",
        "{commit:H,depends_on:H|null,link_known:B,status:ParentStatus|null}",
    ),
    (
        "PredictedRisk",
        "{at:At,attempts:[PredictedAttempt,128],coverage_complete:B,known_live:N,registered_burn:A,\
        possible_burn:A,mismatched_burn:A,later_starts_per_path_bound:N,proposed:ProposedBurn|null}",
    ),
    (
        "DrawDisclosure",
        "{id:H,seed:H,view:H,draw:H,input:H,current_input:B|null,expected:H|null,rebase:B,signals:U,checked_through:N}",
    ),
    (
        "ReleaseStatus",
        "{registration:ParentStatus,phase:Label,signal_mask:U|null,accepted_position:N|null,fee:A,\
        disclosures:N,latest:DrawDisclosure|null,measured:TrialMeasurement|null,check?:CheckTiming}",
    ),
    (
        "TrialMeasurement",
        "{at:At,draw:H,parent_model:H,child_model:H,accepted:B,refusal:Label|null,gain:i128,\
        standard_error:N,floor:A,z_score:A,required_gain:A,gain_pass:B,guards_pass:B,\
        guards:[TrialGuard,32],credit:N,credited_gain:N|null,demand:N,accepted_gain:N|null,\
        wins:N,losses:N,ties:N}",
    ),
    (
        "TrialGuard",
        "{guard:Label,kind:U,column:U,margin:Label,rows:N,baseline:i128,child:i128,change:i128,\
        allowance:i128,pass:B}",
    ),
    (
        "TrainingKeyItem",
        r#"{kind:"local",label:Label,limit:A,end_ms:N,replace?:H} or {kind:"join",label:Label,limit:A,end_ms:N,replace?:H} or {kind:"import",file:bytes<16384>} or {kind:"revoke",fingerprint:H} or {kind:"payments",label:Label,limit:A,end_ms:N,recipients:[H,64]|null,replace?:H}"#,
    ),
    ("TrainingRequest", "{id:H,expires_ms:N}"),
    ("TrainingJoin", "{file:bytes<16384>,fingerprint:H}"),
    (
        "TrainingMachines",
        "{at:At,author:H,spendable:A,pledge:A,registration_fee:A,suggested_limit:A,suggested_end_ms:N,minimum_end_ms:N,prerequisites:[Label,64],combined_limit:A,pending_exposure:A,items:[TrainingMachine,100],next_cursor:Text|null}",
    ),
    (
        "TrainingMachine",
        "{label:Label|null,local:B,fingerprint:H,kind:Label,actions:N,recipients:[H,64]|null,limit:A,used:A,remaining:A,local_remaining:A|null,expiry:N,end_ms:N,state:Label,tx:H|null,blocker:Text|null,id:H|null,comparison:H|null}",
    ),
    ("Ack", "{accepted:B}"),
    (
        "SignalWindow",
        "{at:At,id:H,bit:U,live:SignalLive|null,last_closed:SignalClose|null,receipt:SignalReceipt|null}",
    ),
    (
        "SignalLive",
        "{status:Label,window_start:N,yes:A,total:A,refunded:B,lock:N|null,activation:N|null}",
    ),
    (
        "SignalClose",
        "{start:N,end:N,yes:A,total:A,outcome:Label,principal:Label|null}",
    ),
    ("SignalReceipt", "{height:N,outcome:Label,refunded:B}"),
    ("Id", "{id:H}"),
    (
        "CommitReceipt",
        "{id:H,burn_if_registered:A,burn_if_skipped:A,refund_on_omission:A,burn_at_parent:A|null,\
        register_by:N}",
    ),
    // A record prepared at the head for the isolated signer. A record the
    // node's automation session signed names the signed commitment and the
    // authority after its core.
    (
        "CommitPrepared",
        "{at:At,prepared:H,deadline:Deadline,register_by:N,author:H,payer:H,payload:H,\
        payload_bytes:N,fee:A,stamp_bits:U,stamp:N,rebase:B,initial:B,core:bytes<9437184>,\
        commit:Ref<Commitment>|null,authority:bytes<131072>|null,filing?:FilingRecovery}",
    ),
    (
        "FilingRecovery",
        "{at:At,state:Label,carried_at:At|null,queue_absent:B,retry_remaining:B}",
    ),
    ("Job", "{job_id:H}"),
    (
        "Progress",
        "{job_id:H,state:Label,done:N,total:N,at:At,result:Ref<Artifact>|null,error:Code|null,operation?:Label|null,\
        check?:CheckTiming,message?:Text<128>}",
    ),
    // A check-trial job's release deadline and scoring rate.
    (
        "CheckTiming",
        "{job_id:H,state:Label,release_by:N,blocks_left:N,release_by_ms:N|null,rows_scored:N,\
        rows_total:N,finish_ms:N|null,in_time:B|null}",
    ),
    ("OpenAiStatus", "{enabled:B,address:Text|null}"),
    (
        "PrincipalStatus",
        "{principal:Label,work_account:H,training_account:H|null,work_approval:WorkApproval|null}",
    ),
    (
        "WorkApproval",
        "{height:N,expiry:N,requests_remaining:U,device_millis_remaining:N}",
    ),
    (
        "AgentProfile",
        "{label:Label,elapsed_ms:N,drain_ms:N,jobs:U,processes:N,cpu_slots:N,rss:N,output:N,scratch:N,signals:U}",
    ),
    ("StoragePrice", "{at:At,per_byte:A}"),
    ("Holding", "{at:At,kind:Label,id:H,state:OwnershipState}"),
    (
        "PaymentLock",
        "{at:At,id:H,kind:Label,creator:H,to:H,asset:H,amount:A,height:N,domain_hash:B|null,digest:H|null,arbiter:H|null,settled:B}",
    ),
    (
        "RecurringPayment",
        "{at:At,id:H,kind:Label,creator:H,to:H,asset:H,amount:A,collected:A,payment_deposit:A,storage_deposit:A,terms:StreamTerms or ScheduleTerms}",
    ),
    ("StreamTerms", "{start:N,end:N,cliff:N}"),
    ("ScheduleTerms", "{first:N,every:N,count:N}"),
    (
        "Status",
        "{kind:Label,check:Label,sync:Label,head:At,verified:At,finalized:At,checkpoint:Ref<Checkpoint>|null,\
        claimed_work:A,verified_work:A|null,improvements:N,lag:N,skipped:[Label,16],\
        pending:Deadline|null,warning:Text,work:WorkStatus,sources:[ArchiveSource,3],scoring:ScoringStatus|null,\
        genesis?:H,finality_conflict?:FinalityConflict|null,following?:B,follow_reason?:Label|null,\
        installed_model?:H|null,installed_at?:At|null,resources?:LiveResources,training_profiles?:[Label,4],openai?:OpenAiStatus,\
        relay?:RelayStatus,relaying?:Relaying}",
    ),
    ("RelayStatus", "{sent:N,included:N,relayed:N}"),
    ("Relaying", "{mode:U,relays:N,relayed:N}"),
    (
        "FinalityConflict",
        "{kind:Label,selected:At,alternative:At,common_ancestor:At,fault:At|null}",
    ),
    (
        "LiveResources",
        "{resident_bytes:N|null,disk_used_bytes:N|null,graphics_bytes:N|null}",
    ),
    (
        "ArchiveCheck",
        "{challenge:H,genesis:H,split:H|null,at:At,boundary:At,mode:Label,checked:B,custody:B,available:B}",
    ),
    (
        "ArchiveSource",
        "{identity:Label,minimum:Label,response:ArchiveCheck|null,error:Code|null}",
    ),
    (
        "MiningStatus",
        "{at:At,payout:H,active:B,configured:H|null,grant:H|null,limit:A,free:A,locked:A,lost:A,\
        remaining_risk:A,usable_bond:A,last_closed:GrantRisk|null,template:H|null,mode:Label,\
        required:A,bond:A,return_height:N|null,warning:Text,authority?:MiningAuthority|null,\
        hash_rate?:N|null,blocks_won?:N,stale_work?:N}",
    ),
    (
        "MiningAuthority",
        "{key_fingerprint:H,storage_deposit:A,setup_fee:A,bond_lock_blocks:N,award_maturity:N}",
    ),
    (
        "MiningTemplates",
        "{at:At,payout:H,truncated:B,items:[MiningTemplate,32]}",
    ),
    (
        "MiningTemplate",
        "{job:N,parent:At,payout:H,grant:H|null,template:H,mode:Label,block_pay:A,gross:A,cut:A,authors:A,tips:A,producer_award:A,award_unlock:N,exposure:A,required:A,bond:A,parent_free:A|null,post_tx_free:A|null,bond_return:N|null,warning:Text,mined:H|null,state:Label,forfeited_producer_award:A,forfeited_author_pool:A}",
    ),
    (
        "GrantRisk",
        "{at:At,grant:H,limit:A,lost:A,closed:N|null,pinned:B,returned:A,rollback_risk:A}",
    ),
    (
        "WorkStatus",
        "{mode:Label,definition:H|null,key_height:N|null,key:H|null,difficulty:N|null,\
        threshold:A|null,prepared:B,trust:Text}",
    ),
    (
        "ScoringStatus",
        "{backend:Label,workers:N,fallback:Label|null}",
    ),
    (
        "Peer",
        "{key:H,up:B,via_relay:B,usable?:B,protocol?:Label|null,domain?:TransportDomain|null}",
    ),
    (
        "Transport",
        "{running:B,key:H|null,protocol:Label|null,domain:TransportDomain|null}",
    ),
    (
        "TransportDomain",
        "{network:U,fork:U,genesis:H,split:H|null}",
    ),
    ("Log", "{time_ms:N,level:Label,text:Text}"),
    (
        "Service",
        "{enabled:B,account:H,epoch:N,price_in:A,price_out:A,tabs:N}",
    ),
    (
        "Payment",
        "{network:U,fork:U,to:H,asset:H,amount:A,valid_until:N,memo:Text}",
    ),
    (
        "Account",
        "{account:H,label:Label,watch_only:B,address:Label}",
    ),
    (
        "Balance",
        "{at:At,account:H,asset:H,spendable:A,immature:A,locked:A,proof:Ref<BalanceProof>}",
    ),
    (
        "FilingReview",
        "{at:At,transaction:H,target:H,comparison:N,position:N,index:N,proof_bytes:N,action_bytes:N,\
        sender:H,payer:H,producer:H,grant:H,asset:H,bond:A,base_rate:A,max_base_fee:A,tip:A,\
        unit_limit:N,reserve:A,authority_deposits:A,score_deposit:A,equal_fee:A,mismatch_fee:A,\
        reporter_credit:A,reporter_unlock:N|null,principal_burn:A,deadline:N,origin_window:N,risk:Text}",
    ),
    ("SessionSelector", "{account:H,key_id:U}"),
    (
        "SessionStatus",
        "{grant:LocalGrantStatus,approved_sessions:[SessionSelector,2048],session:WalletSessionStatus|null}",
    ),
    ("LocalGrantStatus", "{operations:[Label,256],expires_ms:N}"),
    (
        "WalletSessionStatus",
        "{at:At,account:H,key_id:U,session_key_next_id:U,lane:U,lanes:[N,16],queued_lanes?:[N,16],actions:N,recipients:[H,64]|null,\
        chain_expiry:N,budget_expiry:N,active:B,period_blocks:U,assets:[SessionAssetBudget,8],\
        fee_cap:A,fee_remaining:A,spend_cap:A,spend_remaining:A,requests:U,requests_remaining:U}",
    ),
    (
        "SessionAssetBudget",
        "{asset:H,period_limit:A,period_remaining:A,grant_limit:A|null,grant_remaining:A|null}",
    ),
    ("Tab", "{at:At,tab_id:H,client:H,terms:Wire<TabOpen>}"),
    // The public half of a node-held tab key and its file digest.
    ("TabKey", "{key:Wire<PublicKey>,digest:H}"),
    (
        "Entry",
        "{at:At,id:H,kind:Label,account:H,asset:H,amount:A,unlock:N|null,tab_deposit?:A,payment_deposit?:A,first_installment?:N,paid?:A,unpaid?:A,canceled?:A}",
    ),
    (
        "Fee",
        "{at:At,payer:H,base_rate:A,units:N,tip:A,reserve:A,deposits:A,burn:A}",
    ),
    (
        "OwnershipReview",
        "{at:At,height:N,id:H,witness_id:H,tag:U,sender:H,payer:H,lane:U,nonce:N,valid_until:N,outcome:Label,base_rate:A,\
        max_base_fee:A,units:N,unit_limit:N,fee_burned:A,tip:A,reserve:A,action_burn:A,\
        changes:[OwnershipChange,2]}",
    ),
    (
        "OwnershipChange",
        "{kind:Label,id:H,before:OwnershipState|null,after:OwnershipState|null}",
    ),
    (
        "OwnershipState",
        "{depositor:H,deposit:A,record:StakeState or NameState or AssetState or AssetBalanceState or UniqueItemState or ProviderStakeState}",
    ),
    (
        "StakeState",
        "{owner:H,provider:B,amount:A,delay:N,release:N|null,withdrawal_height:N}",
    ),
    (
        "NameState",
        "{name:Label,owner:H,target:H,expiry:N,grace_end:N}",
    ),
    (
        "AssetState",
        "{kind:Label,decimals:U|null,cap:A|null,authority:H|null,metadata:H,outstanding:A,issued:N}",
    ),
    ("AssetBalanceState", "{account:H,asset:H,amount:A}"),
    ("UniqueItemState", "{asset:H,item:N,owner:H,metadata:H}"),
    ("ProviderStakeState", "{stake:H,status:U,frozen:N}"),
    (
        "Budget",
        "{account:H,key_id:U,fee_cap:A,spend_cap:A,expiry:N,requests:U}",
    ),
    ("Submit", submit_shape!("unit_limit:N")),
    ("TransferSubmit", submit_shape!("unit_limit?:N")),
    (
        "ExamPrepared",
        "{action:Wire<Action>,digest:H,length:N,deposit:A}",
    ),
    (
        "ExamPostStatus",
        "{at:At,id:H,state:Label,seal:At|null,seal_attempts:N|null,assigned:N|null,first_open:N|null,last_open:N|null,opening:At|null,forfeit:N|null,return:N|null,deposit:A|null}",
    ),
    (
        "SafetyPreview",
        "{at:At,target:SafetyTarget,reporter:H,sponsor:H|null,height:N,valid_until:N,fee_cap:A,\
        review_cutoff:N,last_review_commit:N,open_until?:N,expires:N|null,principal:A|null,author:H|null,\
        action:Label,pair_verified:B,replay:SafetyReplay|null,consequences:Text}",
    ),
    (
        "SafetyTarget",
        "{network:U,fork:U,genesis:H,height:N,block:H,position:N,commit:H,rules:H,draw:H,before:H,after:H}",
    ),
    (
        "SafetyReplay",
        "{prompt_verified:B,before_prohibited:B,after_prohibited:B,models_verified:B}",
    ),
    (
        "PledgePreview",
        "{at:At,core:H,author:H,payer:H,start:N,trial:N,registration_close:N,draw_height:N,landing:N,\
        expected:H|null,registration_burn:A,principal:A,omitted_return:N,accepted_return:N,\
        ordinary_installments:[N,7],repair_only:B,pledge_verified:B,consequences:Text}",
    ),
    (
        "SafetyPrepared",
        "{action:Wire<Action>,review_cutoff:N,open_until?:N}",
    ),
    (
        "SafetyStatus",
        "{at:At,tests:N,passed:N,open_since:N|null,open_tests:N,fund:A,waiting:A,waiting_amount:A}",
    ),
    (
        "SafetyFinding",
        "{at:At,commit:H,author:H,landing:N,test:H,ordinal:N,behavior:Label,filing:H,reporter:H,\
        first:B,state:Label,repair:SafetyRepair|null,seized:A,burned:A}",
    ),
    ("SafetyRepair", "{height:N,commit:H,author:H}"),
    (
        "SafetyPayment",
        "{at:At,sequence:A|null,kind:Label,commit:H,to:H,amount:A,state:Label,place:A|null,height:N|null,reason:Label|null}",
    ),
    (
        "ReleaseChoice",
        "{checked:At,selection:Selection|null,reason:Label|null,earliest:N|null,missing:Wire<Release>|null,wait:N}",
    ),
    (
        "SkippedRange",
        "{at:At,from:N,to:N,found:N,commit:H,filing:H,open:B}",
    ),
    (
        "WalletSafety",
        "{at:At,account:H,spendable:A,locked_deposit:A,immature:A,\
        checked_safety:B,checked_history?:B,close_blocked:B|null,obligations:[SafetyObligation,4096],\
        holdings:[SafetyHolding,4096]}",
    ),
    (
        "SafetyHolding",
        "{source:Label,state:Label,id:H,commit:H,author:H|null,payee:H,landing:N|null,\
        origin:N|null,amount:A,paid:A,unpaid:A,canceled:A,next_due:N|null,next_amount:A|null,\
        deadline:N|null,reason:Label|null,filing:H|null,expires?:N,expiry_disposition?:Label}",
    ),
    (
        "SafetyObligation",
        "{id:H,target:H,state:Label,review_cutoff:N,valid_until:N|null,open_until:N|null,expires:N|null}",
    ),
    (
        "ConsentStatus",
        "{operations:[Label,256],expires_ms:N,host:HostConsentStatus|null}",
    ),
    (
        "HostConsentStatus",
        "{id:H,p2p:B,localhost:B,money:B,height_expiry:N,expired:B,caps:ConsentBudget,used:ConsentBudget}",
    ),
    (
        "ConsentBudget",
        "{requests:U,amounts:{fees:A,spend:A,assets:[{asset:H,cap:A},4096]}}",
    ),
    // A waiting review of an agent request. `console` marks one that needs
    // a role the dashboard session does not have.
    (
        "ApprovalSummary",
        "{id:H,state:Label,operation:Label,effect:Label,amount:A|null,asset:H|null,\
        created_ms:N,expires_ms:N,settled_ms:N|null,reason:Label|null,principal:Label,\
        client:Label,hosted:B,role:Label,console:B}",
    ),
    (
        "ApprovalReview",
        "{id:H,terms:H,created_ms:N,expires_ms:N,role:Label,console:B,review:JSON}",
    ),
    ("ApprovalDecision", "{id:H,expires_ms:N}"),
    // What a contributor loop says about itself. Money is in millionths of a
    // dollar, memory in bytes, held-out loss and weights in millionths.
    (
        "TrainingStatus",
        "{loop:TrainingLoop|null,control:TrainingControl,models:[Text,16],objectives?:Objectives,objective?:Label,episode?:N|null,bounty?:H|null}",
    ),
    ("TrainingControl", "{run:B,max_memory:N|null,steering:Text}"),
    (
        "TrainingLoop",
        "{state:Label|null,since:N|null,written:N,paused_reason:Text|null,machine:Label|null,\
        trial:TrainingTrial|null,plan:TrainingPlan|null,local:TrainingResult,\
        resources:TrainingResources}",
    ),
    (
        "TrainingTrial",
        "{anchor:H|null,start:N|null,seal:N|null,draw_height:N|null,last:N|null}",
    ),
    (
        "TrainingPlan",
        "{method:Label|null,regions:[Label,64],data:[TrainingData,64],rationale:Text|null,steering:Label|null}",
    ),
    ("TrainingData", "{source:Label,weight:A|null}"),
    (
        "TrainingResult",
        "{exam_gain:i128|null,floor:i128|null,heldout_before:i128|null,heldout_after:i128|null}",
    ),
    (
        "TrainingResources",
        "{memory:N|null,memory_cap:N|null,gpu:Label|null}",
    ),
    (
        "TrainingAttempt",
        "{time:N|null,trial:TrainingTrial|null,commit:H|null,method:Label|null,data:[TrainingData,64],\
        rationale:Text|null,steering:Label|null,exam_gain:i128|null,floor:i128|null,\
        heldout_change:i128|null,submitted:B,why:Text|null,next:Text|null,outcome:Label|null,verdict:Label|null,gain:i128|null,\
        award:A|null,burn:A|null,fees:A|null,objective?:Label,episode?:N|null,bounty?:H|null}",
    ),
    (
        "DataSource",
        "{id:Label,digest:H,name:Label|null,url:Text|null,revision:Label|null,license:Label|null,\
        license_evidence_url:Text|null,size:N|null,origin:Label|null,note:Text|null,status:Label,\
        decided_at:N|null}",
    ),
    // A new account made on the dashboard page. `phrase` is the recovery
    // phrase of a new wallet, shown there once.
    ("NewAccount", "{account:Account,phrase:Text<1024>|null}"),
    // The host mining choice the page reads before it starts or stops the
    // miner. `running` is a miner the page started on this node. `state` is
    // running, starting, stopped, startable or mining-run. `blocked` is a
    // node that refuses every start now, for the reason in `problem`.
    (
        "MiningSetup",
        "{payout:H|null,threads:U|null,start:B,running:B,problem:Label|null,cores:U,\
        default_threads:U,available:B,state:Label,blocked:B}",
    ),
    // `to`, `asset` and `amount` are set for a single plain transfer only.
    (
        "PendingTx",
        "{at:At,id:H,account:H,tags:[U,64],bytes:N,units:N,max_base_fee:A,tip:A,valid_until:N,\
        to:H|null,asset:H|null,amount:A|null}",
    ),
    ("Price", "{price_in:A,price_out:A}"),
    (
        "Export",
        "{source:Select,codec:Label,settings:Ref<Settings>,slice:Wire<Slice>,score:B,path:Text}",
    ),
    (
        "Agent",
        "{source:Select,profile:Label,budget:Budget,signals:U}",
    ),
    (
        "TrainingRoom",
        "{memory_bytes:A,storage_bytes:A,device_millis:N,evaluation_millis:N}",
    ),
    ("CapacityScale", "{coefficient:A,exponent:N}"),
    (
        "CapacityScales",
        "{score:CapacityScale,data:CapacityScale,positions:CapacityScale,registration:CapacityScale}",
    ),
    (
        "LiveCapacity",
        "{version:U,phase:Label,point:At,rules:H,release:Text<164>,scales:CapacityScales,limits:EditLimits,prices:EditPrices,one_unit_limits:EditLimits|null}",
    ),
    (
        "EditLimits",
        concat!(
            "{payload_bytes:A,block_payload_bytes:A,operations:A,uses:A,declared_uses:A,declaration_bytes:A,",
            "cells:A,values:A,positions:A,rank:A,products:A,block_products:A,structural_cells:A,raw_bytes:A,",
            "recipe_bytes:A,data:A,requests:A,text_bytes:A,locator_bytes:A,settings_bytes:A,ref_bytes:A}"
        ),
    ),
    (
        "EditPrices",
        concat!(
            "{policy:U,start:N,trial:N,slots:A,registration_slots:A,registration_bytes:A,registration_overhead_bytes:A,",
            "commit_bytes:A,commit_overhead_bytes:A,authority_bytes:A,reveal_bytes:A,signed_commit_bytes:A,signed_reveal_bytes:A,",
            "header_bytes:A,header_limit:A,body_bytes:A,body_limit:A,block_limit:A,package_overhead_bytes:A,coverage_bytes:A,coverage_limit:A,",
            "regular_work_remaining:A,total_work_remaining:A,auxiliary_work:A,uncovered_tests:A,historical_service:A,historical_job:A,",
            "promised_work:A,forward_limit:A,zero_bond:B,unbonded_work:A,base_burn:A,use_burn:A,growth_burn:A,pledge:A,",
            "fee_remaining:A,spend_remaining:A,funds_available:A,free_start:N,free_trial:N,producer_direct:B,pending_bytes:A,",
            "pending_commit_bytes:A,memory_remaining:A,storage_remaining:A,device_millis_remaining:N,growth_cells:A,",
            "growth_cells_per_tick:A,gain_demand:A,author_award_if_sole_accepted:A}"
        ),
    ),
    ("Metric", "{at:At,name:Label,value:i128,unit:Label}"),
    (
        "Verdict",
        "{at:At,valid:B,detail:Text,growth?:GrowthPreview,size?:EditSize,safety?:EditSafety,bounty?:TagCheck}",
    ),
    (
        "EditSize",
        "{parent_cells:A,child_cells:A,credit:N,charge:N,floor:A,z_score:A}",
    ),
    (
        "TagCheck",
        "{id:H,record:H,landing:N,work:A,compatible:B,eligible:B}",
    ),
    (
        "EditSafety",
        "{child:H,open_since:N|null,tests:N,covered:N,outstanding:N,permanent_pass:B,guards_pass:B}",
    ),
    (
        "GrowthPreview",
        "{at:At,model:H,arithmetic_only:B,load_before:A,load_after:A,panel_before:A,panel_after:A,\
        service_after:A,post_decay_pair_work:A,post_decay_work:A,post_decay_budget:A,next_ordinal:N,next_subsidy:A,\
        proposed_tips:A,grant_zero_tips:A,grant_proposed_tips:A,small_panel_keyless:B,\
        post_decay_small_panel_keyless:B,candidate_work:A,unbonded_work_limit:A,\
        dense_cells:A,dense_payload_bytes:A,dense_positions:A,dense_position_bytes:A,\
        dense_operations:A,dense_declaration_bytes:A,dense_work:A,dense_score_exponent:N,\
        dense_data_exponent:N,dense_position_exponent:N,dense_registration_exponent:N}",
    ),
    ("Artifact", "{kind:Label,at:At,parts:N,bytes:N,digest:H}"),
    (
        "BountyTokens",
        "{ids:[U,4096],job_id:H|null,artifact:Ref<BountyTest>|null}",
    ),
    (
        "Chat",
        "{source?:ChatSource,messages:[Message,256],tools:[Tool,128],mode:Wire<Mode03>,max_tokens:U}",
    ),
    (
        "Message",
        "{role:Label,content:Text,name?:Label,tool_call_id?:Label,tool_calls?:[Call,128]}",
    ),
    (
        "Tool",
        r#"{type:"function",function:{name:Label,description:Text,parameters:JSON}}"#,
    ),
    (
        "Call",
        r#"{id:Label,type:"function",function:{name:Label,arguments:Text}}"#,
    ),
    (
        "Completion",
        "{at:At,message:Message,finish_reason:Label,generation:Ref<Generation>,selection:Selection}",
    ),
    (
        "Selection",
        "{checked:At,release:Wire<Release>,wait:N,age:N,status:Label,fingerprint:H,warning:Text}",
    ),
];

pub(in crate::local) const RESPONSE_ENVELOPE: &str = "{ok:true,data:Result} or {ok:false,error:{code:Code,message:Text,hint:Text,deadline:Deadline|null}}";

macro_rules! error_codes {
    ($($code:ident => $spelling:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub(crate) enum Code { $($code),+ }

        impl Code {
            pub(in crate::local) const ALL: &[&str] = &[$(Self::$code.as_str()),+];

            pub(crate) const fn as_str(self) -> &'static str {
                match self { $(Self::$code => $spelling),+ }
            }

            pub(in crate::local) fn parse(text: &str) -> Option<Self> {
                match text {
                    $($spelling => Some(Self::$code),)+
                    _ => None,
                }
            }
        }
    };
}

error_codes! {
    InvalidArgument => "invalid-argument",
    TooLarge => "too-large",
    Unauthenticated => "unauthenticated",
    PermissionDenied => "permission-denied",
    HumanActionRequired => "human-action-required",
    InsufficientFunds => "insufficient-funds",
    LimitExceeded => "limit-exceeded",
    WrongBranch => "wrong-branch",
    StaleCursor => "stale-cursor",
    StaleReference => "stale-reference",
    MissingData => "missing-data",
    Unverified => "unverified",
    Unsupported => "unsupported",
    Busy => "busy",
    FilingInProgress => "filing-in-progress",
    FilingUnconfirmed => "filing-unconfirmed",
    NotFound => "not-found",
    Expired => "expired",
    Cancelled => "cancelled",
    Unavailable => "unavailable",
    Internal => "internal",
}
