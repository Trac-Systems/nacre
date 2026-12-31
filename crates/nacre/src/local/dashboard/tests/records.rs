//! What the page reads and writes byte by byte, made by the node's own
//! encoders. `tools/dashboard/flows.mjs` runs the page over the same samples,
//! so neither side can move alone. Set `NACRE_DASHBOARD_RECORDS` to write them.

use nacre_codec::{
    BoundedBytes, BoundedString, Encode, Hash, HashContext, List, SortedSet, VarU64, h,
};
use nacre_crypto::{Net, Witness};
use nacre_ledger::{
    AssetEntry, AssetKind, AssetLimit, AuthorityAction, AuthorityPolicy, BountyRecord,
    BountySequence, BountyTag, BountyTerms, BountyTest, Escrow, LedgerLeaf, Lock, LockKind,
    NameEntry, Principal, Proof, Ring, Schedule, SessionEntry, SessionGrant, SignedTx, Signer,
    Stake, Stored, Stream, UniqueItem, UnsignedTx, announcement_view, read_service_request,
};
use nacre_order::node::UpgradeStatus;
use nacre_rules::{Proposal, ProposalKind};
use sha2::{Digest as _, Sha256};

use super::*;
use crate::local::{
    codec::Value as CodecValue, diagnostic, host_state::Warning, human_tx::op40::tests::hex,
    upgrades,
};

const NACRE: Hash = [0; 32];
const A: Hash = [0xa1; 32];
const B: Hash = [0xb2; 32];
const C: Hash = [0xc3; 32];
/// What releases the sample lock.
const SECRET: &[u8] = b"open sesame";
const AMOUNT: u128 = (7 << 64) + 1_250_000_000;

/// The parts one after another, each in the node's encoding.
macro_rules! bytes {
    ($($part:expr),* $(,)?) => {{
        let mut out = Vec::new();
        $($part.encode(&mut out);)*
        out
    }};
}

/// A bounty test with one text of 129 and one of 200 tokens.
fn bounty_test() -> BountyTest {
    let text = |id: u32, count: usize| BountySequence {
        ids: List::new(vec![id; count]).unwrap(),
        first: u32::try_from(count).unwrap() - 128,
    };
    BountyTest(List::new(vec![text(7, 129), text(154_879, 200)]).unwrap())
}

/// A text of 129 tokens that would be scored from its first one.
fn early() -> Vec<u8> {
    let test = BountyTest(
        List::new(vec![BountySequence {
            ids: List::new(vec![7; 129]).unwrap(),
            first: 0,
        }])
        .unwrap(),
    );
    assert!(!test.valid_lengths());
    test.encode_to_vec()
}

fn bounty_terms() -> BountyTerms {
    BountyTerms {
        amount: AMOUNT,
        test_commitment: bounty_test().hash(),
        test_cost_units: 900_000,
        min_gain: 1_200,
        open_until: 500,
        reveal_by: 516,
    }
}

/// One action of every kind the page knows, in tag order.
fn actions() -> Vec<(&'static str, Vec<u8>, Value)> {
    let amount = AMOUNT.to_string();
    let principal = Principal {
        asset: NACRE,
        amount: AMOUNT,
        to: B,
    };
    let locked = |more: Value| {
        let mut fields = json!({"asset":hex(NACRE),"amount":amount,"to":hex(B)});
        fields
            .as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        fields
    };
    let name = BoundedString::<63>::new("coffee-bar".into()).unwrap();
    let key = service_fixture::public(13).to_nbe();
    let secret = BoundedBytes::<64>::new(SECRET.to_vec()).unwrap();
    let by_id = json!({"id":hex(C)});
    vec![
        (
            "wallet/send",
            bytes!(0u8, B, NACRE, AMOUNT),
            json!({"to":hex(B),"asset":hex(NACRE),"amount":amount}),
        ),
        (
            "wallet/batch-send",
            bytes!(1u8, C, VarU64(2), A, 5u128, B, AMOUNT),
            json!({"asset":hex(C),"outputs":[{"to":hex(A),"amount":"5"},{"to":hex(B),"amount":amount}]}),
        ),
        (
            "wallet/time-lock",
            bytes!(9u8, principal, 60_000u64),
            locked(json!({"unlock":"60000"})),
        ),
        (
            "wallet/hash-lock",
            bytes!(10u8, principal, true, A, 60_000u64),
            locked(json!({"own":true,"digest":hex(A),"refund":"60000"})),
        ),
        (
            "wallet/claim",
            bytes!(11u8, C, None::<BoundedBytes<64>>),
            json!({"id":hex(C),"preimage":null}),
        ),
        (
            "wallet/claim",
            bytes!(11u8, C, Some(secret)),
            json!({"id":hex(C),"preimage":URL_SAFE_NO_PAD.encode(SECRET)}),
        ),
        ("wallet/refund", bytes!(12u8, C), by_id.clone()),
        (
            "wallet/escrow-open",
            bytes!(13u8, principal, A, 60_000u64),
            locked(json!({"arbiter":hex(A),"deadline":"60000"})),
        ),
        ("wallet/escrow-release", bytes!(14u8, C), by_id.clone()),
        ("wallet/escrow-refund", bytes!(15u8, C), by_id.clone()),
        (
            "wallet/stream-open",
            bytes!(16u8, principal, 100u64, 900u64, 200u64),
            locked(json!({"start":"100","end":"900","cliff":"200"})),
        ),
        ("wallet/stream-withdraw", bytes!(17u8, C), by_id.clone()),
        ("wallet/stream-cancel", bytes!(18u8, C), by_id.clone()),
        (
            "wallet/schedule-open",
            bytes!(19u8, principal, 100u64, 4_320u64, 12u64),
            locked(json!({"first":"100","every":"4320","count":"12"})),
        ),
        ("wallet/schedule-claim", bytes!(20u8, C), by_id.clone()),
        ("wallet/schedule-cancel", bytes!(21u8, C), by_id.clone()),
        (
            "bounty/open",
            bytes!(22u8, bounty_terms()),
            json!({"amount":amount,"test":hex(bounty_test().hash()),"cost":"900000","gain":"1200",
                   "openUntil":"500","revealBy":"516"}),
        ),
        (
            "bounty/reveal",
            bytes!(23u8, C, bounty_test()),
            json!({"id":hex(C),"test":URL_SAFE_NO_PAD.encode(bounty_test().encode_to_vec())}),
        ),
        ("bounty/settle", bytes!(24u8, C), by_id.clone()),
        (
            "wallet/stake",
            bytes!(25u8, false, AMOUNT, 1_008u64),
            json!({"provider":false,"amount":amount,"delay":"1008"}),
        ),
        ("wallet/unstake", bytes!(26u8, C), by_id.clone()),
        ("wallet/withdraw", bytes!(27u8, C), by_id.clone()),
        (
            "wallet/name-register",
            bytes!(28u8, name, 2u8),
            json!({"name":"coffee-bar","years":2}),
        ),
        (
            "wallet/name-renew",
            bytes!(29u8, name, 1u8),
            json!({"name":"coffee-bar","years":1}),
        ),
        (
            "wallet/name-transfer",
            bytes!(30u8, name, B),
            json!({"name":"coffee-bar","to":hex(B)}),
        ),
        (
            "wallet/name-set-target",
            bytes!(31u8, name, B),
            json!({"name":"coffee-bar","to":hex(B)}),
        ),
        (
            "wallet/asset-create",
            bytes!(
                32u8,
                AssetKind::Fungible {
                    decimals: 2,
                    cap: Some(AMOUNT)
                },
                Some(A),
                C
            ),
            json!({"form":{"single":false,"decimals":2,"most":amount},"authority":hex(A),"metadata":hex(C)}),
        ),
        (
            "wallet/asset-create",
            bytes!(32u8, AssetKind::Unique { cap: None }, None::<Hash>, C),
            json!({"form":{"single":true,"most":null},"authority":null,"metadata":hex(C)}),
        ),
        (
            "wallet/asset-mint",
            bytes!(33u8, C, B, 3u128, Some(A)),
            json!({"id":hex(C),"to":hex(B),"amount":"3","metadata":hex(A)}),
        ),
        (
            "wallet/asset-burn",
            bytes!(34u8, C, AMOUNT),
            json!({"id":hex(C),"amount":amount}),
        ),
        (
            "wallet/asset-set-authority",
            bytes!(35u8, C, None::<Hash>),
            json!({"id":hex(C),"authority":null}),
        ),
        (
            "wallet/tab-open",
            bytes!(36u8, B, AMOUNT, 60_000u64, VarU64(key.len() as u64))
                .into_iter()
                .chain(key.clone())
                .collect(),
            json!({"provider":hex(B),"amount":amount,"expiry":"60000","key":URL_SAFE_NO_PAD.encode(&key)}),
        ),
        (
            "wallet/tab-top-up",
            bytes!(37u8, C, 9u128),
            json!({"id":hex(C),"amount":"9"}),
        ),
        ("wallet/tab-close", bytes!(39u8, C), by_id),
    ]
}

/// A session key that may send to one account.
fn grant() -> SessionGrant {
    SessionGrant {
        key: Box::new(service_fixture::public(13)),
        co_key: None,
        expiry_height: 60_000,
        max_per_day: List::new(vec![AssetLimit {
            asset: NACRE,
            limit: AMOUNT,
        }])
        .unwrap(),
        recipients: Some(SortedSet::new(vec![B]).unwrap()),
        actions: 1 << 36 | 1,
        lane: 5,
        calls: SortedSet::new(Vec::new()).unwrap(),
    }
}

/// The changes of an account itself. Each stands alone in its transaction.
fn authority() -> Vec<Value> {
    let key = URL_SAFE_NO_PAD.encode(service_fixture::public(13).to_nbe());
    [
        (
            "wallet/session-key-add",
            AuthorityAction::AddSessionKey(Box::new(grant())),
            json!({"key":key,"co":null,"expiry":"60000",
                   "limits":[{"asset":hex(NACRE),"limit":AMOUNT.to_string()}],
                   "recipients":[hex(B)],"actions":(1u64 << 36 | 1).to_string(),"lane":5,"calls":null}),
        ),
        (
            "wallet/session-key-revoke",
            AuthorityAction::RevokeSessionKey {
                account: A,
                key_id: 7,
            },
            json!({"account":hex(A),"key":7}),
        ),
        (
            "wallet/recovery-cancel",
            AuthorityAction::CancelRecovery,
            json!({}),
        ),
        (
            "wallet/recovery-finish",
            AuthorityAction::FinishRecovery { account: A },
            json!({"account":hex(A)}),
        ),
        (
            "wallet/close-account",
            AuthorityAction::CloseAccount { to: B },
            json!({"to":hex(B)}),
        ),
    ]
    .into_iter()
    .map(|(operation, action, fields)| {
        let bytes = URL_SAFE_NO_PAD.encode(action.encode_to_vec());
        json!({"operation":operation,"bytes":bytes,"fields":fields})
    })
    .collect()
}

/// Bytes each record is charged for: its key and what the ledger stores. Where
/// a record has optional parts, this is the largest one the page can make.
fn sizes() -> Value {
    let principal = Principal {
        asset: NACRE,
        amount: AMOUNT,
        to: B,
    };
    fn stored<T>(body: T) -> Box<Stored<T>> {
        Box::new(Stored {
            depositor: A,
            rate: 1,
            deposit: 1,
            body,
        })
    }
    let lock = |kind| LedgerLeaf::Lock(stored(Lock { creator: A, kind }));
    let size = |leaf: LedgerLeaf| 32 + leaf.encode_to_vec().len();
    let name = "coffee-bar";
    let key = service_fixture::public(13).to_nbe().len();
    let open = SessionGrant {
        recipients: None,
        ..grant()
    };
    let session = |grant| {
        size(LedgerLeaf::Session(Box::new(SessionEntry {
            depositor: A,
            rate: 1,
            deposit: 1,
            epoch: 1,
            grant,
            spent: List::new(vec![Ring::default()]).unwrap(),
        })))
    };
    // One recipient adds a count and an account.
    assert_eq!(session(grant()), session(open.clone()) + 33);
    let item = size(LedgerLeaf::UniqueItem(stored(UniqueItem {
        owner: A,
        metadata: B,
    })));
    let balance = size(LedgerLeaf::AssetBalance(stored(AMOUNT)));
    json!({
        // The page adds the length of the name and of the key.
        "wallet/name-register":size(LedgerLeaf::Name(stored(NameEntry {
            name: BoundedString::new(name.into()).unwrap(),
            owner: A,
            target: B,
            expiry: 9,
        }))) - name.len(),
        "wallet/session-key-add":session(open) - key,
        // The deposit covers the block a stake comes back at from the start.
        "wallet/stake":size(LedgerLeaf::Stake(stored(Stake {
            owner: A,
            provider: false,
            amount: AMOUNT,
            delay: 9,
            release: Some(9),
        }))),
        "wallet/asset-create":size(LedgerLeaf::Asset(stored(AssetEntry {
            kind: AssetKind::Fungible {
                decimals: 2,
                cap: Some(AMOUNT),
            },
            authority: Some(A),
            metadata: B,
            outstanding: 0,
            issued: 0,
        }))),
        // Someone's first units of an asset, or one item.
        "wallet/asset-mint":item.max(balance),
        // The page pays this much before anything is tagged.
        "bounty/open":BountyRecord::deposit(1).unwrap(),
        "wallet/time-lock":size(lock(LockKind::Time { principal, height: 9 })),
        "wallet/hash-lock":size(lock(LockKind::Hash {
            principal,
            domain_hash: true,
            digest: C,
            height: 9,
        })),
        "wallet/escrow-open":size(LedgerLeaf::Escrow(stored(Escrow {
            creator: A,
            principal,
            arbiter: C,
            deadline: 9,
        }))),
        "wallet/stream-open":size(LedgerLeaf::Stream(stored(Stream {
            creator: A,
            principal,
            start: 1,
            end: 9,
            cliff: 1,
            paid: 0,
        }))),
        "wallet/schedule-open":size(LedgerLeaf::Schedule(stored(Schedule {
            creator: A,
            principal,
            first: 1,
            every: 1,
            count: 9,
            paid: 0,
        }))),
    })
}

/// A transaction of one session key with every action, and its signatures.
fn signed(actions: &[(&str, Vec<u8>, Value)]) -> (Vec<u8>, Vec<u8>) {
    let mut core = bytes!(1u16, 4u32, 0u32, A, 2u16, 14u64);
    Signer::Master
        .encode_with_caps(AuthorityPolicy::default().caps, &mut core)
        .unwrap();
    core.extend(bytes!(
        None::<Hash>,
        6u128,
        100_000u128,
        8_000_000u64,
        60_000u64,
        None::<Hash>,
        VarU64(actions.len() as u64)
    ));
    for (_, action, _) in actions {
        core.extend(action);
    }
    core.push(0);
    let mut wire = 1u16.encode_to_vec();
    wire.extend(&core);
    Proof::new(vec![Witness::Absent]).unwrap().encode(&mut wire);
    wire.push(0);
    (core, wire)
}

fn records() -> Value {
    let text = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
    let proposal = Proposal {
        kind: ProposalKind::RuleData,
        title: BoundedString::new("Longer context".into()).unwrap(),
        spec: A,
        base: B,
        successor: C,
        artifact: None,
        roots: SortedSet::new(vec![A, B]).unwrap(),
        bit: 3,
        start: 4_033,
        timeout: 6_049,
        activation_delay: 1,
    };
    let tag = |position, author| BountyTag {
        height: 499,
        position,
        commit: C,
        author,
        before: A,
        after: B,
        rules: C,
    };
    let bounty = BountyRecord {
        depositor: A,
        rate: 1,
        deposit: 2,
        creator: B,
        terms: bounty_terms(),
        tags: List::new(vec![tag(3, A), tag(4, B)]).unwrap(),
        revealed: true,
        gains: List::new(vec![1_300, -7]).unwrap(),
    };
    // The node hands out the record as the ledger stores it, version first.
    let bounty = LedgerLeaf::Bounty(Box::new(bounty));
    let net = Net::new(4, 0).unwrap();
    let release = service_fixture::release(net, 40);
    let offer = service_fixture::announcement(net, A, 2, B, &[release], [AMOUNT, 9], 60_000, 13);
    let offered = announcement_view(&offer, AuthorityPolicy::default().caps.sig_bytes).unwrap();
    // The signature stands behind its length.
    let core = offer.len()
        - offered.witness.len()
        - VarU64(offered.witness.len() as u64).encode_to_vec().len();
    let mut question = bytes!(1u16, 4u32, 0u32, C, 3u64, A, 2u64, B);
    question.extend(release.encode());
    question.extend(bytes!(
        A,
        VarU64(3),
        7u32,
        8u32,
        9u32,
        None::<Hash>,
        64u32,
        AMOUNT,
        9u128
    ));
    let mut reader = nacre_codec::Reader::new(&question);
    assert_eq!(read_service_request(&mut reader).unwrap(), net);
    assert_eq!(reader.remaining(), 0);
    let model = json!({"network":4,"fork":0,"block":hex(release.block_id),"height":"40",
                       "model":hex(release.point.model)});
    let view = nacre_exam::View::new(A, &[C, B]).unwrap();
    json!({
        "view":{"bytes":text(&view.encode_to_vec()),"fields":{"base":hex(A),"posts":[hex(C),hex(B)]}},
        "proposal":{"bytes":text(&proposal.encode_to_vec()),"fields":{
            "kind":1,"title":"Longer context","spec":hex(A),"base":hex(B),"next":hex(C),
            "bit":3,"start":"4033","timeout":"6049","delay":1}},
        "bounty":{"bytes":text(&bounty.encode_to_vec()),"fields":{
            "deposit":"2","creator":hex(B),"amount":AMOUNT.to_string(),
            "test":hex(bounty_test().hash()),"cost":"900000",
            "gain":"1200","openUntil":"500","revealBy":"516",
            "tags":[{"height":"499","position":"3","commit":hex(C),"author":hex(A)},
                    {"height":"499","position":"4","commit":hex(C),"author":hex(B)}],
            "revealed":true,"gains":["1300","-7"]}},
        "offer":{"bytes":text(&offer),"fields":{
            "account":hex(A),"epoch":"2","peer":hex(B),
            "models":[model],"input":AMOUNT.to_string(),"output":"9","context":128,"longest":64,
            "capacity":0,"until":"60000","core":core}},
        "question":{"bytes":text(&question),"fields":{
            "tab":hex(C),"sequence":"3","provider":hex(A),"epoch":"2","anchor":hex(B),"model":model,
            "quote":hex(A),"prompt":3,"longest":64,"input":AMOUNT.to_string(),"output":"9"}},
    })
}

/// What a status lists of a person's own work, with every state it can have.
fn yours() -> String {
    let [prepared, sent, included, cancelled, reorganized] = diagnostic::OWNED_PROGRESS;
    let list = format!(
        "{}7 pending. edit 1a2b3c4d {prepared}, last 27; exam 2b3c4d5e {sent}, draw_height 31; \
         edit 3c4d5e6f {included}, last 44; edit 4d5e6f70 {cancelled}, unassigned; \
         exam 5e6f7081 {reorganized}, unassigned. +2 more. {}",
        diagnostic::OWNED,
        diagnostic::OWNED_REVIEW
    );
    // The node knows this text again, next to everything else it says.
    let warning = [
        diagnostic::VM_PREPARING,
        diagnostic::COVERAGE,
        diagnostic::OBLIGATIONS_PENDING,
        &list,
        diagnostic::CLAIMS,
    ]
    .join(" ");
    let status = CodecValue::Object([("warning".to_owned(), CodecValue::String(warning))].into());
    let at = At {
        network: 4,
        fork: 0,
        height: 1,
        block_id: A,
    };
    assert!(diagnostic::Checked::capture(&status, at).is_some());
    list
}

/// Every warning the page tells apart: the four states of an accepted upgrade,
/// the split a node chose, and the fixed sentences of the status.
fn warnings() -> Value {
    let rules = |supported: bool, missing_rules, rejecting_split| {
        let status = UpgradeStatus {
            proposal: C,
            activation: 10_081,
            supported,
            unsupported_parameters: if supported {
                Vec::new()
            } else {
                vec![(7, "BaseMax".to_owned()), (6, "TrialBlocks".to_owned())]
            },
            missing_rules,
            rejecting_split,
        };
        upgrades::alert(Some(&status)).unwrap()
    };
    json!({
        "coming":rules(true, false, false),
        "lacking":rules(false, false, false),
        "stopped":rules(false, true, false),
        "refused":rules(false, false, true),
        "known":[
            diagnostic::FINALITY_STOP, diagnostic::VM_PREPARING, diagnostic::VM_FAILED,
            diagnostic::COVERAGE, diagnostic::OBLIGATIONS_REOPEN, diagnostic::OBLIGATIONS_BRANCH,
            diagnostic::OBLIGATIONS_PENDING, diagnostic::SEED_LOSS, diagnostic::PEER_WAITING,
            diagnostic::PEER_REJECTED, diagnostic::PEER_COPY, diagnostic::PEER_FORK,
        ],
        "shown":[diagnostic::VM_UNAVAILABLE, diagnostic::CLAIMS, diagnostic::PEER_CLAIMS],
        "yours":yours(),
    })
}

/// Every label of a miner warning, apart by whether the miner holds its work.
fn mining() -> Value {
    let (waits, works): (Vec<_>, Vec<_>) = Warning::labels().partition(|label| {
        serde_json::from_value::<Warning>(json!(label))
            .unwrap()
            .waits()
    });
    json!({"waits":waits,"works":works})
}

fn join_file() -> Vec<u8> {
    (0..2_300u32).map(|at| (at % 251) as u8).collect()
}

#[test]
fn the_page_and_the_node_agree_on_bytes() {
    let actions = actions();
    let (core, wire) = signed(&actions);
    let policy = AuthorityPolicy::default();
    // The node reads the same actions out of it.
    let tx = UnsignedTx::read(&core, policy).unwrap();
    let tags: Vec<u8> = actions.iter().map(|(_, bytes, _)| bytes[0]).collect();
    assert_eq!(tx.tags(), tags);
    let mut reader = nacre_codec::Reader::new(&wire);
    let frame = SignedTx::read(&mut reader, policy).unwrap();
    assert_eq!((frame.core, reader.remaining()), (core.as_slice(), 0));
    let id = h(HashContext::Tx, &core);
    let objects: Vec<_> = [(0u16, 6u8), (3, 18), (258, 10), (1, 4), (2, 5)]
        .into_iter()
        .map(|(index, space)| {
            json!([
                index,
                space,
                hex(nacre_state::object_id(&id, index, 0, space))
            ])
        })
        .collect();

    let text = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
    let records = records();
    let raw = URL_SAFE_NO_PAD
        .decode(records["offer"]["bytes"].as_str().unwrap())
        .unwrap();
    let quote = hex(announcement_view(&raw, policy.caps.sig_bytes).unwrap().id());
    let fresh = json!({
        "actions":actions.iter().map(|(operation, bytes, fields)| {
            json!({"operation":operation,"bytes":text(bytes),"fields":fields})
        }).collect::<Vec<_>>(),
        "authority":authority(),
        "signed":{"bytes":text(&wire),"id":hex(id),"objects":objects,"fields":{
            "sender":hex(A),"lane":2,"nonce":"14","session":false,"rate":"6","tip":"100000",
            "units":"8000000","until":"60000","sponsor":null,"total":actions.len()}},
        "records":records,
        // The ID of the offer among the records.
        "quote":quote,
        "sizes":sizes(),
        // What a lock keeps of its secret, in both kinds.
        "secret":{
            "plain":text(SECRET),
            "own":hex(h(HashContext::Htlc, SECRET)),
            "sha":hex(Sha256::digest(SECRET).into()),
        },
        // The same test as a person writes it and as the chain keeps it.
        "test":{
            "texts":[vec![7; 129], vec![154_879; 200]],
            "bytes":text(&bounty_test().encode_to_vec()),
            "hash":hex(bounty_test().hash()),
        },
        // The same bytes with a first scored place that the network refuses.
        "early":text(&early()),
        // The code of a computer that joins, from the bytes of its file. Any
        // bytes will do, and these fill more than one chunk of the hash.
        "join":{
            "file":text(&join_file()),
            "code":hex(blake3::derive_key("nacre/local/training-join/v1", &join_file())),
        },
        "warnings":warnings(),
        "mining":mining(),
    });
    if let Some(path) = std::env::var_os("NACRE_DASHBOARD_RECORDS") {
        fs::write(path, serde_json::to_string_pretty(&fresh).unwrap() + "\n").unwrap();
    }
    let kept = include_str!("../../../../../../tools/dashboard/records.json");
    let mut kept: Value = serde_json::from_str(kept).unwrap();
    // Each signature is new. The node reads the kept quote instead.
    let quote = kept["records"]["offer"].take();
    let raw = URL_SAFE_NO_PAD
        .decode(quote["bytes"].as_str().unwrap())
        .unwrap();
    let read = announcement_view(&raw, policy.caps.sig_bytes).unwrap();
    let mut fresh = fresh;
    let offer = fresh["records"]["offer"].take();
    assert_eq!(quote["fields"], offer["fields"]);
    assert_eq!(kept["quote"], json!(hex(read.id())));
    assert_eq!((read.owner, read.valid_until), (A, 60_000));
    assert_eq!(kept, fresh);
}
