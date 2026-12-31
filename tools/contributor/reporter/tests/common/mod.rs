//! Disposable state directories, throwaway keys and a scripted chain.
#![allow(dead_code)]

use std::{
    cell::RefCell,
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use nacre_codec::{Encode, List, VarU64};
use nacre_crypto::Net;
use nacre_ledger::{
    AuthorityPolicy,
    evidence::{Mode03, Probe, SafetyProof, Target},
};
use nacre_reporter::{
    Hash, Result,
    accounting::{Accounts, Common},
    filing::{AccountView, Chain, Event, Publish, Reporter},
    journal::{Bytes, Candidate, Inclusion, Journal, Point, Record},
    scan::pair_id,
    settings::{Authority, FeeTerms, Resources, SETTINGS_FILE, Settings},
    signer::{Binding, MasterSigner},
    store,
};

pub const NETWORK: u32 = 9;
pub const FORK: u32 = 0;
pub const LANE: u16 = 3;
pub const PRINCIPAL: u128 = 1_000_000;
pub const EXECUTABLE: Hash = [0xee; 32];
pub const SEEDS: [u8; 64] = [0x5a; 64];

static NEXT: AtomicU64 = AtomicU64::new(0);

/// A fresh owner-only directory under the system temporary directory.
pub fn temp_dir(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join("nacre-reporter-tests");
    let _ = std::fs::create_dir_all(&root);
    let dir = root.join(format!(
        "{name}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    store::ensure_private_dir(&dir).unwrap();
    dir
}

pub fn policy() -> AuthorityPolicy {
    AuthorityPolicy {
        safety: true,
        training_version: nacre_rules::trials::TrainingVersion::Active,
        ..AuthorityPolicy::default()
    }
}

pub fn fee_terms() -> FeeTerms {
    FeeTerms {
        max_base_fee: 2,
        tip: 5,
        commit_units: 40_000,
        open_units: 120_000,
    }
}

pub fn binding(expiry: u64) -> Binding {
    let terms = fee_terms();
    Binding {
        net: Net::new(NETWORK, FORK).unwrap(),
        lane: LANE,
        expiry,
        policy: policy(),
        max_base_fee: terms.max_base_fee,
        tip: terms.tip,
        commit_units: terms.commit_units,
        open_units: terms.open_units,
    }
}

pub fn signer(expiry: u64) -> MasterSigner {
    MasterSigner::from_seeds(&SEEDS, binding(expiry)).unwrap()
}

pub fn authority(account: Hash) -> Authority {
    Authority {
        id: [0x11; 32],
        account,
        executable: EXECUTABLE,
        lane: LANE,
        expiry: 1_000,
        requests: 4,
        fees: 10_000_000,
        principal_limit: 2 * PRINCIPAL,
    }
}

/// A complete disposable reporter setup.
pub struct Setup {
    pub state: PathBuf,
    pub shared: PathBuf,
    pub settings: Settings,
}

impl Setup {
    pub fn new(name: &str) -> Self {
        Self::with(name, |_| {})
    }

    pub fn with(name: &str, edit: impl FnOnce(&mut Settings)) -> Self {
        let state = temp_dir(name);
        let shared = temp_dir(&format!("{name}-shared"));
        let account = signer(1_000).account();
        let mut settings = Settings {
            version: 1,
            authority: authority(account),
            network: NETWORK,
            fork: FORK,
            genesis: [0x01; 32],
            data_root: state.join("chain"),
            policy: shared.join("policy.json"),
            node_account: [0x22; 32],
            key_name: [0x33; 32],
            budget_lock: shared.join("budget.lock"),
            common_allowance: shared.join("common.json"),
            stop: shared.join("stop"),
            publish_synthetic_evidence: true,
            resources: Resources {
                lookups: 64,
                work: 1_000_000,
            },
            fee_terms: fee_terms(),
            scan: Default::default(),
        };
        edit(&mut settings);
        let setup = Self {
            state,
            shared,
            settings,
        };
        setup.write_settings();
        setup.write_policy(&[serde_json::to_value(setup.settings.authority).unwrap()]);
        setup.write_common(Common {
            version: 1,
            requests: 100,
            fees: 1_000_000_000,
            work: 10_000_000,
            reporter_last: None,
            other: BTreeMap::new(),
        });
        setup
    }

    pub fn write_settings(&self) {
        let bytes = serde_json::to_vec(&self.settings).unwrap();
        store::replace_durable(&self.state, SETTINGS_FILE, &bytes).unwrap();
    }

    pub fn write_policy(&self, reporters: &[serde_json::Value]) {
        let grants: Vec<_> = reporters
            .iter()
            .map(|reporter| serde_json::json!({"principal": "trainer", "reporter": reporter}))
            .collect();
        let policy = serde_json::json!({"version": 1, "payout": null, "grants": grants});
        store::replace_durable(
            &self.shared,
            "policy.json",
            &serde_json::to_vec(&policy).unwrap(),
        )
        .unwrap();
    }

    pub fn write_common(&self, common: Common) {
        store::replace_durable(
            &self.shared,
            "common.json",
            &serde_json::to_vec(&common).unwrap(),
        )
        .unwrap();
    }

    pub fn common(&self) -> Common {
        let bytes = std::fs::read(self.shared.join("common.json")).unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    pub fn accounts(&self) -> Accounts<'_> {
        Accounts {
            state: &self.state,
            settings: &self.settings,
        }
    }

    pub fn journal(&self) -> Journal {
        Journal::open(&self.state).unwrap()
    }

    pub fn stop(&self) {
        std::fs::write(&self.settings.stop, b"stop").unwrap();
    }
}

pub fn target(commit: Hash) -> Target {
    Target {
        net: (NETWORK, FORK),
        genesis: [0x01; 32],
        height: 10,
        block: [0x02; 32],
        position: 0,
        commit,
        rules: [0x04; 32],
        draw: [0x05; 32],
        before: [0x06; 32],
        after: [0x07; 32],
    }
}

pub fn proof(commit: Hash) -> SafetyProof {
    SafetyProof {
        probe: Probe {
            target: target(commit),
            class: 1,
            staged: true,
            scenario: std::array::from_fn(|i| i as u8),
            data: List::new(vec![0, 11, 15, 32, 64]).unwrap(),
            mode: Mode03::Greedy,
        },
        prompt: List::new(vec![1, 2, 3]).unwrap(),
        before_ids: List::new(vec![0; 4]).unwrap(),
        after_ids: List::new(vec![9, 8, 7]).unwrap(),
    }
}

/// Stage one checked candidate the way the scanner journals it.
pub fn stage(journal: &mut Journal, commit: Hash) -> Hash {
    let proof = proof(commit).encode_to_vec();
    let pair = pair_id(&proof);
    journal
        .append(Record::Scan {
            cursor: Bytes::new(b"cursor"),
            candidate: Some(Candidate {
                pair,
                at: Point {
                    height: 10,
                    block: [0x0a; 32],
                },
                commit,
                test: [0x44; 32],
                target: Bytes::new(&target(commit).encode_to_vec()),
                landing: Bytes::new(b"landing witness"),
                proof: Bytes::new(&proof),
            }),
        })
        .unwrap();
    pair
}

/// A hand-built Tx core for refusal tests.
pub struct Raw {
    pub version: u16,
    pub net: (u32, u32),
    pub account: Hash,
    pub lane: u16,
    pub nonce: u64,
    pub signer: Vec<u8>,
    pub max_base_fee: u128,
    pub tip: u128,
    pub units: u64,
    pub valid_until: u64,
    pub sponsor: Option<(Hash, u16, u64)>,
    pub actions: Vec<Vec<u8>>,
}

impl Raw {
    pub fn new(account: Hash, units: u64, valid_until: u64, actions: Vec<Vec<u8>>) -> Self {
        let terms = fee_terms();
        Self {
            version: policy().transaction_version(),
            net: (NETWORK, FORK),
            account,
            lane: LANE,
            nonce: 0,
            signer: vec![0],
            max_base_fee: terms.max_base_fee,
            tip: terms.tip,
            units,
            valid_until,
            sponsor: None,
            actions,
        }
    }

    pub fn core(&self) -> Vec<u8> {
        let mut core = self.version.encode_to_vec();
        self.net.0.encode(&mut core);
        self.net.1.encode(&mut core);
        self.account.encode(&mut core);
        self.lane.encode(&mut core);
        self.nonce.encode(&mut core);
        core.extend(&self.signer);
        core.push(0);
        self.max_base_fee.encode(&mut core);
        self.tip.encode(&mut core);
        self.units.encode(&mut core);
        self.valid_until.encode(&mut core);
        match self.sponsor {
            None => core.push(0),
            Some((account, lane, nonce)) => {
                core.push(1);
                account.encode(&mut core);
                lane.encode(&mut core);
                nonce.encode(&mut core);
                core.push(0);
            }
        }
        VarU64(self.actions.len() as u64).encode(&mut core);
        for action in &self.actions {
            core.extend(action);
        }
        core.push(0);
        core
    }
}

/// A scripted checked branch.
#[derive(Default)]
pub struct MockChain {
    pub head: RefCell<Point>,
    pub spendable: RefCell<u128>,
    pub nonce: RefCell<u64>,
    pub revealed: RefCell<bool>,
    pub reservations: RefCell<BTreeMap<(Hash, Hash), Hash>>,
    pub collected: RefCell<bool>,
    pub recorded: RefCell<bool>,
    pub inclusions: RefCell<BTreeMap<Hash, Inclusion>>,
    /// Points removed from the selected branch.
    pub orphaned: RefCell<Vec<Point>>,
    /// The installed rule, when it was replaced.
    pub rule: RefCell<Option<Hash>>,
}

impl MockChain {
    pub fn at(height: u64) -> Self {
        let chain = Self::default();
        chain.set_head(height);
        *chain.spendable.borrow_mut() = 100 * PRINCIPAL;
        chain
    }

    pub fn set_head(&self, height: u64) {
        *self.head.borrow_mut() = Point {
            height,
            block: [height as u8; 32],
        };
    }

    pub fn include(&self, id: Hash, height: u64, status: u8, outcome: Option<u8>, fee: u128) {
        self.inclusions.borrow_mut().insert(
            id,
            Inclusion {
                at: Point {
                    height,
                    block: [height as u8; 32],
                },
                status,
                outcome,
                fee,
            },
        );
    }
}

impl Chain for MockChain {
    fn head(&self) -> Result<Point> {
        Ok(*self.head.borrow())
    }
    fn reporter_principal(&self) -> Result<u128> {
        Ok(PRINCIPAL)
    }
    fn max_fee(&self, max_base_fee: u128, units: u64, tip: u128) -> Result<u128> {
        Ok(nacre_ledger::base_fee(max_base_fee, units).unwrap() + tip)
    }
    fn account(&self, _account: Hash, _lane: u16) -> Result<AccountView> {
        Ok(AccountView {
            next_nonce: *self.nonce.borrow(),
            spendable: *self.spendable.borrow(),
            revealed: *self.revealed.borrow(),
            rule: *self.rule.borrow(),
        })
    }
    fn live_reservation(&self, reporter: Hash, commit: Hash) -> Result<Option<Hash>> {
        Ok(self.reservations.borrow().get(&(reporter, commit)).copied())
    }
    fn collected(&self, _commit: Hash) -> Result<bool> {
        Ok(*self.collected.borrow())
    }
    fn test_recorded(&self, _test: Hash) -> Result<bool> {
        Ok(*self.recorded.borrow())
    }
    fn inclusion(&self, id: Hash) -> Result<Option<Inclusion>> {
        Ok(self.inclusions.borrow().get(&id).copied())
    }
    fn on_branch(&self, point: Point) -> Result<bool> {
        Ok(point.height <= self.head.borrow().height && !self.orphaned.borrow().contains(&point))
    }
}

/// Captures every pending item instead of sending it.
#[derive(Default)]
pub struct Outbox(pub Vec<(Hash, Vec<u8>)>);

impl Publish for Outbox {
    fn publish(&mut self, locator: Hash, item: &[u8]) -> Result<()> {
        self.0.push((locator, item.to_vec()));
        Ok(())
    }
}

/// The SignedTx inside a pending item, `v=1, class 0, bytes`.
pub fn signed_of(item: &[u8]) -> Vec<u8> {
    use nacre_codec::{BoundedBytes, Decode, Reader};
    let mut reader = Reader::new(item);
    assert_eq!(u16::decode(&mut reader).unwrap(), 1);
    assert_eq!(u8::decode(&mut reader).unwrap(), 0);
    let signed = BoundedBytes::<196_608>::decode(&mut reader).unwrap();
    assert_eq!(reader.remaining(), 0);
    signed.into_inner()
}

pub fn path_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
}

/// One reporter step under the grant in the policy file.
pub fn step(
    setup: &Setup,
    journal: &mut Journal,
    chain: &MockChain,
    outbox: &mut Outbox,
    signer: &MasterSigner,
) -> Result<Vec<Event>> {
    let grant = setup.settings.grant_authority()?;
    Reporter {
        settings: &setup.settings,
        accounts: setup.accounts(),
        signer,
        journal,
        chain,
        publish: outbox,
    }
    .step(&grant, &EXECUTABLE)
}
