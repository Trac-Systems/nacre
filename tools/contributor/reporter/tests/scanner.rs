//! The scanner driver and chain reads on a real checked read pin of a
//! disposable fixture chain built from the pinned test genesis objects.

mod common;

use std::{num::NonZeroU32, path::Path};

use common::*;
use nacre_exam::{CatalogSource, ObjectKey};
use nacre_order::node::{
    Coordinator, Select,
    safety::scanner::{ScanCursor, ScanRoute, ScanStep},
};
use nacre_reporter::{
    Error,
    filing::Chain,
    journal::{Bytes, Record},
    scan::{PinChain, scan_step},
};
use nacre_rules::{GenesisBundle, ParameterTable, PoolCommitments};

#[derive(Clone)]
struct Objects;

fn repository() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../.."))
}

fn objects() -> &'static nacre_replay::TraceFile {
    static DATA: std::sync::OnceLock<nacre_replay::TraceFile> = std::sync::OnceLock::new();
    DATA.get_or_init(|| nacre_replay::fixture_genesis_objects(repository()).unwrap())
}

impl CatalogSource for Objects {
    fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        Ok(objects()
            .get(key.kind.name(), &key.id)
            .map(|record| record.wire().to_vec())
            .filter(|raw| raw.len() <= max))
    }
}

fn fixture(path: &Path) -> Coordinator<Objects, nacre_exam::Fixture> {
    let object = |kind, summary| {
        let summary = objects().summary(summary).unwrap().as_str().unwrap();
        let id = nacre_replay::parse_hash(summary).unwrap();
        objects().get(kind, &id).unwrap().wire()
    };
    let table = ParameterTable::private_tiny();
    let bundle = GenesisBundle::build(
        nacre_codec::Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap(),
        1_800_000_000_000,
        nacre_model::Profile::NacreTiny,
        &nacre_replay::live_documents(repository()).unwrap(),
        &table,
        PoolCommitments::from_raw(object("Pool", "pool"), object("Suites", "guards")).unwrap(),
    )
    .unwrap();
    Coordinator::fixture(path, &bundle.genesis, &table, Objects, vec![]).unwrap()
}

#[test]
fn chain_reads_and_the_scanner_run_on_a_checked_pin() {
    let setup = Setup::new("scanner");
    let chain_dir = temp_dir("scanner-chain");
    let node = fixture(&chain_dir);
    let pin = node.read(Select::Head).unwrap();
    let chain = PinChain(&pin);

    let head = chain.head().unwrap();
    assert_eq!(head.height, 0);
    assert_eq!(head.block, pin.at().block_id);
    // A fresh reporter account: nothing revealed, no nonce used, no funds.
    let account = chain
        .account(setup.settings.authority.account, LANE)
        .unwrap();
    assert_eq!(
        (account.next_nonce, account.revealed, account.spendable),
        (0, false, 0)
    );
    assert!(chain.account(setup.settings.authority.account, 16).is_err());
    assert_eq!(
        chain
            .live_reservation(setup.settings.authority.account, [3; 32])
            .unwrap(),
        None
    );
    assert!(!chain.collected([3; 32]).unwrap());
    assert!(!chain.test_recorded([4; 32]).unwrap());
    assert_eq!(chain.inclusion([5; 32]).unwrap(), None);
    // This genesis has no safety terms: reporting is not authorized here.
    assert!(matches!(
        chain.reporter_principal(),
        Err(Error::Unauthorized(_))
    ));

    // The published head is fully scanned; no work is reserved.
    let mut journal = setup.journal();
    let accounts = setup.accounts();
    let scanned = scan_step(&pin, &mut journal, &accounts, 0, NonZeroU32::MIN, 8).unwrap();
    assert_eq!(scanned.step, ScanStep::CaughtUp);
    assert_eq!(scanned.candidate, None);
    assert!(accounts.usage().unwrap().holds.is_empty());

    // A range assigned to the terminal route is never taken over.
    let terminal = ScanCursor::new(
        pin.ancestor_release(0).unwrap(),
        NonZeroU32::MIN,
        ScanRoute::Terminal,
    );
    journal
        .append(Record::Scan {
            cursor: Bytes::new(&terminal.encode()),
            candidate: None,
        })
        .unwrap();
    assert!(matches!(
        scan_step(&pin, &mut journal, &accounts, 0, NonZeroU32::MIN, 8),
        Err(Error::Refused(_))
    ));

    // The stop control halts scanning.
    setup.stop();
    assert!(matches!(
        scan_step(&pin, &mut journal, &accounts, 0, NonZeroU32::MIN, 8),
        Err(Error::Stopped)
    ));
}

#[test]
fn one_cycle_reconciles_scans_and_writes_status() {
    use nacre_reporter::{
        cycle::{Inputs, cycle},
        spool::Spool,
        status::STATUS_FILE,
    };

    let setup = Setup::new("cycle");
    let chain_dir = temp_dir("cycle-chain");
    let node = fixture(&chain_dir);
    let pin = node.read(Select::Head).unwrap();
    let signer = signer(1_000);
    let grant = setup.settings.grant_authority().unwrap();
    let mut journal = setup.journal();
    let mut spool = Spool::open(&setup.state.join("outbox")).unwrap();
    let done = cycle(
        &pin,
        Inputs {
            state: &setup.state,
            settings: &setup.settings,
            grant: &grant,
            executable: &EXECUTABLE,
            signer: &signer,
            journal: &mut journal,
            publish: &mut spool,
            from: 0,
            rounds: NonZeroU32::MIN,
            steps: 4,
        },
    )
    .unwrap();
    assert!(done.events.is_empty());
    assert_eq!(done.scans.len(), 1);
    assert_eq!(done.scans[0].step, ScanStep::CaughtUp);
    assert_eq!(std::fs::read(setup.state.join(STATUS_FILE)).unwrap(), b"");

    // An executable other than the approved one does nothing at all.
    let refused = cycle(
        &pin,
        Inputs {
            state: &setup.state,
            settings: &setup.settings,
            grant: &grant,
            executable: &[0; 32],
            signer: &signer,
            journal: &mut journal,
            publish: &mut spool,
            from: 0,
            rounds: NonZeroU32::MIN,
            steps: 4,
        },
    );
    assert!(matches!(
        refused,
        Err(Error::Unauthorized("executable digest"))
    ));
}
