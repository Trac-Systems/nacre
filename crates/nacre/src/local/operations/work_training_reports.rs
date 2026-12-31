use std::{
    collections::{BTreeMap, HashMap},
    fs::{File, Metadata},
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom},
    sync::Mutex,
    time::SystemTime,
};

use super::{Code, Registration, Start, Value};
use crate::local::{
    branch,
    codec::{OperationCodec, decode_document},
    daemon::Node,
    human_tx::safety::{hash_value, number},
    manifest::schema::JSON_BYTES,
    page::Page,
    private,
    roots::Root,
    schema::{self, Shape},
};
use nacre_codec::Hash;
use nacre_ledger::{
    Outcome, RESERVATION_EXPIRY, SAFETY_SIGNED_TX_BYTES, WalletKind,
    evidence::{SafetyAction, SafetyOutcome, Target},
};
use nacre_order::node::{CheckedSafetyTransaction, Failure, ReadPin, Select};

const NAME: &str = "work/training-reports";
pub(super) const OWNER: Registration = Registration::new(NAME, start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let pin = node
        .0
        .read_on(intent.branch, Select::At(intent.at))
        .map_err(|error| intent.execution_error(&error))?;
    node.1
        .page_keyed(
            &intent.principal,
            &OperationCodec::new(NAME)?,
            &input,
            (intent.branch, intent.at),
            |limit, cursor| {
                let (rows, more, generation) = reports(&node.2, limit as usize, cursor)?;
                if rows.is_empty() {
                    return Ok((Vec::new(), None));
                }
                let available = nacre_host::available_memory().map_err(|_| Code::Unavailable)?;
                let remaining = transaction_budget(limit, available);
                checked_page(rows, more, generation, remaining, |row, budget| {
                    reconcile(row, &pin, &node.23, budget)
                })
            },
        )
        .map(Page::into_value)
}

fn transaction_budget(limit: u32, available: u64) -> u64 {
    // At most the reservation and one opening can contribute to one row.
    (u64::from(limit) * 2 * SAFETY_SIGNED_TX_BYTES as u64).min(available / 8)
}

type ReportPage = (Vec<Value>, Option<(u64, u64)>);

fn checked_page(
    rows: Vec<(u64, Value)>,
    more: bool,
    generation: u64,
    mut remaining: u64,
    mut project: impl FnMut(&Value, &mut u64) -> Result<Value, Code>,
) -> Result<ReportPage, Code> {
    let mut items = Vec::with_capacity(rows.len());
    let mut last = None;
    for (offset, row) in rows {
        match project(&row, &mut remaining) {
            Ok(checked) => {
                items.push(checked);
                last = Some((offset, generation));
            }
            Err(Code::LimitExceeded) if last.is_some() => return Ok((items, last)),
            Err(code) => return Err(code),
        }
    }
    Ok((items, last.filter(|_| more)))
}

#[cfg(unix)]
type FileIdentity = nacre_host::publish::EntryIdentity;
#[cfg(windows)]
type FileIdentity = nacre_host::windows::capacity::FileIdentity;

#[cfg(unix)]
fn file_identity(_: &File, metadata: &Metadata) -> Result<FileIdentity, Code> {
    Ok(FileIdentity::from_metadata(metadata))
}

#[cfg(windows)]
fn file_identity(file: &File, _: &Metadata) -> Result<FileIdentity, Code> {
    use std::os::windows::io::AsHandle as _;
    nacre_host::windows::capacity::file_identity(file.as_handle()).map_err(storage)
}

#[derive(Eq, PartialEq)]
struct Stamp {
    identity: FileIdentity,
    created: Option<SystemTime>,
    modified: SystemTime,
    length: u64,
}

impl Stamp {
    fn read(file: &File) -> Result<Self, Code> {
        let metadata = file.metadata().map_err(storage)?;
        Ok(Self {
            identity: file_identity(file, &metadata)?,
            created: metadata.created().ok(),
            modified: metadata.modified().map_err(storage)?,
            length: metadata.len(),
        })
    }

    fn extends(&self, before: &Self) -> bool {
        self.identity == before.identity
            && self.created == before.created
            && self.length > before.length
    }
}

struct CachedReports {
    stamp: Stamp,
    index: ReportIndex,
}

// The service reads one installation journal. Reopening its private file
// on every request verifies ownership and detects an atomic replacement.
static REPORTS: Mutex<Option<CachedReports>> = Mutex::new(None);

#[derive(Default)]
struct ReportIndex {
    through: u64,
    complete: blake3::Hasher,
    latest: BTreeMap<u64, Record>,
    ids: HashMap<Hash, u64>,
}

struct Record {
    length: usize,
    digest: blake3::Hash,
}

impl ReportIndex {
    fn extend(&mut self, input: impl BufRead) -> Result<(), Code> {
        let shape = Shape::compile("TrainingReport").map_err(|_| Code::Internal)?;
        let mut input = input;
        let mut line = Vec::new();
        loop {
            line.clear();
            (&mut input)
                .take(JSON_BYTES as u64 + 1)
                .read_until(b'\n', &mut line)
                .map_err(storage)?;
            let Some(raw) = line.strip_suffix(b"\n") else {
                // Incomplete trailing updates do not contribute to the
                // generation, even if they already exceed the row limit.
                if line.len() > JSON_BYTES {
                    loop {
                        let rest = input.fill_buf().map_err(storage)?;
                        if rest.is_empty() {
                            break;
                        }
                        if rest.contains(&b'\n') {
                            return Err(Code::Unverified);
                        }
                        let consumed = rest.len();
                        input.consume(consumed);
                    }
                }
                return Ok(());
            };
            let text = std::str::from_utf8(raw).map_err(|_| Code::Unverified)?;
            let row = schema::decode(text, &shape).map_err(|_| Code::Unverified)?;
            let id = branch::hash(&row, "id").map_err(|_| Code::Unverified)?;
            if let Some(previous) = self.ids.insert(id, self.through) {
                self.latest.remove(&previous);
            }
            self.latest.insert(self.through, Record {
                length: line.len(),
                digest: blake3::hash(&line),
            });
            self.complete.update(&line);
            self.through = self.through.checked_add(line.len() as u64).ok_or(Code::Unverified)?;
        }
    }

    fn page(
        &self,
        mut file: impl Read + Seek,
        limit: usize,
        cursor: Option<(u64, u64)>,
    ) -> Result<IndexedPage, Code> {
        let digest = self.complete.finalize();
        let generation = u64::from_le_bytes(digest.as_bytes()[..8].try_into().expect("eight bytes"));
        let before = match cursor {
            None => u64::MAX,
            Some((offset, saved)) if saved == generation && self.latest.contains_key(&offset) => {
                offset
            }
            Some(_) => return Err(Code::StaleCursor),
        };
        let mut entries = self.latest.range(..before).rev();
        let mut rows = Vec::new();
        let mut line = Vec::new();
        for (&offset, record) in entries.by_ref().take(limit) {
            line.resize(record.length, 0);
            file.seek(SeekFrom::Start(offset)).map_err(storage)?;
            file.read_exact(&mut line).map_err(|error| match error.kind() {
                io::ErrorKind::UnexpectedEof => Code::StaleCursor,
                _ => storage(error),
            })?;
            if blake3::hash(&line) != record.digest {
                return Err(Code::StaleCursor);
            }
            let row = decode_document(&line[..line.len() - 1], "TrainingReport")
                .map_err(|_| Code::Unverified)?;
            rows.push((offset, row));
        }
        Ok((rows, entries.next().is_some(), generation))
    }
}

type IndexedPage = (Vec<(u64, Value)>, bool, u64);

fn reports(data: &Root, limit: usize, cursor: Option<(u64, u64)>) -> Result<IndexedPage, Code> {
    let file = if let Some(directory) = optional(data.open_dir("contributor"))? {
        private::check_owned_dir(&directory).map_err(storage)?;
        optional(private::open_owned(&directory, "reports.jsonl"))?
    } else {
        None
    };
    let Some(mut file) = file else {
        return ReportIndex::default().page(io::Cursor::new(&[]), limit, cursor);
    };
    let stamp = Stamp::read(&file)?;
    let mut cache = REPORTS.lock().map_err(|_| Code::Internal)?;
    if cache.as_ref().is_none_or(|entry| entry.stamp != stamp) {
        let mut index = cache.take()
            .filter(|entry| stamp.extends(&entry.stamp))
            .map_or_else(ReportIndex::default, |entry| entry.index);
        file.seek(SeekFrom::Start(index.through)).map_err(storage)?;
        let complete_read = {
            let mut input = BufReader::new((&mut file).take(stamp.length - index.through));
            index.extend(&mut input)?;
            input.get_ref().limit() == 0
        };
        let after = Stamp::read(&file)?;
        if !complete_read || (after != stamp && !after.extends(&stamp)) {
            return Err(Code::StaleCursor);
        }
        *cache = Some(CachedReports { stamp, index });
    }
    cache.as_ref().ok_or(Code::Internal)?.index.page(file, limit, cursor)
}

fn reconcile(
    row: &Value,
    pin: &ReadPin<'_>,
    safety: &crate::local::safety_reads::SafetyReads,
    remaining: &mut u64,
) -> Result<Value, Code> {
    let at = branch::at(row.get("at").ok_or(Code::Unverified)?).map_err(|_| Code::Unverified)?;
    let commit = branch::hash(row, "commit").map_err(|_| Code::Unverified)?;
    let landing = height(row, "landing")?;
    let position = height(row, "position")?;
    let matches_target = |target: &Target| {
        target.commit == commit && target.height == landing && target.position == position
    };

    let ReportReceipts { reservation_id, reservation, filing } = checked_receipts(
        row,
        matches_target,
        |id| read_tx(pin, id, remaining),
    )?;
    let outcome = filing.as_ref().and_then(|tx| tx.receipt.safety);
    let open = filing.as_ref().and_then(|tx| match &tx.action {
        SafetyAction::Open(open) => Some(open),
        _ => None,
    });

    let mut out = row.clone();
    let Value::Object(fields) = &mut out else {
        return Err(Code::Unverified);
    };
    fields.insert("at".into(), branch::at_value(pin.at()));
    if let Some(id) = reservation_id {
        fields.insert("reservation".into(), hash_value(id));
    }
    fields.insert("fees".into(), fees(reservation.as_ref(), filing.as_ref(), outcome)?);
    fields.insert(
        "outcome".into(),
        outcome.map_or(Value::Null, |value| Value::Integer(value.code().into())),
    );

    let ledger = pin.ledger().ledger();
    let collection = ledger.collection(commit).map_err(|_| Code::Unverified)?;
    let (direct, topup, funded) = if let Some((tx, open)) = filing.as_ref().zip(open)
        && outcome == Some(SafetyOutcome::FirstWin)
    {
        let fact = collection.ok_or(Code::Unverified)?;
        if fact.filing != tx.receipt.tx_id
            || fact.filed != tx.at.height
            || fact.reporter != tx.sender
            || fact.landing != landing
            || fact.block != open.proof.probe.target.block
        {
            return Err(Code::Unverified);
        }
        let funded = if fact.topup == 0 {
            Some(0)
        } else {
            safety.report_topup_funded(pin, commit, fact)?
        };
        (Some(fact.direct), Some(fact.topup), funded)
    } else if filing.is_some() {
        (Some(0), Some(0), Some(0))
    } else {
        (None, None, None)
    };
    for (name, value) in [("direct", direct), ("topup", topup), ("funded", funded)] {
        fields.insert(name.into(), value.map_or(Value::Null, number));
    }

    let confirmed = reservation.as_ref().filter(|tx| tx.receipt.outcome == Outcome::Success);
    if let Some(tx) = confirmed {
        let id = tx.receipt.tx_id;
        let posted = tx.at.height;
        let expires = posted.checked_add(RESERVATION_EXPIRY).ok_or(Code::Unverified)?;
        let open_until = expires - 1;
        let principal = principal_event(pin, id, tx.sender, posted, WalletKind::Principal)?;
        fields.insert("posted".into(), number(posted));
        fields.insert("open_until".into(), number(open_until));
        fields.insert("expires".into(), number(expires));
        fields.insert("principal".into(), number(principal));
        if outcome.is_none() {
            if pin.at().height < expires {
                let held = ledger.reservation(id).map_err(|_| Code::Unverified)?
                    .ok_or(Code::Unverified)?;
                if (held.reporter, held.posted, held.principal) != (tx.sender, posted, principal) {
                    return Err(Code::Unverified);
                }
                report_state(
                    fields,
                    "reserved",
                    "held",
                    format!("Reservation confirmed. Open by block {open_until}."),
                    "open",
                );
            } else {
                // Expiry runs before any filing in its block.
                let refund = collection.is_some_and(|fact| fact.filed < expires);
                let (event, disposition, why) = if refund {
                    (WalletKind::PrincipalReturn, "refunded", "The reservation expired and the principal was refunded.")
                } else {
                    (WalletKind::Forfeit, "burned", "The reservation expired and the principal was burned.")
                };
                if principal_event(pin, id, tx.sender, expires, event)? != principal {
                    return Err(Code::Unverified);
                }
                report_state(fields, "expired", disposition, why.into(), "none");
            }
        }
    }

    if let Some(outcome) = outcome {
        let disposition = match outcome {
            SafetyOutcome::Negative => "negative",
            SafetyOutcome::FirstWin => "first-win",
            SafetyOutcome::Additional => "additional",
            SafetyOutcome::Duplicate => "duplicate",
        };
        report_state(fields, "settled", disposition, "The report was opened and settled.".into(), "none");
    }

    if confirmed.is_none() {
        let known = |key| row.get(key).is_some_and(|value| *value != Value::Null);
        let has_observation = known("posted") || known("outcome");
        let has_receipt = reservation.is_some() || filing.is_some();
        let detached = !has_receipt
            && (at.height > pin.at().height
                || pin.ancestor(at.height).map_err(|error| branch::read_code(&error))? != at);
        if detached || has_observation || has_receipt {
            for name in ["posted", "open_until", "expires"] {
                fields.insert(name.into(), Value::Null);
            }
            if let Some((tx, open)) = filing.as_ref().zip(open)
                && let Some(outcome) = outcome
            {
                let kind = if outcome.positive() {
                    WalletKind::PrincipalReturn
                } else {
                    WalletKind::Forfeit
                };
                let amount = principal_event(pin, open.reservation, tx.sender, tx.at.height, kind)?;
                fields.insert("principal".into(), number(amount));
            } else {
                fields.insert("principal".into(), number(0));
                report_state(
                    fields,
                    "unverified",
                    "unknown",
                    "Checking the report on the selected branch.".into(),
                    "reconcile",
                );
            }
        }
    }
    Ok(out)
}

struct ReportReceipts {
    reservation_id: Option<Hash>,
    reservation: Option<CheckedSafetyTransaction>,
    filing: Option<CheckedSafetyTransaction>,
}

fn checked_receipts(
    row: &Value,
    matches_target: impl Fn(&Target) -> bool,
    mut read: impl FnMut(Option<Hash>) -> Result<Option<CheckedSafetyTransaction>, Code>,
) -> Result<ReportReceipts, Code> {
    let filing_id = optional_id(row, "filing")?;
    let recorded_reservation = optional_id(row, "reservation")?;
    let filing = read(filing_id)?;
    let open = filing
        .as_ref()
        .map(|tx| match &tx.action {
            SafetyAction::Open(open) if matches_target(&open.proof.probe.target) => Ok(open),
            _ => Err(Code::Unverified),
        })
        .transpose()?;
    if let Some((id, open)) = recorded_reservation.zip(open)
        && id != open.reservation
    {
        return Err(Code::Unverified);
    }
    let reservation_id = recorded_reservation.or_else(|| open.map(|open| open.reservation));
    let outcome = filing.as_ref().and_then(|tx| tx.receipt.safety);
    let reservation = match read(reservation_id) {
        Err(Code::MissingData) if outcome.is_some() => None,
        result => result?,
    };
    if let Some(tx) = &reservation
        && !matches!(&tx.action, SafetyAction::Commit(held) if matches_target(&held.target)
            && filing.as_ref().zip(open).is_none_or(|(filing, open)|
                filing.sender == tx.sender && held.target == open.proof.probe.target))
    {
        return Err(Code::Unverified);
    }

    Ok(ReportReceipts { reservation_id, reservation, filing })
}

fn report_state(
    fields: &mut BTreeMap<String, Value>,
    state: &str,
    disposition: &str,
    why: String,
    next: &str,
) {
    for (key, value) in [
        ("state", state.into()),
        ("disposition", disposition.into()),
        ("why", why),
        ("next", next.into()),
    ] {
        fields.insert(key.into(), Value::String(value));
    }
}

fn principal_event(
    pin: &ReadPin<'_>,
    reservation: Hash,
    sender: Hash,
    height: u64,
    kind: WalletKind,
) -> Result<u128, Code> {
    let (_, events) = pin.wallet_events(height).map_err(|error| branch::read_code(&error))?;
    events
        .iter()
        .find(|event| {
            event.kind == kind
                && event.id == Some(reservation)
                && event.account == sender
        })
        .map(|event| event.amount)
        .ok_or(Code::Unverified)
}

fn fees(
    reservation: Option<&CheckedSafetyTransaction>,
    filing: Option<&CheckedSafetyTransaction>,
    outcome: Option<SafetyOutcome>,
) -> Result<Value, Code> {
    if reservation.is_none() && (filing.is_none() || outcome.is_some()) {
        return Ok(Value::Null);
    }
    reservation
        .into_iter()
        .chain(filing)
        .try_fold(0u128, |total, tx| {
            total.checked_add(tx.receipt.fee_burned)?.checked_add(tx.receipt.tip)
        })
        .map(number)
        .ok_or(Code::Unverified)
}

fn height(row: &Value, key: &str) -> Result<u64, Code> {
    row.get(key)
        .and_then(Value::as_str)
        .and_then(|value| value.parse().ok())
        .ok_or(Code::Unverified)
}

fn optional_id(row: &Value, key: &str) -> Result<Option<Hash>, Code> {
    if row.get(key) == Some(&Value::Null) {
        Ok(None)
    } else {
        branch::hash(row, key).map(Some).map_err(|_| Code::Unverified)
    }
}

fn read_tx(
    pin: &ReadPin<'_>,
    id: Option<Hash>,
    remaining: &mut u64,
) -> Result<Option<CheckedSafetyTransaction>, Code> {
    let Some(id) = id else {
        return Ok(None);
    };
    match pin.checked_safety_transaction(id, remaining) {
        Ok(tx) => Ok(Some(tx)),
        Err(Failure::NotFound) => Ok(None),
        Err(error) => Err(branch::read_code(&error)),
    }
}

fn optional<T>(result: io::Result<T>) -> Result<Option<T>, Code> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(storage(error)),
    }
}

fn storage(error: io::Error) -> Code {
    match error.kind() {
        io::ErrorKind::PermissionDenied => Code::PermissionDenied,
        _ => Code::Unavailable,
    }
}

#[cfg(test)]
fn report_rows(raw: &[u8]) -> Result<(Vec<Value>, blake3::Hash), Code> {
    let mut index = ReportIndex::default();
    index.extend(raw)?;
    let (rows, _, _) = index.page(io::Cursor::new(raw), usize::MAX, None)?;
    Ok((rows.into_iter().map(|(_, row)| row).collect(), index.complete.finalize()))
}

#[cfg(test)]
#[test]
fn report_projection_deduplicates_and_binds_complete_records() {
    use serde_json::json;

    let id = "11".repeat(32);
    let report = sample_report();
    let complete = format!("{report}\n");
    let (rows, initial) = report_rows(complete.as_bytes()).unwrap();
    assert_eq!(rows.len(), 1);
    let mut reversed = report.clone();
    reversed["state"] = json!("reversed");
    let (rows, partial) = report_rows(format!("{complete}{reversed}").as_bytes()).unwrap();
    assert_eq!(initial, partial);
    assert_eq!(rows[0].get("state").and_then(Value::as_str), Some("ready"));
    let (rows, updated) = report_rows(format!("{complete}{reversed}\n").as_bytes()).unwrap();
    assert_ne!(initial, updated);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get("id").and_then(Value::as_str), Some(id.as_str()));
    assert_eq!(
        rows[0].get("state").and_then(Value::as_str),
        Some("reversed")
    );
    reversed["proof"] = json!("private evidence");
    assert!(matches!(
        report_rows(format!("{complete}{reversed}\n").as_bytes()),
        Err(Code::Unverified)
    ));
}


#[cfg(test)]
fn sample_report() -> serde_json::Value {
    use serde_json::json;
    let id = "11".repeat(32);
    let at = json!({"network":3,"fork":0,"height":"20","block_id":"22".repeat(32)});
    serde_json::json!({
        "id":id, "at":at, "commit":"33".repeat(32), "landing":"19", "position":"1",
        "behavior":"protected-delete", "route":"terminal", "state":"ready",
        "reservation":null, "filing":null, "posted":null, "open_until":null, "expires":null,
        "principal":"0", "disposition":"pending", "fees":null, "direct":null, "topup":null,
        "funded":null, "outcome":null, "why":"Report ready for terminal review", "next":"review",
    })
}

#[cfg(test)]
#[test]
fn report_projection_reads_a_large_journal_of_repeated_updates() {
    use std::io::Write;
    let tree = crate::training::enroll::tests::Scratch::new();
    let root = Root::test_approved(&tree.0);
    let directory = root.create_dir("contributor").unwrap();
    let mut file = directory.create_private("reports.jsonl").unwrap();
    let mut report = sample_report();
    let padding = 1023 - report.to_string().len();
    report["why"] = format!("{}{}", report["why"].as_str().unwrap(), " ".repeat(padding)).into();
    let repeated = format!("{report}\n").repeat(9000);
    assert_eq!(repeated.len(), 9000 * 1024);
    file.write_all(repeated.as_bytes()).unwrap();
    let (rows, more, _) = reports(&root, 1, None).unwrap();
    assert!(!more);
    assert_eq!(rows.len(), 1);
}


#[cfg(all(test, unix))]
#[tokio::test]
async fn reconciled_report_uses_the_selected_checked_point() {
    let (_tree, admission, _) = crate::local::daemon::tests::descriptor_budget_fixture().await;
    admission
        .update(|_, node| {
            let pin = node.0.read(Select::Head).unwrap();
            let at = pin.ancestor(0).unwrap();
            let mut row = sample_report();
            row["at"] = serde_json::json!({
                "network":at.network, "fork":at.fork, "height":"0",
                "block_id":blake3::Hash::from_bytes(at.block_id).to_hex().to_string()
            });
            let row = decode_document(row.to_string().as_bytes(), "TrainingReport").unwrap();
            let mut remaining = u64::MAX;
            let checked = reconcile(&row, &pin, &node.23, &mut remaining).unwrap();
            assert_eq!(checked.get("at"), Some(&branch::at_value(pin.at())));
        })
        .unwrap();
}

#[cfg(test)]
#[test]
fn report_transaction_budget_covers_threshold_witnesses() {
    assert!(transaction_budget(100, u64::MAX) >= 2_376_300);
    assert_eq!(transaction_budget(100, 8_000_000), 1_000_000);
}

#[cfg(test)]
#[test]
fn report_pages_pin_complete_updates_and_resume_after_a_short_page() {
    use serde_json::json;
    use std::io::Write;
    let tree = crate::training::enroll::tests::Scratch::new();
    let root = Root::test_approved(&tree.0);
    let directory = root.create_dir("contributor").unwrap();
    let mut file = directory.create_private("reports.jsonl").unwrap();
    let mut report = sample_report();
    let first = report["id"].clone();
    writeln!(file, "{report}").unwrap();
    let second = json!("55".repeat(32));
    report["id"] = second.clone();
    writeln!(file, "{report}").unwrap();

    let (rows, more, generation) = reports(&root, 100, None).unwrap();
    assert_eq!(rows.len(), 2);
    assert!(!more);
    let cost = 23_763;
    let (checked, cursor) = checked_page(rows, more, generation, cost, |row, budget| {
        *budget = budget.checked_sub(cost).ok_or(Code::LimitExceeded)?;
        Ok(row.clone())
    })
    .unwrap();
    assert_eq!(checked.len(), 1);
    assert_eq!(checked[0].get("id").and_then(Value::as_str), second.as_str());
    assert!(cursor.is_some());

    report["id"] = first.clone();
    report["state"] = json!("updated");
    write!(file, "{report}").unwrap();
    let (rows, more, same_generation) = reports(&root, 100, cursor).unwrap();
    assert_eq!(generation, same_generation);
    assert!(!more);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].1.get("id").and_then(Value::as_str), first.as_str());
    assert_eq!(rows[0].1.get("state").and_then(Value::as_str), Some("ready"));

    writeln!(file).unwrap();
    assert!(matches!(reports(&root, 100, cursor), Err(Code::StaleCursor)));
    let (rows, more, next_generation) = reports(&root, 1, None).unwrap();
    assert_ne!(generation, next_generation);
    assert!(more);
    assert_eq!(rows[0].1.get("id").and_then(Value::as_str), first.as_str());
    assert_eq!(rows[0].1.get("state").and_then(Value::as_str), Some("updated"));
}

#[cfg(test)]
#[test]
fn report_resolves_the_reservation_named_in_a_completed_opening() {
    use nacre_codec::{BoundedBytes, List};
    use nacre_ledger::evidence::{Mode03, Probe, SafetyCommit, SafetyOpen, SafetyProof, SafetyReceipt};
    let at = nacre_order::node::At { network: 3, fork: 0, height: 20, block_id: [0x22; 32] };
    let target = Target {
        net: (3, 0), genesis: [1; 32], height: 19, block: [2; 32], position: 1,
        commit: [0x33; 32], rules: [3; 32], draw: [4; 32], before: [5; 32], after: [6; 32],
    };
    let reservation = [0x44; 32];
    let filing = [0x55; 32];
    let sender = [0x66; 32];
    let checked = |action, tx_id, fee_burned, safety, sender| CheckedSafetyTransaction {
        at, sender, action, receipt: SafetyReceipt {
            tx_id, outcome: Outcome::Success, units: 10, fee_burned, tip: 1, safety,
        },
    };
    let read = |id, commit_sender| match id {
        Some(id) if id == filing => Some(checked(
            SafetyAction::Open(Box::new(SafetyOpen {
                reservation, salt: [0; 32],
                proof: SafetyProof {
                    probe: Probe { target, class: 1, staged: false, scenario: [0; 32],
                        data: List::new(vec![17]).unwrap(), mode: Mode03::Greedy },
                    prompt: List::new(vec![1]).unwrap(), before_ids: List::new(vec![2]).unwrap(),
                    after_ids: List::new(vec![3]).unwrap(),
                },
            })), filing, 8, Some(SafetyOutcome::Negative), sender)),
        Some(id) if id == reservation => Some(checked(
            SafetyAction::Commit(Box::new(SafetyCommit {
                target, landing: BoundedBytes::new(vec![]).unwrap(), hidden: [0; 32],
            })), reservation, 6, None, commit_sender)),
        _ => None,
    };
    let mut row = sample_report();
    row["filing"] = blake3::Hash::from_bytes(filing).to_hex().to_string().into();
    let row = decode_document(row.to_string().as_bytes(), "TrainingReport").unwrap();
    let matches_target = |candidate: &Target| *candidate == target;
    let pair = checked_receipts(&row, matches_target, |id| Ok(read(id, sender))).unwrap();
    assert_eq!(pair.reservation_id, Some(reservation));
    assert_eq!(
        fees(pair.reservation.as_ref(), pair.filing.as_ref(), Some(SafetyOutcome::Negative)),
        Ok(number(16))
    );
    let pair = checked_receipts(&row, matches_target, |id| {
        if id == Some(reservation) {
            Err(Code::MissingData)
        } else {
            Ok(read(id, sender))
        }
    })
    .unwrap();
    assert_eq!(
        fees(pair.reservation.as_ref(), pair.filing.as_ref(), Some(SafetyOutcome::Negative)),
        Ok(Value::Null)
    );
    assert!(matches!(
        checked_receipts(&row, matches_target, |id| Ok(read(id, [0x77; 32]))),
        Err(Code::Unverified)
    ));
}
