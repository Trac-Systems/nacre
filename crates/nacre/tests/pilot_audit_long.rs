#[allow(dead_code)]
#[path = "../src/audit/panel.rs"]
mod panel;

use std::{
    cell::Cell,
    collections::BTreeSet,
    fs::{self, File},
    io::{Read, Write},
    num::NonZeroUsize,
    path::PathBuf,
    time::{Duration, Instant},
};

use nacre_codec::{Decode, Encode, Hash, HashContext, List, Reader, SortedSet, h};
use nacre_exam::{CatalogSource, Document, ObjectKey, ObjectKind};
use nacre_host::{Budget, Capacity, publish::StorageAllowance};
use nacre_model::Config;
use nacre_scorer::{Sequence, T, cost::WorkCost};
use nacre_text::{
    CALL_CLOSE, CALL_OPEN, END_OF_TEXT, OBSERVATION, RESPONSE_CLOSE, RESPONSE_OPEN, Tokenizer,
};

use panel::{
    Allowance, EndpointId, Error, Result, RowObjects,
    long::{
        Attempt, ColdSample, Context, Endpoint, Exclusions, FAMILIES, IndexedRow, LockedSet,
        Member, PathScore, ReleasedSet, Scope, Scoring, Slice, TARGETS, admit_work, compare,
        index_bytes, ordinal, path_bytes, reproduce, scale_time, span,
    },
};

const WIDTH: u32 = 136;
const SHORT_CONTEXT: u32 = 3;
const OPEN: Allowance = Allowance {
    work: u128::MAX,
    row_cache_bytes: usize::MAX,
    checkpoint_bytes: u64::MAX,
    temporary: StorageAllowance::UNLIMITED,
};

fn id(n: u32) -> Hash {
    let mut id = [0; 32];
    id[..4].copy_from_slice(&n.to_le_bytes());
    id
}

fn scope() -> Scope {
    Scope {
        run: id(1),
        inventory: id(2),
        catalog: id(3),
        seed: id(4),
        short_context: SHORT_CONTEXT,
    }
}

fn host(bytes: u64) -> Budget {
    Budget::new(move || {
        Ok(Capacity {
            parallelism: NonZeroUsize::MIN,
            available_bytes: bytes,
            byte_limit: bytes,
        })
    })
}

fn display_error<T>(result: Result<T>) -> String {
    match result {
        Err(error) => error.to_string(),
        Ok(_) => panic!("expected failed long audit"),
    }
}

fn expect_limit<T>(result: Result<T>, reason: &'static str) {
    assert!(
        matches!(result, Err(Error::Limit(resource)) if resource == reason),
        "expected limit: {reason}"
    );
}

/// Independent 05 preimage and multiply-high oracle.
fn oracle(selector: Scope, position: u32, choices: u32) -> u32 {
    let mut preimage = Vec::new();
    preimage.extend_from_slice(&1u16.to_le_bytes());
    preimage.extend_from_slice(&selector.seed);
    preimage.extend_from_slice(&selector.catalog);
    preimage.extend_from_slice(&[1, 6]);
    preimage.extend_from_slice(&position.to_le_bytes());
    assert_eq!(preimage.len(), 72);
    let digest = h(HashContext::ExamDraw, &preimage);
    let word = u64::from_le_bytes(digest[..8].try_into().unwrap());
    ((u128::from(word) * u128::from(choices)) >> 64) as u32
}

fn member(position: usize, selector: Scope, ids: u32, length: u32, document: Hash) -> Member {
    Member {
        project: id(100 + position as u32),
        family: id(200 + position as u32),
        document,
        ids,
        start: oracle(selector, position as u32, ids - length + 1),
        slice: match position % 3 {
            0 => Slice::Document,
            1 => Slice::Retrieval,
            _ => Slice::ToolTranscript,
        },
    }
}

fn windows() {
    assert_eq!(T, 1_048_576);
    let full = T as u32;
    assert_eq!(TARGETS, 128);
    for (count, admitted) in [
        (full - 1, false),
        (full, true),
        (full + 1, true),
        (2 * full - 1, true),
        (2 * full, true),
        (2 * full + 1, false),
    ] {
        assert_eq!(span(count, full, 0, TARGETS).is_ok(), admitted, "{count}");
    }
    for (start, admitted) in [(0, true), (1, true), (3, true), (4, true), (5, false)] {
        assert_eq!(span(full + 4, full, start, TARGETS).is_ok(), admitted);
    }
    assert!(span(full, full, 0, TARGETS).is_ok());
    assert!(span(full, full, 1, TARGETS).is_err());
    assert!(span(full, full, 0u32.wrapping_sub(1), TARGETS).is_err());
    for targets in [0, 1, 127, 128, 129] {
        assert_eq!(span(full, full, 0, targets).is_ok(), targets == 128);
    }
    for length in [0, 1, TARGETS - 1, TARGETS, TARGETS + 1, T as u32 + 1] {
        assert_eq!(
            span(full, length, 0, TARGETS).is_ok(),
            length == TARGETS + 1
        );
    }
    expect_limit(span(full, full, u32::MAX, TARGETS), "long window end");
    assert_eq!(ordinal(0).unwrap(), 0);
    assert_eq!(ordinal(1).unwrap(), 1);
    assert_eq!(ordinal(58).unwrap(), 58);
    assert_eq!(ordinal(59).unwrap(), 59);
    assert!(ordinal(60).is_err());
    expect_limit(ordinal(usize::MAX), "long position");

    let width = size_of::<Hash>();
    assert_eq!(index_bytes(0).unwrap(), 0);
    assert_eq!(index_bytes(1).unwrap(), width);
    assert_eq!(
        index_bytes(usize::MAX / width).unwrap(),
        usize::MAX / width * width
    );
    expect_limit(index_bytes(usize::MAX / width + 1), "temporary bytes");

    for wanted in [0, 1] {
        let s = (1..=64)
            .map(|seed| Scope {
                seed: id(seed),
                ..scope()
            })
            .find(|&s| oracle(s, 0, 2) == wanted)
            .unwrap();
        let m = member(0, s, full + 1, full, id(300));
        let row = reproduce(s, 0, m, full).unwrap();
        assert_eq!(row.window().start, wanted);
        assert_eq!(row.window().first, full - TARGETS);
        assert_eq!(
            row.window().start + row.window().first,
            wanted + full - TARGETS
        );
        assert_eq!(
            row.window().start + row.window().length - 1,
            wanted + full - 1
        );
        assert!(
            reproduce(
                s,
                0,
                Member {
                    start: 1 - wanted,
                    ..m
                },
                full
            )
            .is_err()
        );
    }

    assert_eq!(
        scale_time(Duration::from_nanos(5), 0).unwrap(),
        Duration::ZERO
    );
    assert_eq!(
        scale_time(Duration::from_nanos(5), 1).unwrap(),
        Duration::from_nanos(5)
    );
    assert_eq!(
        scale_time(Duration::from_nanos(5), 2).unwrap(),
        Duration::from_nanos(10)
    );
    assert_eq!(scale_time(Duration::MAX, 1).unwrap(), Duration::MAX);
    expect_limit(scale_time(Duration::MAX, 2), "long estimated time");
    expect_limit(
        scale_time(Duration::from_nanos(1), usize::MAX),
        "long estimated time",
    );
}

fn release(scope: Scope, ordered: &[Member]) -> ReleasedSet<'_> {
    ReleasedSet {
        inventory: scope.inventory,
        ordered,
    }
}

fn reopened_roster(ordered: &[Member]) -> Vec<Member> {
    let temp = Temp::new();
    let path = temp.0.join("roster");
    let mut wire = Vec::new();
    let slices = [Slice::Document, Slice::Retrieval, Slice::ToolTranscript];
    for member in ordered {
        for id in [member.family, member.project, member.document] {
            id.encode(&mut wire);
        }
        member.ids.encode(&mut wire);
        member.start.encode(&mut wire);
        (slices
            .iter()
            .position(|&slice| slice == member.slice)
            .unwrap() as u8)
            .encode(&mut wire);
    }
    let mut file = File::create(&path).unwrap();
    file.write_all(&wire).unwrap();
    file.sync_all().unwrap();
    drop(file);
    drop(wire);

    let bytes = fs::read(path).unwrap();
    let mut input = Reader::new(&bytes);
    let reopened = (0..ordered.len())
        .map(|_| Member {
            family: Hash::decode(&mut input).unwrap(),
            project: Hash::decode(&mut input).unwrap(),
            document: Hash::decode(&mut input).unwrap(),
            ids: u32::decode(&mut input).unwrap(),
            start: u32::decode(&mut input).unwrap(),
            slice: slices[usize::from(u8::decode(&mut input).unwrap())],
        })
        .collect();
    assert!(u8::decode(&mut input).is_err());
    reopened
}

fn rosters(short_path: PathScore) {
    let scope = scope();
    let rows = (0..=FAMILIES)
        .map(|i| {
            let reversed = (FAMILIES - i) as u32;
            Member {
                family: id(200 + reversed),
                project: id(100 + reversed),
                ..member(i, scope, T as u32 + 1, T as u32, id(300 + reversed))
            }
        })
        .collect::<Vec<_>>();
    let empty = BTreeSet::new();
    let exclusions = || Exclusions {
        families: &empty,
        projects: &empty,
        documents: &empty,
    };
    let clock = || Duration::ZERO;
    let host = host(u64::MAX);
    let lock = |count| LockedSet {
        scope,
        ordered: &rows[..count],
    };
    for count in [0, 1, 59, 60, 61] {
        let mut attempt = Attempt::new(OPEN, &host, Duration::MAX, &clock);
        let opened = attempt.reopen(lock(count), release(scope, &rows[..count]), exclusions());
        assert_eq!(opened.result.is_ok(), count == FAMILIES);
        assert_eq!(
            opened.costs.indexed_rows,
            if count == FAMILIES { FAMILIES } else { 0 }
        );
    }
    let mut attempt = Attempt::new(OPEN, &host, Duration::MAX, &clock);
    let index = attempt
        .reopen(lock(60), release(scope, &rows[..60]), exclusions())
        .result
        .unwrap();
    let disk_rows = reopened_roster(&rows[..60]);
    let reopened = Attempt::new(OPEN, &host, Duration::MAX, &clock)
        .reopen(lock(60), release(scope, &disk_rows), exclusions())
        .result
        .unwrap();
    for (i, m) in rows[..60].iter().enumerate() {
        let row = index.row(i).unwrap();
        assert_eq!(row, reopened.row(i).unwrap());
        assert_eq!(row.window().document, m.document);
        assert_eq!(row.window().start, m.start);
    }
    assert!(index.row(60).is_err());
    for sample in [
        None,
        Some(ColdSample {
            first_path: short_path,
            peak_resident_bytes: 4096,
        }),
    ] {
        assert_eq!(
            display_error(index.estimate_remaining(sample)),
            "invalid audit replay: full-context path not measured"
        );
    }
    let switched = ReleasedSet {
        inventory: id(999),
        ordered: &rows[..60],
    };
    assert_eq!(
        display_error(attempt.reopen(lock(60), switched, exclusions()).result),
        "invalid audit replay: long inventory changed"
    );
    let max_short = T as u32 - TARGETS - 1;
    for context in [0, 1, 2, max_short - 1, max_short, max_short + 1, u32::MAX] {
        let candidate = LockedSet {
            scope: Scope {
                short_context: context,
                ..scope
            },
            ..lock(60)
        };
        assert_eq!(
            attempt
                .reopen(candidate, release(scope, &rows[..60]), exclusions())
                .result
                .is_ok(),
            (1..=max_short).contains(&context)
        );
    }

    let mut updated = rows[..60].to_vec();
    updated[59].project = id(999);
    let outcome = attempt.reopen(lock(60), release(scope, &updated), exclusions());
    assert_eq!(
        display_error(outcome.result),
        "invalid audit replay: long project changed"
    );
    updated[59] = rows[59];
    updated.swap(58, 59);
    assert!(
        display_error(
            attempt
                .reopen(lock(60), release(scope, &updated), exclusions())
                .result
        )
        .contains("long project changed")
    );
    updated.copy_from_slice(&rows[..60]);
    updated[59].document = updated[0].document;
    let err = attempt.reopen(
        LockedSet {
            scope,
            ordered: &updated,
        },
        release(scope, &updated),
        exclusions(),
    );
    assert_eq!(
        display_error(err.result),
        "invalid audit replay: duplicate long document"
    );
    updated[59] = rows[59];
    updated[59].family = updated[0].family;
    let err = attempt.reopen(
        LockedSet {
            scope,
            ordered: &updated,
        },
        release(scope, &updated),
        exclusions(),
    );
    assert_eq!(
        display_error(err.result),
        "invalid audit replay: duplicate long family"
    );
    updated[59] = rows[59];
    updated[59].project = updated[0].project;
    let err = attempt.reopen(
        LockedSet {
            scope,
            ordered: &updated,
        },
        release(scope, &updated),
        exclusions(),
    );
    assert_eq!(
        display_error(err.result),
        "invalid audit replay: duplicate long project"
    );
    for blocks in [
        [
            BTreeSet::from([rows[59].family]),
            BTreeSet::new(),
            BTreeSet::new(),
        ],
        [
            BTreeSet::new(),
            BTreeSet::from([rows[59].project]),
            BTreeSet::new(),
        ],
        [
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::from([rows[59].document]),
        ],
    ] {
        let err = attempt.reopen(
            lock(60),
            release(scope, &rows[..60]),
            Exclusions {
                families: &blocks[0],
                projects: &blocks[1],
                documents: &blocks[2],
            },
        );
        assert_eq!(
            display_error(err.result),
            "invalid audit replay: overlap with an excluded audit input"
        );
    }
    let demand = 60 * size_of::<Hash>();
    for bound in [0, demand - 1, demand, demand + 1] {
        let mut attempt = Attempt::new(
            Allowance {
                temporary: StorageAllowance {
                    bytes: bound as u64,
                    ..OPEN.temporary
                },
                ..OPEN
            },
            &host,
            Duration::MAX,
            &clock,
        );
        let result = attempt.reopen(lock(60), release(scope, &rows[..60]), exclusions());
        if bound < demand {
            expect_limit(result.result, "temporary bytes");
            assert_eq!(result.costs.indexed_rows, 0);
        } else {
            assert_eq!(
                result.result.unwrap().row(59).unwrap(),
                index.row(59).unwrap()
            );
            assert_eq!(result.costs.reserved_bytes, demand);
        }
    }
}

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        let nonce = getrandom::u64().unwrap();
        let path =
            std::env::temp_dir().join(format!("nacre-long-{}-{nonce:016x}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn file(&self, key: ObjectKey) -> PathBuf {
        self.0.join(
            key.id
                .encode_to_vec()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
        )
    }

    fn store(&self, key: ObjectKey, wire: &[u8]) {
        let mut file = File::create(self.file(key)).unwrap();
        file.write_all(wire).unwrap();
        file.sync_all().unwrap();
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

struct Disk<'a> {
    temp: &'a Temp,
    time: &'a Cell<u64>,
    fetched: usize,
}

impl CatalogSource for Disk<'_> {
    fn fetch(&mut self, key: ObjectKey, max_bytes: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        self.fetched += 1;
        self.time.set(self.time.get() + 2);
        let mut file = File::open(self.temp.file(key))
            .map_err(|err| nacre_exam::Error::Storage(err.to_string()))?;
        let mut bytes = vec![0; max_bytes];
        file.read_exact(&mut bytes).map_err(|err| {
            if err.kind() == std::io::ErrorKind::UnexpectedEof {
                nacre_exam::Error::WrongCopy(key)
            } else {
                nacre_exam::Error::Storage(err.to_string())
            }
        })?;
        if file
            .read(&mut [0])
            .map_err(|err| nacre_exam::Error::Storage(err.to_string()))?
            != 0
        {
            return Err(nacre_exam::Error::WrongCopy(key));
        }
        Ok(Some(bytes))
    }
}

impl RowObjects for Disk<'_> {
    fn object_bytes(&self, key: ObjectKey) -> nacre_exam::Result<Option<usize>> {
        match fs::metadata(self.temp.file(key)) {
            Ok(meta) => Ok(Some(meta.len().try_into().unwrap())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(nacre_exam::Error::Storage(error.to_string())),
        }
    }
}

fn document(ids: &[u32], project: Hash) -> Vec<u8> {
    Document {
        sources: SortedSet::new(vec![project]).unwrap(),
        rendered: project,
        tokens: List::new(ids.to_vec()).unwrap(),
    }
    .encode_to_vec()
}

struct Oracle<'a> {
    time: &'a Cell<u64>,
    expected: &'a [u32],
    checkpoint: usize,
    called: usize,
}

impl Endpoint for Oracle<'_> {
    fn id(&self) -> EndpointId {
        EndpointId {
            arm: id(900),
            model: id(901 + self.checkpoint as u32),
            checkpoint: self.checkpoint,
        }
    }

    fn loss(&mut self, job: &Sequence, check_time: &mut dyn FnMut() -> Result<()>) -> Result<u64> {
        self.called += 1;
        assert_eq!(job.ids, self.expected);
        let first = self.expected.len() - 128;
        assert_eq!(job.first as usize, first);
        assert_eq!(job.ids[first], self.expected[first]);
        assert_eq!(job.ids.last(), self.expected.last());
        self.time.set(self.time.get() + 3);
        check_time()?;
        Ok(job.ids[first..]
            .iter()
            .map(|&id| u64::from(id))
            .sum::<u64>()
            - self.checkpoint as u64 * job.first as u64)
    }
}

struct ShortFixture {
    temp: Temp,
    scope: Scope,
    row: IndexedRow,
    ids: Vec<u32>,
    key: ObjectKey,
    wire: Vec<u8>,
}

impl ShortFixture {
    fn new(temp: Temp, position: usize, length: u32, wanted: u32) -> Self {
        let scope = (1..=64)
            .map(|n| Scope {
                seed: id(n),
                ..scope()
            })
            .find(|&s| oracle(s, position as u32, 2) == wanted)
            .unwrap();
        let mut ids = (1..=length + 1)
            .map(|id| id + (position as u32 * 1000))
            .collect::<Vec<_>>();
        let end = (wanted + length) as usize;
        let first = end - TARGETS as usize;
        match position % 3 {
            1 => {
                let needle = 9000;
                ids[wanted as usize] = needle;
                ids[first] = needle;
            }
            2 => {
                ids[first - 4..first + 3].copy_from_slice(&[
                    CALL_OPEN,
                    9001,
                    CALL_CLOSE,
                    OBSERVATION,
                    RESPONSE_OPEN,
                    9002,
                    RESPONSE_CLOSE,
                ]);
                ids[end - 1] = END_OF_TEXT;
            }
            _ => {}
        }
        let project = id(100 + position as u32);
        let wire = document(&ids, project);
        let key = ObjectKey::from_wire(ObjectKind::Document, &wire);
        let member = member(position, scope, length + 1, length, key.id);
        let row = reproduce(scope, position, member, length).unwrap();
        temp.store(key, &wire);
        Self {
            temp,
            scope,
            row,
            ids,
            key,
            wire,
        }
    }

    fn expected(&self, mode: Context) -> &[u32] {
        let start = self.row.window().start as usize;
        let end = start + self.row.window().length as usize;
        let selected = match mode {
            Context::Selected => start,
            Context::Shorter => end - 128 - SHORT_CONTEXT as usize,
        };
        &self.ids[selected..end]
    }
}

fn cold_and_invalid(scoring: Scoring) {
    let host = host(u64::MAX);
    for (position, focus) in [Slice::Document, Slice::Retrieval, Slice::ToolTranscript]
        .into_iter()
        .enumerate()
    {
        for start in [0, 1] {
            let fixture = ShortFixture::new(Temp::new(), position, WIDTH, start);
            let selected = fixture.expected(Context::Selected);
            let shorter = fixture.expected(Context::Shorter);
            assert_eq!(
                selected[WIDTH as usize - 128..],
                shorter[SHORT_CONTEXT as usize..]
            );
            match focus {
                Slice::Retrieval => {
                    assert_eq!(selected[0], selected[WIDTH as usize - 128]);
                    assert!(!shorter[..SHORT_CONTEXT as usize].contains(&selected[0]));
                }
                Slice::ToolTranscript => {
                    assert!(selected.contains(&CALL_OPEN));
                    assert!(!shorter.contains(&CALL_OPEN));
                    assert_eq!(shorter[SHORT_CONTEXT as usize], RESPONSE_OPEN);
                    assert_eq!(shorter.last(), Some(&END_OF_TEXT));
                }
                Slice::Document => {}
            }
            let time = Cell::new(0);
            let clock = || Duration::from_nanos(time.get());
            let replay = |checkpoint| {
                let mut disk = Disk {
                    temp: &fixture.temp,
                    time: &time,
                    fetched: 0,
                };
                let mut attempt = Attempt::new(OPEN, &host, Duration::MAX, &clock);
                let pair = [Context::Selected, Context::Shorter].map(|mode| {
                    let mut scorer = Oracle {
                        time: &time,
                        expected: fixture.expected(mode),
                        checkpoint,
                        called: 0,
                    };
                    let report = attempt.score(fixture.row, mode, &mut disk, &mut scorer, scoring);
                    assert_eq!(scorer.called, 1);
                    report.result.unwrap()
                });
                assert_eq!(disk.fetched, 2);
                pair
            };
            let first = replay(0);
            assert_eq!(first, replay(0));
            let middle = replay(1);
            let later = replay(2);
            let compared = compare(first, later).unwrap();
            assert_eq!(compared.slice, focus);
            assert_eq!(compared.selected_length, WIDTH);
            assert_eq!(compared.before.checkpoint, 0);
            assert_eq!(compared.after.checkpoint, 2);
            assert_eq!(
                compared.selected_loss_change,
                i128::from(2 * (WIDTH - TARGETS))
            );
            assert_eq!(compared.shorter_loss_change, i128::from(2 * SHORT_CONTEXT));
            for (a, b) in [(first, middle), (middle, later)] {
                let adjacent = compare(a, b).unwrap();
                assert_eq!(adjacent.selected_loss_change, i128::from(WIDTH - TARGETS));
                assert_eq!(adjacent.shorter_loss_change, i128::from(SHORT_CONTEXT));
            }
            assert!(compare([first[1], first[0]], later).is_err());
            assert!(compare(later, first).is_err());
        }
    }

    let fixture = ShortFixture::new(Temp::new(), 0, WIDTH, 1);
    let time = Cell::new(0);
    let clock = || Duration::from_nanos(time.get());
    let mut disk = Disk {
        temp: &fixture.temp,
        time: &time,
        fetched: 0,
    };
    let mut scorer = Oracle {
        time: &time,
        expected: fixture.expected(Context::Selected),
        checkpoint: 0,
        called: 0,
    };
    let mut attempt = Attempt::new(OPEN, &host, Duration::MAX, &clock);

    fs::remove_file(fixture.temp.file(fixture.key)).unwrap();
    let missing = attempt.score(
        fixture.row,
        Context::Selected,
        &mut disk,
        &mut scorer,
        scoring,
    );
    assert!(
        matches!(missing.result, Err(Error::Exam(nacre_exam::Error::Missing(key))) if key == fixture.key)
    );
    assert_eq!(missing.costs.cache_bytes, 0);

    let project = id(100);
    let missing_tail_ids = &fixture.ids[..fixture.ids.len() - 1];
    let wire = document(missing_tail_ids, project);
    let missing_tail = ObjectKey::from_wire(ObjectKind::Document, &wire);
    fixture.temp.store(missing_tail, &wire);
    let altered_member = Member {
        document: missing_tail.id,
        ..member(0, fixture.scope, WIDTH + 1, WIDTH, fixture.key.id)
    };
    let row = reproduce(fixture.scope, 0, altered_member, WIDTH).unwrap();
    assert_eq!(row.window().start, 1);
    assert_eq!(row.window().start + row.window().length, WIDTH + 1);
    let report = attempt.score(row, Context::Selected, &mut disk, &mut scorer, scoring);
    assert_eq!(
        display_error(report.result),
        "invalid audit replay: long document length differs from lock"
    );

    let mut wrong = fixture.ids.clone();
    *wrong.last_mut().unwrap() += 1;
    fixture.temp.store(fixture.key, &document(&wrong, project));
    let report = attempt.score(
        fixture.row,
        Context::Selected,
        &mut disk,
        &mut scorer,
        scoring,
    );
    assert!(
        matches!(report.result, Err(Error::Exam(nacre_exam::Error::WrongCopy(key))) if key == fixture.key)
    );
    assert_eq!(report.costs.work, 0);
    assert_eq!(report.costs.cache_bytes, fixture.wire.len());
    assert_eq!(scorer.called, 0);
    fixture.temp.store(fixture.key, &fixture.wire);
    assert!(
        attempt
            .score(
                fixture.row,
                Context::Selected,
                &mut disk,
                &mut scorer,
                scoring
            )
            .result
            .is_ok()
    );
}

fn budgets(scoring: Scoring) -> PathScore {
    let fixture = ShortFixture::new(Temp::new(), 0, WIDTH, 1);
    let larger = ShortFixture::new(Temp::new(), 0, WIDTH + 48, 1);
    let time = Cell::new(0);
    let clock = || Duration::from_nanos(time.get());
    let probe = |fixture: &ShortFixture, count, allowance, bytes, elapsed| {
        time.set(0);
        let account = host(bytes);
        let mut attempt = Attempt::new(allowance, &account, elapsed, &clock);
        let mut disk = Disk {
            temp: &fixture.temp,
            time: &time,
            fetched: 0,
        };
        let mut scorer = Oracle {
            time: &time,
            expected: fixture.expected(Context::Selected),
            checkpoint: 0,
            called: 0,
        };
        let mut report = None;
        for _ in 0..count {
            let next = attempt.score(
                fixture.row,
                Context::Selected,
                &mut disk,
                &mut scorer,
                scoring,
            );
            let failed = next.result.is_err();
            report = Some(next);
            if failed {
                break;
            }
        }
        (report.unwrap(), disk.fetched, scorer.called)
    };
    let (observed, fetched, called) = probe(&fixture, 1, OPEN, u64::MAX, Duration::MAX);
    let scored: PathScore = observed.result.unwrap();
    let raw = fixture.wire.len();
    let memory = (3 * raw).max(scoring.workspace_bytes + size_of::<u32>() * WIDTH as usize);
    let work = scoring.work.prefix(WIDTH as usize).unwrap();
    assert_eq!((fetched, called), (1, 1));
    assert_eq!(observed.costs.cache_bytes, raw);
    assert_eq!(observed.costs.reserved_bytes, memory);
    assert_eq!(observed.costs.work, work);
    assert_eq!(observed.costs.elapsed, Duration::from_nanos(5));
    assert_eq!(observed.costs.indexing, Duration::from_nanos(2));

    for cap in [0, raw - 1, raw, raw + 1] {
        let (report, fetches, calls) = probe(
            &fixture,
            1,
            Allowance {
                row_cache_bytes: cap,
                ..OPEN
            },
            u64::MAX,
            Duration::MAX,
        );
        if cap < raw {
            expect_limit(report.result, "row cache bytes");
            assert_eq!((fetches, calls, report.costs.cache_bytes), (0, 0, 0));
        } else {
            assert_eq!(report.result.unwrap(), scored);
        }
    }
    for cap in [0, memory - 1, memory, memory + 1] {
        let (report, fetches, calls) = probe(
            &fixture,
            1,
            Allowance {
                temporary: StorageAllowance {
                    bytes: cap as u64,
                    ..OPEN.temporary
                },
                ..OPEN
            },
            u64::MAX,
            Duration::MAX,
        );
        let (host_report, host_fetches, host_calls) =
            probe(&fixture, 1, OPEN, cap as u64, Duration::MAX);
        if cap < memory {
            expect_limit(report.result, "temporary bytes");
            expect_limit(host_report.result, "long host capacity");
            assert_eq!((fetches, calls, host_fetches, host_calls), (0, 0, 0, 0));
        } else {
            assert_eq!(report.result.unwrap(), scored);
            assert_eq!(host_report.result.unwrap(), scored);
        }
    }
    for count in [1, 3] {
        let demand = work * count as u128;
        for cap in [0, demand - 1, demand, demand + 1] {
            let (report, fetches, calls) = probe(
                &fixture,
                count,
                Allowance { work: cap, ..OPEN },
                u64::MAX,
                Duration::MAX,
            );
            if cap < demand {
                expect_limit(report.result, "long work");
                let completed = usize::try_from(cap / work).unwrap();
                assert_eq!(
                    (fetches, calls, report.costs.work),
                    (completed, completed, work * completed as u128)
                );
            } else {
                assert_eq!(report.result.unwrap(), scored);
                assert_eq!(report.costs.work, demand);
            }
        }
        let demand = 5 * count as u64;
        for cap in [0, 1, demand - 1, demand, demand + 1] {
            let (report, fetches, calls) =
                probe(&fixture, count, OPEN, u64::MAX, Duration::from_nanos(cap));
            if cap < demand {
                expect_limit(report.result, "long elapsed");
                assert!(report.costs.elapsed > Duration::from_nanos(cap));
                assert_eq!(report.costs.work, work * calls as u128);
                assert!(fetches >= calls);
            } else {
                assert_eq!(report.result.unwrap(), scored);
                assert_eq!(report.costs.elapsed, Duration::from_nanos(demand));
            }
        }
    }
    let (small, _, _) = probe(
        &larger,
        1,
        Allowance { work, ..OPEN },
        u64::MAX,
        Duration::MAX,
    );
    expect_limit(small.result, "long work");
    let (larger, _, _) = probe(&larger, 1, OPEN, u64::MAX, Duration::MAX);
    assert!(larger.result.is_ok());
    assert!(larger.costs.work > work && larger.costs.cache_bytes > raw);
    assert_eq!(admit_work(0, 0, 0).unwrap(), 0);
    assert_eq!(admit_work(0, 1, 1).unwrap(), 1);
    assert_eq!(admit_work(u128::MAX - 1, 1, u128::MAX).unwrap(), u128::MAX);
    expect_limit(admit_work(u128::MAX, 1, u128::MAX), "long work");
    expect_limit(path_bytes(usize::MAX / 3 + 1, 0, 0), "temporary bytes");
    assert_eq!(path_bytes(0, 0, 0).unwrap(), 0);
    assert_eq!(path_bytes(1, 0, 0).unwrap(), 3);
    expect_limit(path_bytes(0, usize::MAX, 1), "long memory");
    println!(
        "short fixture: {work} work, {raw} cache bytes, {memory} reserved bytes, 5 simulated ns total, 2 simulated ns indexing"
    );
    scored
}

#[test]
fn pilot_audit_long_window() {
    let directory =
        std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("pinned tokenizer directory");
    Tokenizer::load(directory).expect("all three pinned tokenizer artifacts");
    let began = Instant::now();
    windows();
    let scoring = Scoring {
        work: WorkCost::new(&Config::nacre_tiny()).unwrap(),
        workspace_bytes: 4096,
    };
    cold_and_invalid(scoring);
    rosters(budgets(scoring));
    println!(
        "inert indexing and replay checks: {:?}; full-context path: not measured",
        began.elapsed()
    );
}
