//! Staged size requests and nested reservations for local memory accounting
//! (12 §6, Capacity planning).
use super::super::*;
use crate::node::capacity::{Category, Fit, Report};
use crate::node::policy1::usage::{Admission, Cancel, MAX_HOLDS, MAX_PHASES, Request, Row, Use};
use std::sync::mpsc;
use std::time::{Duration, Instant};

fn host(memory: Option<u128>) -> CapacityFixture {
    CapacityFixture {
        disk: Some(u128::MAX),
        memory,
    }
}

fn admission() -> Arc<Admission> {
    Arc::new(Admission::default())
}

fn waited<T>(result: Result<T>) -> Report {
    match result {
        Err(Failure::CapacityPending(report)) => *report,
        Err(other) => panic!("expected a capacity wait, got {other:?}"),
        Ok(_) => panic!("expected a capacity wait, got a reservation"),
    }
}

fn refused(result: Result<impl Sized>, reason: &str) {
    match result {
        Err(Failure::StagingCapacity(found)) => assert_eq!(found, reason),
        Err(other) => panic!("expected {reason}, got {other:?}"),
        Ok(_) => panic!("expected {reason}, got success"),
    }
}

fn stopped(result: Result<impl Sized>) {
    assert!(matches!(result, Err(Failure::Pending)));
}

fn ledger(admission: &Admission) -> (u128, u64) {
    (admission.reserved(), admission.live())
}

/// A one-buffer request whose admitted peak is exactly `limit`.
fn exact(row: Row, usage: Use, limit: u128) -> Request {
    let mut probe = Request::staged(row);
    probe.hold(usage, 0, 0..=0).unwrap();
    let scratch = probe.scratch();
    let mut request = Request::staged(row);
    request.hold(usage, limit - scratch, 0..=0).unwrap();
    assert_eq!(request.peak(), Some(limit));
    request
}

/// Deterministic spans: each use lives in one phase, every third use spans
/// all of them. The oracle keeps its own copy of the holds.
fn row_request(row: Row) -> (Request, Vec<(Use, u128, usize, usize)>) {
    let phases = row.phases().len();
    let mut request = Request::staged(row);
    let mut holds = Vec::new();
    for (k, usage) in row.uses().enumerate() {
        let bytes = 100_000 + 37 * k as u128;
        let (first, last) = if k % 3 == 2 {
            (0, phases - 1)
        } else {
            (k % phases, k % phases)
        };
        request.hold(usage, bytes, first..=last).unwrap();
        holds.push((usage, bytes, first, last));
    }
    (request, holds)
}

#[test]
fn admission_cancelled_during_probe_keeps_ledger_empty() {
    struct CancellingSource<'a> {
        cancel: &'a Cancel,
        memory: u128,
        during_disk: bool,
    }

    impl capacity::Source for CancellingSource<'_> {
        fn memory(&self) -> Option<u128> {
            if !self.during_disk {
                self.cancel.cancel();
            }
            Some(self.memory)
        }

        fn disk(&self, _: &Path) -> Option<u128> {
            if self.during_disk {
                self.cancel.cancel();
            }
            Some(u128::MAX)
        }
    }

    for during_disk in [false, true] {
        for memory in [u128::MAX, 0] {
            let dir = Temp::new();
            std::fs::create_dir(&dir.0).unwrap();
            let shared = admission();
            let cancel = Cancel::default();
            let mut request = Request::staged(Row::Rows);
            request.disk().writes(&dir.0, Category::Staging, 1).unwrap();
            stopped(shared.reserve(
                request,
                &CancellingSource {
                    cancel: &cancel,
                    memory,
                    during_disk,
                },
                &cancel,
            ));
            assert_eq!(ledger(&shared), (0, 0));
            assert_eq!(shared.high_water(), 0);
        }
    }
}

#[test]
fn every_memory_table_row_has_staged_uses_and_an_exact_peak() {
    let mut names = BTreeSet::new();
    for &usage in Use::ALL {
        assert!(Row::ALL.contains(&usage.row()));
        assert!(names.insert(usage.name()), "{}", usage.name());
    }
    let counts = Row::ALL.map(|row| row.uses().count());
    assert_eq!(counts, [15, 7, 9, 10, 13]);
    assert_eq!(counts.iter().sum::<usize>(), Use::ALL.len());
    for row in Row::ALL {
        let phases = row.phases().len();
        assert!((2..=MAX_PHASES).contains(&phases), "{}", row.name());
        let (request, holds) = row_request(row);
        let scratch = request.scratch();
        let mut oracle = 0;
        for phase in 0..phases {
            let live = holds
                .iter()
                .filter(|&&(_, _, first, last)| first <= phase && phase <= last)
                .map(|&(_, bytes, _, _)| bytes)
                .sum::<u128>();
            assert_eq!(request.live(phase), Some(live));
            oracle = oracle.max(live);
        }
        let total = holds.iter().map(|&(_, bytes, _, _)| bytes).sum::<u128>();
        // The peak is the largest concurrent sum, never the total.
        assert!(oracle < total, "{}", row.name());
        let peak = oracle.max(capacity::report_workspace()) + scratch;
        assert_eq!(request.peak(), Some(peak), "{}", row.name());
        let report = request.report(&host(Some(u128::MAX)), Some(peak)).unwrap();
        assert_eq!(report.additional_memory, peak);
        assert_eq!(
            report
                .categories
                .values()
                .map(|bytes| bytes.additional_memory)
                .sum::<u128>(),
            peak
        );
        // Limit−1, limit and limit+1 of the one admission sample.
        let shared = admission();
        let short = waited(shared.try_reserve(row_request(row).0, &host(Some(peak - 1))));
        assert_eq!(short.fit(), Fit::Short);
        assert_eq!(short.memory_shortfall, Some(1));
        assert_eq!(ledger(&shared), (0, 0));
        for memory in [peak, peak + 1] {
            let held = shared
                .try_reserve(row_request(row).0, &host(Some(memory)))
                .unwrap();
            assert_eq!((held.limit(), held.row()), (peak, row));
            assert_eq!(ledger(&shared), (peak, 1));
            drop(held);
            assert_eq!(ledger(&shared), (0, 0));
        }
    }
}

static PHASES: [&str; MAX_PHASES + 1] = ["phase"; MAX_PHASES + 1];

#[test]
fn phase_hold_and_range_bounds() {
    for (phases, admitted) in [
        (0, false),
        (1, true),
        (MAX_PHASES - 1, true),
        (MAX_PHASES, true),
    ]
    .into_iter()
    .chain([(MAX_PHASES + 1, false)])
    {
        let request = Request::new(Row::Rows, &PHASES[..phases]);
        if admitted {
            let mut request = request.unwrap();
            assert_eq!(request.phases().len(), phases);
            // Both ends of the inclusive range and one past the last phase.
            request.hold(Use::PagingIndex, 1, 0..=phases - 1).unwrap();
            request
                .hold(Use::PagingIndex, 1, phases - 1..=phases - 1)
                .unwrap();
            refused(
                request.hold(Use::PagingIndex, 1, 0..=phases).map(|_| ()),
                "reservation phase",
            );
        } else {
            refused(request.map(|_| ()), "reservation phases");
        }
    }
    let mut request = Request::staged(Row::History);
    for held in 0..MAX_HOLDS {
        request.hold(Use::HeightRecords, 1, 0..=0).unwrap();
        assert_eq!(request.live(0), Some(held as u128 + 1));
    }
    refused(
        request.hold(Use::HeightRecords, 1, 0..=0).map(|_| ()),
        "reservation holds",
    );
    assert_eq!(request.live(0), Some(MAX_HOLDS as u128));
    // A refused hold leaves the admitted peak unchanged.
    let peak = request.peak().unwrap();
    assert_eq!(peak, capacity::report_workspace() + request.scratch());
    let held = admission().try_reserve(request, &host(Some(peak))).unwrap();
    assert_eq!(held.limit(), peak);
}

#[test]
fn phases_hold_each_buffer_only_through_its_last_use() {
    let mut request = Request::new(Row::Checks, &["parse", "check", "record"]).unwrap();
    request
        .hold(Use::RowParse, 100_000, 0..=1)
        .unwrap()
        .hold(Use::EndpointLoads, 50_000, 1..=2)
        .unwrap()
        .hold(Use::Verdict, 70_000, 2..=2)
        .unwrap();
    assert_eq!(
        [0, 1, 2].map(|phase| request.live(phase).unwrap()),
        [100_000, 150_000, 120_000]
    );
    let peak = 150_000 + request.scratch();
    assert_eq!(request.peak(), Some(peak));
    refused(
        Request::new(Row::Checks, &[]).map(|_| ()),
        "reservation phases",
    );
    let mut bad = Request::staged(Row::Checks);
    refused(
        bad.hold(Use::Verdict, 1, std::ops::RangeInclusive::new(2, 1))
            .map(|_| ()),
        "reservation phase",
    );
    refused(
        bad.hold(Use::Verdict, 1, 0..=4).map(|_| ()),
        "reservation phase",
    );

    let shared = admission();
    let held = shared.try_reserve(request, &host(Some(peak))).unwrap();
    refused(held.debit(Use::RowParse, 1), "reservation phase");
    held.enter(0).unwrap();
    let rows = held.debit(Use::RowParse, 100_000).unwrap();
    refused(held.debit(Use::RowParse, 1), "unreserved local buffer");
    refused(held.debit(Use::EndpointLoads, 1), "unreserved local buffer");
    held.enter(1).unwrap();
    // Exactly the plan, one byte more, and a buffer the request omitted.
    refused(
        held.debit(Use::EndpointLoads, 50_001),
        "unreserved local buffer",
    );
    let loads = held.debit(Use::EndpointLoads, 50_000).unwrap();
    refused(held.debit(Use::Weights, 1), "unreserved local buffer");
    assert_eq!((held.used(), held.high_water()), (150_000, 150_000));
    // The parsed rows are still held past their last use.
    refused(held.enter(2), "buffer held past its last use");
    assert_eq!(held.phase(), Some(1));
    drop(rows);
    held.enter(2).unwrap();
    refused(held.enter(1), "reservation phase");
    refused(held.enter(3), "reservation phase");
    held.enter(2).unwrap();
    let verdict = held.debit(Use::Verdict, 70_000).unwrap();
    assert_eq!(
        (held.used(), held.high_water(), verdict.bytes()),
        (120_000, 150_000, 70_000)
    );
    assert_eq!(verdict.usage(), Use::Verdict);
    // Overlapping operations sum; a later one sees only the remainder.
    let other = exact(Row::History, Use::Readers, 1 << 20);
    let source = host(Some(peak + (1 << 20)));
    let reader = shared.try_reserve(other, &source).unwrap();
    assert_eq!(ledger(&shared), (peak + (1 << 20), 2));
    let third = waited(shared.try_reserve(exact(Row::Jobs, Use::Weights, 1 << 20), &source));
    assert_eq!(third.available_memory, Some(0));
    drop((loads, verdict, held));
    assert_eq!(ledger(&shared), (1 << 20, 1));
    drop(reader);
    assert_eq!(ledger(&shared), (0, 0));
    assert_eq!(shared.high_water(), peak + (1 << 20));
}

#[test]
fn overflow_unknown_and_short_hosts_wait_without_state() {
    let shared = admission();
    let half = u128::MAX / 2 + 1;
    // A product and a concurrent sum beyond u128 cannot fit any host.
    let mut product = Request::staged(Row::Jobs);
    product.each(Use::TransientJob, half, 2, 1..=1).unwrap();
    let mut sum = Request::staged(Row::Jobs);
    sum.hold(Use::Weights, half, 0..=2)
        .unwrap()
        .hold(Use::Activations, half, 1..=1)
        .unwrap();
    for request in [product, sum] {
        assert_eq!(request.peak(), None);
        let report = waited(shared.try_reserve(request, &host(Some(u128::MAX))));
        assert_eq!(report.fit(), Fit::Short);
        assert_eq!(report.memory_shortfall, Some(u128::MAX));
        assert_eq!(ledger(&shared), (0, 0));
    }
    // The same two buffers in sequential phases have a representable peak.
    let mut staged = Request::staged(Row::Jobs);
    staged
        .hold(Use::Weights, half, 0..=0)
        .unwrap()
        .hold(Use::Activations, half, 1..=1)
        .unwrap();
    let peak = half + staged.scratch();
    assert_eq!(staged.peak(), Some(peak));
    drop(shared.try_reserve(staged, &host(Some(u128::MAX))).unwrap());
    // Both sides of the u128 edge of the admitted peak.
    let scratch = exact(Row::Jobs, Use::Weights, 1 << 20).scratch();
    for (bytes, peak) in [
        (u128::MAX - scratch - 1, Some(u128::MAX - 1)),
        (u128::MAX - scratch, Some(u128::MAX)),
        (u128::MAX - scratch + 1, None),
    ] {
        let mut request = Request::staged(Row::Jobs);
        request.hold(Use::Weights, bytes, 0..=0).unwrap();
        assert_eq!(request.peak(), peak);
        let result = shared.try_reserve(request, &host(Some(u128::MAX)));
        if peak.is_some() {
            drop(result.unwrap());
        } else {
            assert_eq!(waited(result).fit(), Fit::Short);
        }
        assert_eq!(ledger(&shared), (0, 0));
    }

    // Unknown memory or disk is a wait, also for a waiting admission.
    let unknown =
        waited(shared.try_reserve(exact(Row::Rows, Use::MerkleFrontier, 1 << 20), &host(None)));
    assert_eq!(unknown.fit(), Fit::Unknown);
    let started = Instant::now();
    let cancel = Cancel::default();
    let unknown = waited(shared.reserve(
        exact(Row::Rows, Use::MerkleFrontier, 1 << 20),
        &host(None),
        &cancel,
    ));
    assert_eq!(unknown.fit(), Fit::Unknown);
    let dir = Temp::new();
    std::fs::create_dir(&dir.0).unwrap();
    let mut writes = exact(Row::Ingress, Use::PagedInput, 1 << 20);
    writes
        .disk()
        .writes(&dir.0, Category::Staging, 1 << 20)
        .unwrap();
    let unknown_disk = CapacityFixture {
        disk: None,
        memory: Some(u128::MAX),
    };
    assert_eq!(
        waited(shared.reserve(writes, &unknown_disk, &cancel)).fit(),
        Fit::Unknown
    );
    // A host too small even when alone does not wait for releases.
    let other = shared
        .try_reserve(
            exact(Row::History, Use::Readers, 1 << 20),
            &host(Some(1 << 21)),
        )
        .unwrap();
    let alone = waited(shared.reserve(
        exact(Row::Jobs, Use::Weights, (1 << 21) + 1),
        &host(Some(1 << 21)),
        &cancel,
    ));
    assert_eq!(alone.fit(), Fit::Short);
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(ledger(&shared), (1 << 20, 1));
    drop(other);
    assert_eq!(ledger(&shared), (0, 0));
}

#[test]
fn contended_operations_wait_cancel_and_retry_identically() {
    let shared = admission();
    const OTHER: u128 = 1 << 22;
    const WANTED: u128 = 1 << 21;
    let source = Arc::new(host(Some(OTHER + WANTED - 1)));
    let reader = shared
        .try_reserve(exact(Row::History, Use::Readers, OTHER), source.as_ref())
        .unwrap();
    let short = waited(shared.try_reserve(
        exact(Row::Checks, Use::ProofBuffers, WANTED),
        source.as_ref(),
    ));
    assert_eq!(
        (short.available_memory, short.memory_shortfall),
        (Some(WANTED - 1), Some(1))
    );
    assert_eq!(ledger(&shared), (OTHER, 1));

    let wait = |cancel: Cancel| {
        let (sent, received) = mpsc::channel();
        let (shared, source) = (shared.clone(), source.clone());
        std::thread::spawn(move || {
            let result = shared.reserve(
                exact(Row::Checks, Use::ProofBuffers, WANTED),
                source.as_ref(),
                &cancel,
            );
            // A waiter reports its admitted peak or whether it stopped.
            let sent_result = match result {
                Ok(held) => Ok(held.limit()),
                Err(failure) => Err(matches!(failure, Failure::Pending)),
            };
            sent.send(sent_result).unwrap();
        });
        received
    };
    // A waiting operation is admitted when the reader releases.
    let admitted = wait(Cancel::default());
    assert!(admitted.recv_timeout(Duration::from_millis(200)).is_err());
    assert_eq!(ledger(&shared), (OTHER, 1));
    drop(reader);
    assert_eq!(
        admitted
            .recv_timeout(Duration::from_secs(10))
            .unwrap()
            .unwrap(),
        WANTED
    );
    assert_eq!(ledger(&shared), (0, 0));
    // The identical request admits the same peak on retry.
    let retried = shared
        .try_reserve(
            exact(Row::Checks, Use::ProofBuffers, WANTED),
            source.as_ref(),
        )
        .unwrap();
    assert_eq!(retried.limit(), WANTED);
    drop(retried);

    // Cancelling a waiting operation leaves no reservation behind.
    let reader = shared
        .try_reserve(exact(Row::History, Use::Readers, OTHER), source.as_ref())
        .unwrap();
    let cancel = Cancel::default();
    let cancelled = wait(cancel.clone());
    assert!(cancelled.recv_timeout(Duration::from_millis(200)).is_err());
    cancel.cancel();
    assert_eq!(
        cancelled.recv_timeout(Duration::from_secs(10)).unwrap(),
        Err(true)
    );
    assert_eq!(ledger(&shared), (OTHER, 1));
    stopped(shared.reserve(
        exact(Row::Checks, Use::ProofBuffers, 1 << 20),
        source.as_ref(),
        &cancel,
    ));
    drop(reader);
    assert_eq!(ledger(&shared), (0, 0));
}

#[test]
fn nested_reservations_debit_the_operation_and_release_at_last_use() {
    let shared = admission();
    let mut request = Request::staged(Row::Jobs);
    request
        .hold(Use::Weights, 1 << 20, 0..=2)
        .unwrap()
        .each(Use::TransientJob, 8_192, 3, 1..=1)
        .unwrap();
    let cancel = Cancel::default();
    let source = host(Some(u128::MAX));
    let job = shared.reserve(request, &source, &cancel).unwrap();
    job.enter(0).unwrap();
    let weights = job.debit(Use::Weights, 1 << 20).unwrap();
    assert_eq!(job.workers(Use::TransientJob, 8_192, 8).unwrap(), 0);
    job.enter(1).unwrap();
    assert_eq!(job.workers(Use::TransientJob, 8_192, 8).unwrap(), 3);
    assert_eq!(job.workers(Use::TransientJob, 0, 8).unwrap(), 8);
    let nested = || {
        let mut request = Request::new(Row::Jobs, &["build", "check"]).unwrap();
        request.hold(Use::Activations, 6_000, 0..=1).unwrap();
        request
    };
    // Three children fit the three planned workers, a fourth does not.
    let child_peak = 6_000 + nested().scratch();
    assert!(3 * 8_192 / 4 < child_peak && child_peak <= 8_192);
    let children = (0..3)
        .map(|_| job.nest(Use::TransientJob, nested()).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(children[0].limit(), child_peak);
    assert_eq!(job.used(), (1 << 20) + 3 * child_peak);
    assert_eq!(job.workers(Use::TransientJob, 8_192, 8).unwrap(), 0);
    refused(
        job.nest(Use::TransientJob, nested()),
        "unreserved local buffer",
    );
    refused(job.nest(Use::Weights, nested()), "unreserved local buffer");
    // A nested reservation has its own phases and plan, no host sample.
    let child = &children[0];
    refused(child.debit(Use::Activations, 1), "reservation phase");
    child.enter(0).unwrap();
    let activations = child.debit(Use::Activations, 6_000).unwrap();
    refused(child.debit(Use::Activations, 1), "unreserved local buffer");
    assert_eq!(ledger(&shared), (job.limit(), 1));
    // The child keeps its bytes until its last debit drops.
    let mut children = children;
    let first = children.remove(0);
    drop(first);
    assert_eq!(job.used(), (1 << 20) + 3 * child_peak);
    drop(activations);
    assert_eq!(job.used(), (1 << 20) + 2 * child_peak);
    drop(children);
    assert_eq!(job.used(), 1 << 20);
    // Cancelling the operation stops nested phases too.
    let child = job.nest(Use::TransientJob, nested()).unwrap();
    cancel.cancel();
    assert!(job.cancelled() && child.cancelled());
    stopped(child.enter(0));
    stopped(job.enter(2));
    stopped(job.debit(Use::Weights, 1));
    stopped(job.allowance());
    drop(child);
    // The ledger amount returns only after the last debit is gone.
    drop(job);
    assert_eq!(ledger(&shared).1, 1);
    drop(weights);
    assert_eq!(ledger(&shared), (0, 0));
}

#[test]
fn nested_helpers_see_the_phase_remainder() {
    let shared = admission();
    let mut request = Request::staged(Row::Checks);
    request
        .hold(Use::ProofBuffers, 10_000, 0..=1)
        .unwrap()
        .hold(Use::Sibling, 30_000, 1..=1)
        .unwrap();
    let held = shared.try_reserve(request, &host(Some(u128::MAX))).unwrap();
    held.enter(0).unwrap();
    let proof = held.debit(Use::ProofBuffers, 4_000).unwrap();
    let inner = host(Some(u128::MAX));
    let source = held.source(&inner);
    assert_eq!(capacity::Source::memory(&source), Some(6_000));
    let allowance = held.allowance().unwrap();
    assert_eq!(allowance.remaining(), Some(6_000));
    allowance.reserve(6_000).unwrap();
    assert!(matches!(
        allowance.reserve(6_001),
        Err(Failure::CapacityPending(_))
    ));
    held.enter(1).unwrap();
    assert_eq!(capacity::Source::memory(&source), Some(36_000));
    let mut nested = capacity::Plan::default();
    nested.category(Category::DisputeInputs).additional_memory = 36_001;
    assert_eq!(nested.report(&source).unwrap().fit(), Fit::Short);
    let mut nested = capacity::Plan::default();
    nested.category(Category::DisputeInputs).additional_memory = 36_000;
    assert_eq!(nested.report(&source).unwrap().fit(), Fit::Fits);
    held.cancel();
    assert_eq!(capacity::Source::memory(&source), None);
    drop((proof, held));
    assert_eq!(ledger(&shared), (0, 0));
}

/// A reader holding the node's headroom makes a dispute wait locally
/// before any charge or verdict; the identical retry then checks it.
#[test]
fn dispute_waits_for_a_concurrent_reader_reservation() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let writer = dir.current_node();
    let (mut writer, input, _) = tiny_genesis::backed_candidate_from(writer, &table);
    let id = writer.stage(input).unwrap();
    writer.follow([]).unwrap();
    let proof = writer.nodes[&id]
        .panel
        .as_ref()
        .unwrap()
        .proof(id, 0)
        .unwrap();
    const HOST: u128 = 1 << 40;
    writer.env.capacity_source = Arc::new(host(Some(HOST)));
    let peak = {
        let probe = writer
            .dispute_reservation(
                id,
                0,
                None,
                SelectPhase::shared(capacity::MemoryAllowance::new(Some(HOST)), proof.len()),
            )
            .unwrap();
        probe.enter(0).unwrap();
        probe.enter(1).unwrap();
        probe.limit()
    };
    assert_eq!(ledger(&writer.usage), (0, 0));
    let peer = [7; 32];
    for remaining in [peak - 1, 0] {
        let reader = writer
            .usage
            .try_reserve(
                exact(Row::History, Use::Readers, HOST - remaining),
                writer.env.capacity_source.as_ref(),
            )
            .unwrap();
        let report = waited(writer.dispute(peer, &proof));
        assert_eq!(report.fit(), Fit::Short);
        assert_eq!(report.available_memory, Some(remaining));
        assert_eq!(report.memory_shortfall, Some(peak - remaining));
        assert!(writer.verdict(id, 0).is_none());
        assert_eq!(
            writer.dispute_usage(peer, id).unwrap(),
            writer.dispute_usage([8; 32], id).unwrap()
        );
        assert_eq!(ledger(&writer.usage), (HOST - remaining, 1));
        drop(reader);
    }
    let reader = writer
        .usage
        .try_reserve(
            exact(Row::History, Use::Readers, HOST - peak),
            writer.env.capacity_source.as_ref(),
        )
        .unwrap();
    assert!(!writer.dispute(peer, &proof).unwrap());
    assert!(!writer.verdict(id, 0).unwrap().upheld);
    assert_eq!(writer.usage.high_water(), HOST);
    assert_eq!(ledger(&writer.usage), (HOST - peak, 1));
    drop(reader);
    assert_eq!(ledger(&writer.usage), (0, 0));
}

#[test]
fn retained_sibling_scores_with_the_reserved_allowance() {
    use std::sync::atomic::AtomicUsize;

    struct MemorySample(AtomicUsize);

    impl capacity::Source for MemorySample {
        fn disk(&self, _: &Path) -> Option<u128> {
            Some(u128::MAX)
        }

        fn memory(&self) -> Option<u128> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Some(HOST)
        }
    }

    const HOST: u128 = 1 << 40;
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let (mut writer, input, _) = tiny_genesis::backed_candidate_from(dir.current_node(), &table);
    let parent = BlockHeader::decode_exact(&input.header).unwrap().parent;
    let (_, proof) = tiny_genesis::item_evidence(&writer, parent, &input);
    let id = writer.retain_sibling(input).unwrap();
    assert!(!writer.nodes.contains_key(&id));

    let memory = capacity::MemoryAllowance::new(Some(HOST));
    let mut select = SelectPhase::shared(memory, proof.len());
    let target = writer.target(&proof, None, &mut select).unwrap();
    let index = target.index;
    let sibling = target.sibling.unwrap();
    let probe = writer
        .dispute_reservation(id, index, Some(&sibling), select)
        .unwrap();
    let peak = probe.limit();
    drop((probe, sibling));

    let sample = Arc::new(MemorySample(AtomicUsize::new(0)));
    writer.env.capacity_source = sample.clone();
    let peer = [7; 32];
    let records = writer.archive.last_record().unwrap();
    let before = writer.dispute_usage(peer, id).unwrap();
    for headroom in [peak - 1, peak] {
        let reader = writer
            .usage
            .try_reserve(
                exact(Row::History, Use::Readers, HOST - headroom),
                &host(Some(HOST)),
            )
            .unwrap();
        let result = writer.dispute(peer, &proof);
        if headroom < peak {
            let report = waited(result);
            assert_eq!(report.memory_shortfall, Some(1));
            assert_eq!(writer.archive.last_record().unwrap(), records);
            assert_eq!(writer.dispute_usage(peer, id).unwrap(), before);
            assert!(writer.verdict(id, index).is_none());
        } else {
            assert!(!result.unwrap());
            assert!(!writer.verdict(id, index).unwrap().upheld);
            assert_eq!(writer.archive.last_record().unwrap(), records + 1);
        }
        assert_eq!(sample.0.swap(0, Ordering::Relaxed), 1);
        assert_eq!(ledger(&writer.usage), (HOST - headroom, 1));
        drop(reader);
    }
    assert_eq!(ledger(&writer.usage), (0, 0));
}
