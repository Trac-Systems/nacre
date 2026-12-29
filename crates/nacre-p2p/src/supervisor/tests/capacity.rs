use super::*;
use std::cell::{Cell, RefCell};

const LARGE_ALLOWANCE: u64 = 8_321_495_168;
const SMALL_SUPPLY: u64 = 1 << 30;

#[test]
fn generation_admits_both_mode_slots_at_the_reader_boundary() {
    let ceiling = 13 * QueueDepths::BYTES_PER_SLOT;
    let required = 4 * (FRAME_MEMORY + METADATA_MEMORY) + 2 * METADATA_MEMORY + 2 * MODE_SLOT_BYTES;
    for delta in [-1, 0, 1] {
        let memory = QueueMemory::new(move || Ok(4 * ceiling));
        let available = required.checked_add_signed(delta).unwrap();
        let held = memory.reserve(ceiling - available).unwrap();
        match memory.generation(held.bytes) {
            Ok((depths, credit)) => {
                assert!(delta >= 0);
                assert_eq!(depths.replies, 1);
                assert_eq!(credit.bytes, required);
            }
            Err(error) => {
                assert!(delta < 0);
                assert_eq!(error.kind(), io::ErrorKind::OutOfMemory);
            }
        }
    }
}

fn mode_announcement(on: bool) -> SidecarMessage {
    SidecarMessage::Log {
        level: LogLevel::Info,
        text: LogText::new(format!(
            "Home router mode: {}",
            if on { "on" } else { "off" }
        ))
        .unwrap(),
    }
}

#[test]
fn startup_mode_keeps_the_early_peer_at_all_admitted_depths() {
    for supply in [
        2 * SMALL_SUPPLY,
        SMALL_SUPPLY,
        4 * 13 * QueueDepths::BYTES_PER_SLOT,
    ] {
        let memory = QueueMemory::new(move || Ok(supply));
        let (depths, mut reader_credit) = memory.generation(0).unwrap();
        let priority = PriorityMemory::new(&memory, depths).unwrap();
        let (sidecar, events) = fixture_with_priority(depths, memory, Some(priority));
        assert!(!sidecar.transport_ready());
        let shared = &sidecar.shared;
        let reader = ReaderState::new(
            depths.replies,
            Some(reader_credit.split_off(MODE_SLOT_BYTES)),
        );
        let mut counter = 0;
        let mut requests = Requests::new(&mut counter, &shared.part_budget);
        let peer = SidecarMessage::PeerEvent {
            peer: [7; 32],
            up: true,
            via_relay: false,
        };
        let mode = mode_announcement(true);
        let before = shared.memory.used.load(Ordering::Acquire);
        for message in [peer.clone(), mode.clone()] {
            assert!(reader.publish(
                Message {
                    request: 0,
                    message
                },
                shared,
                Instant::now
            ));
        }
        assert_eq!(sidecar.dropped_events(), 0);
        let mut desired = BTreeMap::new();
        let mut peers = PeerDomains::default();
        receive_ready_replies(
            &reader,
            &mut desired,
            &events,
            shared,
            &mut requests,
            &mut peers,
            Instant::now,
        )
        .unwrap();
        assert!(sidecar.transport_ready());
        assert_eq!(
            shared.memory.used.load(Ordering::Acquire),
            before + METADATA_MEMORY
        );

        assert_eq!(sidecar.try_receive(), Ok(peer));
        assert_eq!(shared.memory.used.load(Ordering::Acquire), before);
        assert_eq!(sidecar.try_receive(), Ok(mode));
        assert_eq!(
            shared.memory.used.load(Ordering::Acquire),
            before - MODE_SLOT_BYTES
        );
        assert_eq!(sidecar.try_receive(), Err(TryRecvError::Empty));

        // A genuine event overflow increments the counter. Dispatch still
        // rejects a second mode frame even after the first has been consumed.
        for sequence in 0..=depths.replies {
            assert!(reader.publish(stat_log(sequence).frame, shared, Instant::now));
        }
        assert_eq!(sidecar.dropped_events(), 1);
        assert!(!reader.publish(
            Message {
                request: 0,
                message: mode_announcement(false)
            },
            shared,
            Instant::now
        ));
        let error = receive_ready_replies(
            &reader,
            &mut desired,
            &events,
            shared,
            &mut requests,
            &mut peers,
            Instant::now,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            sidecar.dropped_events(),
            1 + (depths.replies - depths.events[0]) as u64
        );
        println!(
            "supply={supply} reader={} events={} startup_drops=0 overflow_drops={} duplicate={:?}",
            depths.replies,
            depths.events[0],
            sidecar.dropped_events(),
            error.kind()
        );
        shared.close_admission();
        assert!(!sidecar.transport_ready());
        shared.open_admission(2, depths);
        assert!(!sidecar.transport_ready());
    }
}

#[test]
fn mode_credits_and_order_survive_relaunch_before_polling() {
    let memory = QueueMemory::new(|| Ok(SMALL_SUPPLY));
    let (depths, mut first) = memory.generation(0).unwrap();
    let (sidecar, events) = fixture(depths, Arc::clone(&memory));
    assert!(events.push(stat_log(1).frame.message));
    events.push_mode(mode_announcement(false), first.split_off(MODE_SLOT_BYTES));
    drop(first);
    sidecar.shared.close_admission();
    let ((), mut next) = start_replacement(&sidecar.shared, || {
        let (depths, credit) = memory.generation(0)?;
        sidecar.shared.events.lock().unwrap().reserve_mode_slot()?;
        Ok(((), depths, credit))
    })
    .unwrap()
    .unwrap();
    events.push_mode(mode_announcement(true), next.split_off(MODE_SLOT_BYTES));
    let proof = SidecarMessage::ServeRequest {
        handle: 10,
        route: ROUTE,
        peer: PEER,
        get: Get { kind: 71, ..GET },
    };
    assert!(events.push(proof.clone()));
    assert_eq!(read_log(sidecar.try_receive().unwrap()), 1);
    assert_eq!(sidecar.try_receive(), Ok(mode_announcement(false)));
    assert_eq!(sidecar.try_receive(), Ok(mode_announcement(true)));
    assert_eq!(sidecar.try_receive(), Ok(proof));
    assert_eq!(sidecar.try_receive(), Err(TryRecvError::Empty));
    assert_eq!(memory.used.load(Ordering::Acquire), next.bytes);
}

fn fixture(depths: QueueDepths, memory: Arc<QueueMemory>) -> (Sidecar, EventFeeds) {
    fixture_with_priority(depths, memory, None)
}

fn fixture_with_priority(
    depths: QueueDepths,
    memory: Arc<QueueMemory>,
    priority: Option<[Arc<PriorityMemory>; 2]>,
) -> (Sidecar, EventFeeds) {
    let domains = vec![Hello {
        kinds: nacre_codec::List::new(vec![5, 6, 7, 71]).unwrap(),
        ..domain()
    }];
    let mut event_slots = Events::new(depths.events);
    event_slots.reserve_mode_slot().unwrap();
    let shared = Arc::new(Shared {
        domains,
        admission: Mutex::new(Admission::new(1, depths)),
        events: Mutex::new(event_slots),
        memory,
        priority,
        ..test_shared()
    });
    let (wake, event_wake) = mpsc::sync_channel(1);
    let events = EventFeeds {
        shared: Arc::clone(&shared),
        wake,
    };
    (
        Sidecar {
            event_wake,
            shared,
            worker: None,
            identity: Identity::test(),
        },
        events,
    )
}

fn fixtures_peers(shared: &Shared, now: Instant) -> PeerDomains {
    let mut peers = PeerDomains::default();
    for number in 1..=16 {
        assert!(peers.accept(
            shared,
            &SidecarMessage::ReceiveControl {
                peer: [number; 32],
                route: ROUTE,
                packet: Control::Hello(shared.domains[0].clone()),
            },
            now
        ));
    }
    peers
}

fn stat_log(sequence: usize) -> ReceivedReply {
    ReceivedReply {
        frame: Message {
            request: 0,
            message: SidecarMessage::Log {
                text: LogText::new(sequence.to_string()).unwrap(),
                level: LogLevel::Info,
            },
        },
        received_at: Instant::now(),
    }
}

fn read_log(message: SidecarMessage) -> usize {
    let SidecarMessage::Log { text, .. } = message else {
        panic!("expected Log")
    };
    text.as_str().parse().unwrap()
}

fn run_dispatch(
    work: Work,
    sidecar: &Sidecar,
    peers: &mut PeerDomains,
    requests: &mut Requests<'_>,
    now: Instant,
    wire: &RefCell<Vec<Message<CoreMessage>>>,
) -> bool {
    requests
        .dispatch_call(&sidecar.shared, 0, work, peers, now, |request, message| {
            wire.borrow_mut().push(Message {
                request,
                message: message.clone(),
            });
            Ok(())
        })
        .unwrap()
}

fn reply(
    frame: Message<SidecarMessage>,
    received_at: Instant,
    shared: &Shared,
    events: &dyn EventSink,
    requests: &mut Requests<'_>,
    peers: &mut PeerDomains,
) {
    dispatch_reply(
        ReceivedReply { frame, received_at },
        &mut BTreeMap::new(),
        events,
        shared,
        requests,
        peers,
    )
    .unwrap();
}

fn fetch(work: Work, index: usize) -> CoreMessage {
    let kind = match work {
        Work::Parts => 6,
        Work::Ancestry => 5,
        Work::Proof => 71,
        Work::Speculative => panic!("a fetch needs a part lane"),
    };
    CoreMessage::Fetch {
        route: ROUTE,
        get: Get {
            kind,
            id: [index as u8; 32],
            ..GET
        },
        peers_hint: PeerHints::new(vec![[(index % 8 + 1) as u8; 32]]).unwrap(),
    }
}

fn send_fetch(sidecar: &Sidecar, work: Work, index: usize) -> io::Result<PendingRequest> {
    submit_fetch(sidecar, work, fetch(work, index))
}

fn submit_fetch(sidecar: &Sidecar, work: Work, message: CoreMessage) -> io::Result<PendingRequest> {
    if work == Work::Ancestry {
        sidecar.fetch_checked_ancestry(message)
    } else {
        sidecar.send(message)
    }
}

fn absent(frame: &Message<CoreMessage>) -> Message<SidecarMessage> {
    let CoreMessage::Fetch {
        route,
        get,
        peers_hint,
    } = &frame.message
    else {
        panic!("expected Fetch")
    };
    Message {
        request: frame.request,
        message: SidecarMessage::FetchResult {
            route: *route,
            peer: peers_hint.as_slice()[0],
            data: Data {
                get: *get,
                total: 0,
                content: None,
            },
        },
    }
}

#[test]
fn measured_call_and_event_boundaries_reach_dispatch() {
    for slots in [21, 29, 92] {
        let boundary = slots * QueueDepths::BYTES_PER_SLOT;
        for delta in [-1, 0, 1] {
            let allowance = boundary.checked_add_signed(delta).unwrap();
            let depths = QueueDepths::from_bytes(allowance).unwrap();
            let expected_depth = if delta < 0 { 1 } else { 2 };
            let (events_to_check, calls_to_check): (&[Work], &[Work]) = match slots {
                21 => (&[Work::Speculative], &[]),
                29 => (&[Work::Parts], &[Work::Speculative, Work::Parts]),
                _ => (
                    &[Work::Ancestry, Work::Proof],
                    &[Work::Ancestry, Work::Proof],
                ),
            };
            for &work in calls_to_check {
                let depth = depths.calls[work as usize];
                assert_eq!(depth, expected_depth);
                for count in [depth - 1, depth, depth + 1] {
                    let memory = QueueMemory::new(move || Ok(4 * allowance));
                    let (sidecar, events) = fixture(depths, Arc::clone(&memory));
                    let now = Instant::now();
                    let mut peers = fixtures_peers(&sidecar.shared, now);
                    let mut counter = 0;
                    let mut requests = Requests::new(&mut counter, &sidecar.shared.part_budget);
                    let wire = RefCell::new(Vec::new());
                    let calls: Vec<_> = (0..count)
                        .filter_map(|index| {
                            let outcome = if work == Work::Speculative {
                                sidecar.send(CoreMessage::Stats)
                            } else {
                                send_fetch(&sidecar, work, index + 1)
                            };
                            match outcome {
                                Ok(call) => Some(call),
                                Err(error) => {
                                    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
                                    None
                                }
                            }
                        })
                        .collect();
                    let expected = count.min(depth);
                    println!(
                        "{allowance} queue bytes, lane {}, {count} calls at depth {depth}: expected {expected} admitted, observed {}",
                        work as usize,
                        calls.len()
                    );
                    assert_eq!(calls.len(), expected);
                    while run_dispatch(work, &sidecar, &mut peers, &mut requests, now, &wire) {}
                    for (index, call) in calls.into_iter().enumerate() {
                        let outgoing = &wire.borrow()[index];
                        let frame = if work == Work::Speculative {
                            stats_reply(outgoing.request).frame
                        } else {
                            assert!(
                                matches!(&outgoing.message, CoreMessage::Fetch { get, .. } if get.id == [(index + 1) as u8; 32])
                            );
                            absent(outgoing)
                        };
                        reply(
                            frame,
                            now,
                            &sidecar.shared,
                            &events,
                            &mut requests,
                            &mut peers,
                        );
                        assert_eq!(call.receive().unwrap().request, outgoing.request);
                    }
                    assert_eq!(memory.used.load(Ordering::Acquire), 0);
                    let cancelled = sidecar.send(CoreMessage::Stats).unwrap();
                    sidecar.shared.close_admission();
                    assert_eq!(
                        cancelled.receive().unwrap_err().kind(),
                        io::ErrorKind::NotConnected
                    );
                    sidecar.shared.open_admission(2, depths);
                    let readmitted = sidecar.send(CoreMessage::Stats).unwrap();
                    sidecar.shared.close_admission();
                    assert_eq!(
                        readmitted.receive().unwrap_err().kind(),
                        io::ErrorKind::NotConnected
                    );
                    assert_eq!(memory.used.load(Ordering::Acquire), 0);
                }
            }
            for &work in events_to_check {
                let depth = depths.events[work as usize];
                assert_eq!(depth, expected_depth);
                for count in [depth - 1, depth, depth + 1] {
                    let memory = QueueMemory::new(move || Ok(4 * allowance));
                    let (sidecar, events) = fixture(depths, Arc::clone(&memory));
                    let now = Instant::now();
                    let mut peers = fixtures_peers(&sidecar.shared, now);
                    let mut counter = 0;
                    let mut requests = Requests::new(&mut counter, &sidecar.shared.part_budget);
                    for index in 1..=count {
                        let event = if work == Work::Speculative {
                            stat_log(index).frame
                        } else {
                            let CoreMessage::Fetch { get, .. } = fetch(work, index) else {
                                unreachable!()
                            };
                            Message {
                                request: 0,
                                message: SidecarMessage::ServeRequest {
                                    handle: index as u64,
                                    route: ROUTE,
                                    peer: [1; 32],
                                    get: Get {
                                        request: index as u64,
                                        ..get
                                    },
                                },
                            }
                        };
                        reply(
                            event,
                            now,
                            &sidecar.shared,
                            &events,
                            &mut requests,
                            &mut peers,
                        );
                    }
                    let received: Vec<_> =
                        std::iter::from_fn(|| sidecar.try_receive().ok()).collect();
                    let expected = count.min(depth);
                    println!(
                        "{allowance} queue bytes, lane {}, {count} events at depth {depth}: expected {expected} delivered, observed {}",
                        work as usize,
                        received.len()
                    );
                    assert_eq!(received.len(), expected);
                    for (index, message) in received.into_iter().enumerate() {
                        let observed = match message {
                            SidecarMessage::ServeRequest { handle, .. } => handle as usize,
                            message => read_log(message),
                        };
                        assert_eq!(observed, index + 1);
                    }
                    assert_eq!(sidecar.dropped_events(), count.saturating_sub(depth) as u64);
                    drop(peers);
                    assert_eq!(memory.used.load(Ordering::Acquire), 0);
                }
            }
        }
    }
}

#[test]
fn measured_dispatch_accepts_fetches_across_peers_and_readmits_after_completion() {
    for allowance in [QueueDepths::DEFAULT.total_bytes(), LARGE_ALLOWANCE] {
        let depths = QueueDepths::from_bytes(allowance).unwrap();
        for work in [Work::Parts, Work::Ancestry, Work::Proof] {
            let limit = depths.dispatch_limit(work);
            let memory = QueueMemory::new(move || Ok(4 * allowance));
            let (sidecar, events) = fixture(depths, Arc::clone(&memory));
            let now = Instant::now();
            let mut peers = fixtures_peers(&sidecar.shared, now);
            let mut counter = 0;
            let mut requests = Requests::new(&mut counter, &sidecar.shared.part_budget);
            let wire = RefCell::new(Vec::new());
            let mut calls = Vec::new();
            for index in 1..=limit + 1 {
                let mut fetch = fetch(work, index);
                if index == 1
                    && let CoreMessage::Fetch { peers_hint, .. } = &mut fetch
                {
                    *peers_hint = PeerHints::new(vec![[2; 32], [3; 32]]).unwrap();
                }
                calls.push(submit_fetch(&sidecar, work, fetch).unwrap());
                let sent = run_dispatch(work, &sidecar, &mut peers, &mut requests, now, &wire);
                if index >= limit - 1 {
                    println!(
                        "{allowance} queue bytes, lane {}, {index} fetch calls, limit {limit}: expected wire dispatch {}, observed {sent}",
                        work as usize,
                        index <= limit
                    );
                }
                assert_eq!(sent, index <= limit);
            }
            if work == Work::Parts {
                for priority in [Work::Proof, Work::Ancestry] {
                    let priority_call = send_fetch(&sidecar, priority, limit + 2).unwrap();
                    assert!(run_dispatch(
                        priority,
                        &sidecar,
                        &mut peers,
                        &mut requests,
                        now,
                        &wire
                    ));
                    reply(
                        absent(&wire.borrow_mut().pop().unwrap()),
                        now,
                        &sidecar.shared,
                        &events,
                        &mut requests,
                        &mut peers,
                    );
                    priority_call.receive().unwrap();
                }
            }
            let balance = memory.used.load(Ordering::Acquire);
            reply(
                absent(&wire.borrow()[0]),
                now,
                &sidecar.shared,
                &events,
                &mut requests,
                &mut peers,
            );
            assert!(matches!(calls[0].try_receive(), Err(TryRecvError::Empty)));
            assert_eq!(memory.used.load(Ordering::Acquire), balance);
            let retry = requests.retries.pop_front().unwrap();
            let retried = RefCell::new(Vec::new());
            requests
                .send(
                    |request, message| {
                        retried.borrow_mut().push(Message {
                            request,
                            message: message.clone(),
                        });
                        Ok(())
                    },
                    retry.message,
                    retry.target,
                    &mut peers,
                    retry.work,
                    (
                        DispatchCapacity {
                            memory: &memory,
                            depths,
                        },
                        now,
                        DispatchCredit::Retained(retry.credit),
                    ),
                )
                .unwrap();
            let retry = retried.into_inner().pop().unwrap();
            assert!(
                matches!(&retry.message, CoreMessage::Fetch { peers_hint, .. } if peers_hint.as_slice() == [[3; 32]])
            );
            assert_ne!(retry.request, wire.borrow()[0].request);
            assert_eq!(memory.used.load(Ordering::Acquire), balance);
            reply(
                absent(&retry),
                now,
                &sidecar.shared,
                &events,
                &mut requests,
                &mut peers,
            );
            assert!(run_dispatch(
                work,
                &sidecar,
                &mut peers,
                &mut requests,
                now,
                &wire
            ));
            for index in 1..=limit {
                reply(
                    absent(&wire.borrow()[index]),
                    now,
                    &sidecar.shared,
                    &events,
                    &mut requests,
                    &mut peers,
                );
            }
            for call in calls {
                assert!(matches!(
                    call.receive().unwrap().message,
                    SidecarMessage::FetchResult { .. }
                ));
            }
            assert!(requests.pending.is_empty());
            assert_eq!(memory.used.load(Ordering::Acquire), 0);
        }
    }
}

#[test]
fn measured_find_limit_refuses_before_write_and_retains_credit_through_retry() {
    for allowance in [QueueDepths::DEFAULT.total_bytes(), LARGE_ALLOWANCE] {
        let depths = QueueDepths::from_bytes(allowance).unwrap();
        let limit = depths.find_limit(Work::Speculative);
        let memory = QueueMemory::new(move || Ok(4 * allowance));
        let (sidecar, events) = fixture(depths, Arc::clone(&memory));
        let now = Instant::now();
        let mut peers = fixtures_peers(&sidecar.shared, now);
        let mut counter = 0;
        let mut requests = Requests::new(&mut counter, &sidecar.shared.part_budget);
        let wire = RefCell::new(Vec::new());
        let make_find = |request: usize| CoreMessage::SendControl {
            route: ROUTE,
            peer: [((request - 1) % 16 + 1) as u8; 32],
            packet: Control::Find(crate::Find {
                request: request as u64,
                kind: 7,
                anchor: [9; 32],
                key: [0; 32],
                index: 0,
            }),
        };
        for index in 1..=limit + 1 {
            let call = sidecar.send(make_find(index)).unwrap();
            assert!(run_dispatch(
                Work::Speculative,
                &sidecar,
                &mut peers,
                &mut requests,
                now,
                &wire
            ));
            let sent = wire.borrow().len() == index;
            if index >= limit - 1 {
                let expected = if index <= limit {
                    "sent"
                } else {
                    "WouldBlock before write"
                };
                let observed = if sent {
                    "sent"
                } else {
                    "WouldBlock before write"
                };
                println!(
                    "{allowance} queue bytes, {index} Find callers, limit {limit}: expected {expected}, observed {observed}"
                );
            }
            if index <= limit {
                assert!(sent);
                let handle = wire.borrow()[index - 1].request;
                reply(
                    ack_reply(handle, AckStatus::Queued).frame,
                    now,
                    &sidecar.shared,
                    &events,
                    &mut requests,
                    &mut peers,
                );
                assert_eq!(call.receive().unwrap().request, handle);
            } else {
                assert!(!sent);
                assert_eq!(
                    call.receive().unwrap_err().kind(),
                    io::ErrorKind::WouldBlock
                );
            }
        }

        let CoreMessage::SendControl {
            peer,
            packet: Control::Find(query),
            ..
        } = make_find(1)
        else {
            unreachable!()
        };
        let found = |peer, item| Message {
            request: 0,
            message: SidecarMessage::ReceiveControl {
                route: ROUTE,
                peer,
                packet: Control::Found { query, item },
            },
        };
        reply(
            found(peer, None),
            now,
            &sidecar.shared,
            &events,
            &mut requests,
            &mut peers,
        );
        let Some(FindNext::Retry(alternate, flight, work)) = peers.next_find(now, |_| true) else {
            panic!("expected Find retry");
        };
        let balance = memory.used.load(Ordering::Acquire);
        requests
            .send(
                |request, message| {
                    wire.borrow_mut().push(Message {
                        request,
                        message: message.clone(),
                    });
                    Ok(())
                },
                flight.message(alternate),
                Target::RetryFind(flight),
                &mut peers,
                work,
                (
                    DispatchCapacity {
                        memory: &memory,
                        depths,
                    },
                    now,
                    DispatchCredit::Fresh,
                ),
            )
            .unwrap();
        assert_eq!(memory.used.load(Ordering::Acquire), balance);
        let handle = wire.borrow().last().unwrap().request;
        reply(
            ack_reply(handle, AckStatus::Queued).frame,
            now,
            &sidecar.shared,
            &events,
            &mut requests,
            &mut peers,
        );
        let item = crate::Inv {
            net: ROUTE.net,
            kind: query.kind,
            length: 10,
            id: [3; 32],
        };
        reply(
            found(alternate, Some(item)),
            now,
            &sidecar.shared,
            &events,
            &mut requests,
            &mut peers,
        );
        assert!(matches!(
            sidecar.try_receive(),
            Ok(SidecarMessage::ReceiveControl { .. })
        ));
        assert_eq!(peers.finds.len(), limit - 1);
        assert!(memory.used.load(Ordering::Acquire) < balance);
        let accepted = sidecar.send(make_find(limit + 1)).unwrap();
        assert!(run_dispatch(
            Work::Speculative,
            &sidecar,
            &mut peers,
            &mut requests,
            now,
            &wire
        ));
        let handle = wire.borrow().last().unwrap().request;
        reply(
            ack_reply(handle, AckStatus::Queued).frame,
            now,
            &sidecar.shared,
            &events,
            &mut requests,
            &mut peers,
        );
        assert_eq!(accepted.receive().unwrap().request, handle);
        drop(peers);
        assert_eq!(memory.used.load(Ordering::Acquire), 0);
    }
}

fn wait_for_backlog(reader: &ReaderState, count: usize) {
    let deadline = Instant::now() + HEALTH_TIMEOUT;
    while reader.backlog.lock().unwrap().replies.len() < count {
        assert!(
            Instant::now() < deadline,
            "reader did not publish {count} replies"
        );
        thread::yield_now();
    }
}

#[cfg(unix)]
fn fixture_wire(bytes: &[u8]) -> UnixStream {
    let (reader, mut writer) = UnixStream::pair().unwrap();
    writer.write_all(bytes).unwrap();
    writer.shutdown(Shutdown::Write).unwrap();
    reader
}

#[cfg(windows)]
fn fixture_wire(bytes: &[u8]) -> &[u8] {
    bytes
}

#[test]
fn measured_reply_backpressure_preserves_wire_order_and_cancels_when_full() {
    let boundary = 16 * QueueDepths::BYTES_PER_SLOT;
    for delta in [-1, 0, 1] {
        let allowance = boundary.checked_add_signed(delta).unwrap();
        let depth = QueueDepths::from_bytes(allowance).unwrap().replies;
        assert_eq!(depth, if delta < 0 { 1 } else { 2 });
        for count in [depth - 1, depth, depth + 1] {
            let shared = test_shared();
            let reader = ReaderState::new(depth, None);
            let mut bytes = Vec::new();
            for id in 1..=count {
                let body = crate::message::encode_sidecar(
                    id as u64,
                    &stats_reply(id as u64).frame.message,
                )
                .unwrap();
                write_frame(&mut bytes, &body).unwrap();
            }
            thread::scope(|scope| {
                let worker = scope.spawn(|| run_reader(fixture_wire(&bytes), &reader, &shared));
                wait_for_backlog(&reader, count);
                let closed_while_full = reader.backlog.lock().unwrap().closed;
                println!(
                    "{allowance} queue bytes, {count} wire replies at depth {depth}: expected all in order, observed {count} queued or held, EOF={closed_while_full}"
                );
                if count > depth {
                    assert!(!closed_while_full);
                    assert!(reader.running.load(Ordering::Acquire));
                }
                for id in 1..=count {
                    assert_eq!(reader.pop().0.frame.request, id as u64);
                }
                worker.join().unwrap();
            });
            assert!(reader.backlog.lock().unwrap().closed);
            assert_eq!(shared.dropped_events.load(Ordering::Relaxed), 0);

            let cancelled = ReaderState::new(depth, None);
            thread::scope(|scope| {
                let worker = scope.spawn(|| run_reader(fixture_wire(&bytes), &cancelled, &shared));
                wait_for_backlog(&cancelled, count);
                cancelled.cancel();
                worker.join().unwrap();
            });
            let closed = cancelled.backlog.lock().unwrap().closed;
            println!(
                "{count} replies at cancellation, {allowance} queue bytes: expected reader exit, observed closed={closed}"
            );
            assert!(closed);
        }
    }
}

#[test]
fn health_checks_include_all_replies_received_before_expiry() {
    let depths = QueueDepths::from_bytes(LARGE_ALLOWANCE).unwrap();
    assert_eq!(depths.replies, 229);
    // Include the actual queue boundary and its held position as well as
    // the three positions where the old fixed drain stopped.
    for position in [
        111,
        112,
        113,
        depths.replies - 1,
        depths.replies,
        depths.replies + 1,
    ] {
        for offset in [-1i64, 0, 1] {
            let memory = QueueMemory::new(|| Ok(4 * LARGE_ALLOWANCE));
            let (sidecar, events) = fixture(depths, memory);
            let reader = ReaderState::new(depths.replies, None);
            let start = Instant::now();
            let expiry = start + HEALTH_TIMEOUT;
            let tick = Duration::from_nanos(offset.unsigned_abs());
            let arrival = if offset < 0 {
                expiry - tick
            } else {
                expiry + tick
            };
            let mut counter = 0;
            let mut requests = Requests::new(&mut counter, &sidecar.shared.part_budget);
            let capacity = DispatchCapacity {
                memory: &sidecar.shared.memory,
                depths,
            };
            let mut peers = PeerDomains::default();
            let mut next = start;
            requests
                .schedule_health(&mut next, start, &mut peers, capacity, |id, message| {
                    assert_eq!(id, 1);
                    assert!(matches!(message, CoreMessage::Stats));
                    Ok(())
                })
                .unwrap();
            for index in 1..position {
                assert!(reader.publish(stat_log(index).frame, &sidecar.shared, || start));
            }
            let result = thread::scope(|scope| {
                let worker = scope
                    .spawn(|| reader.publish(stats_reply(1).frame, &sidecar.shared, || arrival));
                wait_for_backlog(&reader, position);
                let result = receive_ready_replies(
                    &reader,
                    &mut BTreeMap::new(),
                    &events,
                    &sidecar.shared,
                    &mut requests,
                    &mut peers,
                    || expiry.max(arrival),
                );
                worker.join().unwrap();
                result
            });
            let expected = offset < 0;
            let observed = result.is_ok();
            println!(
                "{} reply slots, health at position {position}, {offset:+} ns from expiry: expected keep generation={expected}, observed keep generation={observed}",
                depths.replies
            );
            assert_eq!(observed, expected);
            if let Err(error) = result {
                assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            } else {
                assert!(!requests.health_pending());
            }
        }
    }
}

#[test]
fn restart_resizes_under_a_shared_account_with_resident_work() {
    let supply = Arc::new(AtomicU64::new(4 * LARGE_ALLOWANCE));
    let memory = QueueMemory::new({
        let supply = Arc::clone(&supply);
        move || Ok(supply.load(Ordering::Acquire))
    });
    let (depths, high_reader) = memory.generation(0).unwrap();
    let (first, events) = fixture(depths, Arc::clone(&memory));
    let (other_depths, other_reader) = memory.generation(0).unwrap();
    let (second, _second_events) = fixture(other_depths, Arc::clone(&memory));
    assert!(other_depths.replies < depths.replies);
    let mut counter = 0;
    let now = Instant::now();
    let mut peers = fixtures_peers(&first.shared, now);
    let mut requests = Requests::new(&mut counter, &first.shared.part_budget);
    let fetch = send_fetch(&first, Work::Parts, 1).unwrap();
    assert!(run_dispatch(
        Work::Parts,
        &first,
        &mut peers,
        &mut requests,
        now,
        &RefCell::default()
    ));
    let mut retained = VecDeque::new();
    requests.suspend_fetches(&mut retained);
    assert_eq!(retained.len(), 1);
    let queued = first.send(CoreMessage::Stats).unwrap();
    assert!(events.push(stat_log(1).frame.message));
    supply.store(SMALL_SUPPLY, Ordering::Release);
    assert!(
        matches!(second.send(CoreMessage::Stats), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
    );
    assert!(memory.generation(0).is_err());

    first.shared.close_admission();
    drop(high_reader);
    assert_eq!(
        queued.receive().unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
    assert!(memory.generation(0).is_err());
    second.shared.close_admission();
    drop(other_reader);
    assert_eq!(memory.used.load(Ordering::Acquire), 2 * METADATA_MEMORY);
    let ((), small_reader) = start_replacement(&first.shared, || {
        let (small, credit) = memory.generation(0)?;
        assert_eq!(small.replies, 1);
        assert_eq!(small.calls, [1; 4]);
        assert_eq!(small.events, [1; 4]);
        Ok(((), small, credit))
    })
    .unwrap()
    .unwrap();
    assert!(!events.push(stat_log(2).frame.message));

    let held = memory.used.load(Ordering::Acquire);
    assert_eq!(read_log(first.try_receive().unwrap()), 1);
    assert_eq!(memory.used.load(Ordering::Acquire), held - METADATA_MEMORY);
    drop(small_reader);
    let expired = retained.pop_front().unwrap();
    assert_eq!(memory.used.load(Ordering::Acquire), METADATA_MEMORY);
    assert!(!expired.live_at(expired.deadline));
    assert_eq!(fetch.receive().unwrap_err().kind(), io::ErrorKind::TimedOut);
    drop(expired);
    assert_eq!(memory.used.load(Ordering::Acquire), 0);

    let base = 4 * (16 * QueueDepths::BYTES_PER_SLOT);
    // The reply lane reaches depth two at the exact supply after resident
    // credit. Each new replacement must take a fresh reading.
    assert!(events.push(stat_log(3).frame.message));
    for delta in [-1, 0, 1] {
        let measured = (base + 4 * METADATA_MEMORY)
            .checked_add_signed(delta)
            .unwrap();
        supply.store(measured, Ordering::Release);
        first.shared.close_admission();
        let (observed, reader) = start_replacement(&first.shared, || {
            let (observed, credit) = memory.generation(0)?;
            Ok((observed.replies, observed, credit))
        })
        .unwrap()
        .unwrap();
        let expected = if delta < 0 { 1 } else { 2 };
        println!(
            "{measured} host bytes with {METADATA_MEMORY} resident bytes: expected {expected} reply slots, observed {observed}"
        );
        assert_eq!(observed, expected);
        drop(reader);
    }

    // Exercise the credit cutoff with another owner and a live event.
    let used = memory.used.load(Ordering::Acquire);
    for delta in [-1, 0, 1] {
        let limit = (used + METADATA_MEMORY).checked_add_signed(delta).unwrap();
        supply.store(4 * limit, Ordering::Release);
        second.shared.open_admission(2, other_depths);
        let admission = second.send(CoreMessage::Stats);
        let expected = delta >= 0;
        println!(
            "{limit} account bytes, {used} bytes resident in the other owner: expected call admitted={expected}, observed {}",
            admission.is_ok()
        );
        assert_eq!(admission.is_ok(), expected);
        second.shared.close_admission();
        if let Ok(call) = admission {
            assert_eq!(
                call.receive().unwrap_err().kind(),
                io::ErrorKind::NotConnected
            );
        }
        assert_eq!(memory.used.load(Ordering::Acquire), used);
    }
    assert_eq!(read_log(first.try_receive().unwrap()), 3);
    assert_eq!(memory.used.load(Ordering::Acquire), 0);
}

#[test]
fn lifecycle_uses_exclusive_deadlines_and_launches_the_last_generation_once() {
    let start = Instant::now();
    for offset in [-1i64, 0, 1] {
        let at_offset = |deadline: Instant| {
            let tick = Duration::from_nanos(offset.unsigned_abs());
            if offset < 0 {
                deadline - tick
            } else {
                deadline + tick
            }
        };
        let deadline = start + AUTH_TIMEOUT;
        let now = at_offset(deadline);
        let stop = AtomicBool::new(false);
        let authorized = authorize_ready(deadline, &stop, || now, || Ok(()));
        let written = Cell::new(false);
        let observed = send_ready(authorized, deadline, now, |limit, frame| {
            assert_eq!(limit, deadline);
            assert_eq!(frame, encode_ready(true));
            written.set(true);
            Ok(())
        })
        .is_ok();
        println!(
            "Ready {offset:+} ns from expiry: expected write={}, observed write={}",
            offset < 0,
            written.get()
        );
        assert_eq!(observed, offset < 0);
        assert_eq!(observed, written.get());

        let shared = test_shared();
        let capacity = DispatchCapacity {
            memory: &shared.memory,
            depths: QueueDepths::DEFAULT,
        };
        let mut counter = 0;
        let mut requests = Requests::new(&mut counter, &shared.part_budget);
        let mut peers = PeerDomains::default();
        let mut next = start + HEALTH_INTERVAL;
        let now = at_offset(next);
        requests
            .schedule_health(&mut next, now, &mut peers, capacity, |_, _| Ok(()))
            .unwrap();
        let observed = requests.health_pending();
        println!(
            "health schedule {offset:+} ns from due time: expected Stats sent={}, observed Stats sent={observed}",
            offset >= 0
        );
        assert_eq!(observed, offset >= 0);

        let (sender, receiver) = mpsc::sync_channel(1);
        let parked_until = start + PART_TIMEOUT;
        let parked = RestartFetch {
            message: fetch(Work::Parts, 1),
            target: Target::Caller(sender),
            deadline: parked_until,
            work: Work::Parts,
            credit: None,
        };
        let observed = parked.live_at(at_offset(parked_until));
        println!(
            "parked Fetch {offset:+} ns from expiry: expected retained={}, observed retained={observed}",
            offset < 0
        );
        assert_eq!(observed, offset < 0);
        if !observed {
            assert_eq!(
                receiver.recv().unwrap().unwrap_err().kind(),
                io::ErrorKind::TimedOut
            );
        }

        let deadline = start + INITIAL_BACKOFF;
        let clock = Cell::new(at_offset(deadline));
        let sleeps = Cell::new(0);
        wait_until(
            deadline,
            &stop,
            || clock.get(),
            |elapsed| {
                sleeps.set(sleeps.get() + 1);
                clock.set(clock.get() + elapsed);
            },
        );
        println!(
            "backoff {offset:+} ns from expiry: expected wait={}, observed wait={}",
            offset < 0,
            sleeps.get() != 0
        );
        assert_eq!(sleeps.get() != 0, offset < 0);
        stop.store(true, Ordering::Release);
        wait_until(
            deadline,
            &stop,
            || at_offset(deadline),
            |_| panic!("cancelled backoff slept"),
        );
        assert!(authorize_ready(deadline, &stop, || at_offset(deadline), || Ok(())).is_err());
    }

    let shared = test_shared();
    shared.generation.store(u64::MAX - 2, Ordering::Release);
    let launches = Cell::new(0);
    for attempted in [
        u128::from(u64::MAX) - 1,
        u128::from(u64::MAX),
        u128::from(u64::MAX) + 1,
    ] {
        let result = start_replacement(&shared, || {
            launches.set(launches.get() + 1);
            let (depths, credit) = shared.memory.generation(0)?;
            Ok(((), depths, credit))
        });
        let expected = attempted <= u128::from(u64::MAX);
        let observed = result.is_ok();
        println!(
            "generation {attempted}: expected launch={expected}, observed launch={observed}, total launches={}",
            launches.get()
        );
        assert_eq!(observed, expected);
        if expected {
            result.unwrap().unwrap();
            assert_eq!(
                u128::from(shared.generation.load(Ordering::Acquire)),
                attempted
            );
        } else {
            assert_eq!(launches.get(), 2);
            assert!(shared.stop.load(Ordering::Acquire));
        }
    }
}

#[test]
fn terminal_request_rotates_only_after_correlation() {
    let shared = test_shared();
    let (events, _receive) = mpsc::sync_channel(1);
    let capacity = DispatchCapacity {
        memory: &shared.memory,
        depths: QueueDepths::DEFAULT,
    };
    let mut counter = u64::MAX - 2;
    let mut requests = Requests::new(&mut counter, &shared.part_budget);
    let mut peers = PeerDomains::default();
    let now = Instant::now();
    for id in [u64::MAX - 1, u64::MAX] {
        let (tx, rx) = mpsc::sync_channel(1);
        requests
            .send(
                |observed, _| {
                    println!(
                        "request {id}: expected sent with handle {id}, observed handle {observed}"
                    );
                    assert_eq!(observed, id);
                    Ok(())
                },
                CoreMessage::Stats,
                Target::Caller(tx),
                &mut peers,
                Work::Speculative,
                (capacity, now, DispatchCredit::Fresh),
            )
            .unwrap();
        assert_eq!(requests.rotation_pending().unwrap(), id == u64::MAX);
        reply(
            stats_reply(id).frame,
            now,
            &shared,
            &events,
            &mut requests,
            &mut peers,
        );
        assert_eq!(rx.recv().unwrap().unwrap().request, id);
    }
    let rotate = requests.rotation_pending().is_err();
    println!(
        "request {}: expected generation rotation before write, observed rotation={rotate}",
        u128::from(u64::MAX) + 1
    );
    assert!(rotate);
}

#[cfg(unix)]
#[test]
#[ignore = "requires local IPC, loopback UDP and prepared Bare runtime"]
fn unix_supervisor_final_request_restarts() {
    struct Root(PathBuf);
    impl Drop for Root {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let mut nonce = [0; 8];
    getrandom::fill(&mut nonce).unwrap();
    let root = Root(Path::new("/tmp").join(format!("nacre-supervisor-{}", hex::encode(nonce))));
    let sidecar_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sidecar");
    let bare = std::env::var_os("NACRE_TEST_BARE")
        .map(PathBuf::from)
        .unwrap_or_else(|| sidecar_dir.join("node_modules/bare-runtime-darwin-arm64/bin/bare"));
    let config = SidecarConfig::new(
        bare.clone(),
        sidecar_dir.join("test/supervisor-fixture.js"),
        root.0.clone(),
    );
    let launch =
        Sidecar::spawn_with_counter(config, u64::MAX - 2).map_err(SidecarStartError::into_io_error);
    let sidecar = match launch {
        Ok(sidecar) => sidecar,
        Err(error)
            if error.kind() == io::ErrorKind::PermissionDenied
                && std::env::var_os("NACRE_TEST_ALLOW_BIND_SKIP").as_deref()
                    == Some("1".as_ref()) =>
        {
            assert!(
                matches!(UnixListener::bind(root.0.join("probe.sock")), Err(bind) if bind.kind() == io::ErrorKind::PermissionDenied)
            );
            eprintln!("Skipping rollover fixture after denied Unix socket bind: {error}");
            return;
        }
        Err(error) => panic!("start rollover fixture: {error}"),
    };
    let last = sidecar
        .send(CoreMessage::Stats)
        .unwrap()
        .receive_timeout(AUTH_TIMEOUT)
        .unwrap()
        .unwrap();
    assert_eq!(last.request, u64::MAX);
    assert!(matches!(last.message, SidecarMessage::StatsReply(_)));
    let deadline = Instant::now() + AUTH_TIMEOUT;
    while sidecar.generation() == 1 {
        assert!(Instant::now() < deadline, "request space did not rotate");
        thread::sleep(POLL);
    }
    let fresh = sidecar
        .send(CoreMessage::Stats)
        .unwrap()
        .receive_timeout(AUTH_TIMEOUT)
        .unwrap()
        .unwrap();
    println!(
        "request {} completed before rotation; expected fresh generation with a reset request space, observed generation {}, request {}",
        last.request,
        sidecar.generation(),
        fresh.request
    );
    assert_eq!(sidecar.generation(), 2);
    assert!((1..u64::MAX - 1).contains(&fresh.request));
    assert!(matches!(fresh.message, SidecarMessage::StatsReply(_)));
    sidecar.shutdown().unwrap();

    let (_testnet, bootstrap) = router_mode_testnet(&bare);
    let mut config = SidecarConfig::new(bare, sidecar_dir.join("main.js"), root.0.join("router"));
    config.bootstrap = Some(bootstrap);
    check_router_mode_across_generations(config);
}

#[test]
fn priority_memory_and_dispatch_survive_shared_supply_shrink() {
    let supply = Arc::new(AtomicU64::new(4 * LARGE_ALLOWANCE));
    let memory = QueueMemory::new({
        let supply = Arc::clone(&supply);
        move || Ok(supply.load(Ordering::Acquire))
    });
    let (depths, _reader) = memory.generation(0).unwrap();
    let (first, events) = fixture_with_priority(
        depths,
        Arc::clone(&memory),
        Some(PriorityMemory::new(&memory, depths).unwrap()),
    );
    let (depths, _reader) = memory.generation(0).unwrap();
    let (second, second_events) = fixture_with_priority(
        depths,
        Arc::clone(&memory),
        Some(PriorityMemory::new(&memory, depths).unwrap()),
    );
    let baseline = memory.used.load(Ordering::Acquire);
    supply.store(4 * (baseline + METADATA_MEMORY), Ordering::Release);
    let stats = first.send(CoreMessage::Stats).unwrap();
    assert!(matches!(second.send(CoreMessage::Stats),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock));
    let ancestry = send_fetch(&first, Work::Ancestry, 1).unwrap();
    let proof = send_fetch(&second, Work::Proof, 2).unwrap();
    supply.store(0, Ordering::Release);

    let now = Instant::now();
    for (sidecar, events, calls) in [
        (
            &first,
            &events,
            vec![(Work::Speculative, stats), (Work::Ancestry, ancestry)],
        ),
        (&second, &second_events, vec![(Work::Proof, proof)]),
    ] {
        let mut peers = fixtures_peers(&sidecar.shared, now);
        let mut counter = 0;
        let mut requests = Requests::new(&mut counter, &sidecar.shared.part_budget);
        let wire = RefCell::new(Vec::new());
        for (work, call) in calls {
            assert!(run_dispatch(
                work,
                sidecar,
                &mut peers,
                &mut requests,
                now,
                &wire
            ));
            let sent = wire
                .borrow_mut()
                .pop()
                .expect("admitted command did not reach wire");
            reply(
                if work == Work::Speculative {
                    stats_reply(sent.request).frame
                } else {
                    absent(&sent)
                },
                now,
                &sidecar.shared,
                events,
                &mut requests,
                &mut peers,
            );
            assert_eq!(call.receive().unwrap().request, sent.request);
        }
        let CoreMessage::Fetch { get, .. } = fetch(Work::Proof, 3) else {
            unreachable!()
        };
        reply(
            Message {
                request: 0,
                message: SidecarMessage::ServeRequest {
                    handle: 1,
                    route: ROUTE,
                    peer: [1; 32],
                    get,
                },
            },
            now,
            &sidecar.shared,
            events,
            &mut requests,
            &mut peers,
        );
        assert!(matches!(
            sidecar.try_receive().unwrap(),
            SidecarMessage::ServeRequest { .. }
        ));
    }
    assert_eq!(memory.used.load(Ordering::Acquire), baseline);
    supply.store(4 * LARGE_ALLOWANCE, Ordering::Release);
    first.send(CoreMessage::Stats).unwrap();
}
