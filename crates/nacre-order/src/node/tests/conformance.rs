use super::*;
use crate::node::{
    body::{BodyBounds, PackageStream, PackageSummary},
    items::CheckPlan,
    package::{self, Object},
    scoring::{Endpoint, Job},
};
use nacre_rules::{capacity::WireLimits, trials::RevealCore};
use nacre_scorer::Mode;
use std::io::{self, Write};

pub(super) fn blob<'a>(reader: &mut Reader<'a>) -> &'a [u8] {
    let size = VarU64::decode(reader).unwrap().0;
    reader.take(size as usize).unwrap()
}

#[test]
fn scorer_session_processes_three_generation_turns_in_26_positions() {
    let temp = Temp::new();
    let store = Store::open(&temp.0).unwrap();
    let model = Manifest::genesis(nacre_model::Profile::NacreTiny).unwrap();
    let scorer = nacre_scorer::Scorer::from_store(&store, &model).unwrap();
    let mut session = scorer.session().unwrap();
    let mut history = nacre_text::GUARD_SUFFIX.to_vec();
    let mode = Mode::Seeded([0; 32]);
    for (turn, positions) in [6, 16, 26].into_iter().enumerate() {
        let next = session
            .generate_turn(&history[session.position()..], 4, mode)
            .unwrap();
        assert_eq!(next, scorer.generate(&history, 4, mode).unwrap());
        assert_eq!(session.position(), positions);
        history.extend(next.ids);
        history.extend([154845, 18 + turn as u32, 154846, 154828, 154841, 154842]);
    }
}

#[test]
fn python_generation_rows_bind_and_reproduce_exact_ids() {
    let mut oracle = parity_section(0);
    let draw = Hash::decode(&mut oracle).unwrap();
    let before = Hash::decode(&mut oracle).unwrap();
    let after = Hash::decode(&mut oracle).unwrap();
    let guard = nacre_exam::Guard::decode_exact(blob(&mut oracle)).unwrap();
    let raw = blob(&mut oracle);
    let digest = Hash::decode(&mut oracle).unwrap();
    let altered = blob(&mut oracle);
    let altered_digest = Hash::decode(&mut oracle).unwrap();
    let outside = blob(&mut oracle);
    assert_eq!(oracle.remaining(), 0);

    let item = body::Item::decode_exact(raw).unwrap();
    let alternate = body::Item::decode_exact(altered).unwrap();
    assert_eq!(item.encode_to_vec(), raw);
    assert_eq!(alternate.encode_to_vec(), altered);
    assert_eq!(item.digest_models(draw, before, after), digest);
    assert_eq!(alternate.digest_models(draw, before, after), altered_digest);
    assert_ne!(digest, altered_digest);
    assert_eq!(
        (&item.baseline, &item.child),
        (&alternate.baseline, &alternate.child)
    );
    assert!(body::Item::decode_exact(outside).is_err());

    let temp = Temp::new();
    let store = Store::open(&temp.0).unwrap();
    let model = Manifest::genesis(nacre_model::Profile::NacreTiny).unwrap();
    let ends = [
        Endpoint::load(&store, &model).unwrap(),
        Endpoint::load(&store, &model).unwrap(),
    ];
    let job = Job::Generation(guard, Box::new([Mode::Greedy; 4]));
    for row in [&item, &alternate] {
        job.validate_histories(row, model.config().v, None).unwrap();
    }
    assert!(!item.compare(&job, &ends, None).unwrap());
    assert!(alternate.compare(&job, &ends, None).unwrap());
}

#[test]
fn python_authority_framing_and_checked_parent_activation() {
    let mut oracle = parity_section(1);
    let mut template = BlockHeader::decode_exact(blob(&mut oracle)).unwrap();
    let count = VarU64::decode(&mut oracle).unwrap().0;
    let dir = Temp::new();
    let mut node = dir.current_node();
    for _ in 0..count {
        let expected = u8::decode(&mut oracle).unwrap();
        let wire = blob(&mut oracle);
        let header = blob(&mut oracle);
        if expected == 2 {
            template.body_id = h(HashContext::BlockBody, wire);
            template.package_bytes = wire.len() as u64;
            assert!(matches!(
                node.stage(BlockInput {
                    header: template.encode_to_vec(),
                    body: wire.to_vec(),
                    payloads: BTreeMap::new(),
                }),
                Err(Failure::Encoding(_)) | Err(Failure::Invalid("body count"))
            ));
        } else {
            let id = node
                .stage(BlockInput {
                    header: header.to_vec(),
                    body: wire.to_vec(),
                    payloads: BTreeMap::new(),
                })
                .unwrap();
            assert_eq!(node.nodes[&id].state.registered.len(), expected as usize);
        }
    }
    let wire = blob(&mut oracle);
    template.body_id = h(HashContext::BlockBody, wire);
    template.package_bytes = wire.len() as u64;
    // This transition body is the entire availability package, in one part.
    template.part_root = nacre_codec::merkle_root(&[wire]);
    assert!(matches!(
        node.stage(BlockInput {
            header: mine(template),
            body: wire.to_vec(),
            payloads: BTreeMap::new(),
        }),
        Err(Failure::Invalid("activation schedule"))
    ));
}

#[test]
fn python_initial_training_rule_must_fit_filled_witnesses() {
    let mut oracle = parity_section(1);
    blob(&mut oracle);
    let cases = VarU64::decode(&mut oracle).unwrap().0;
    for _ in 0..cases {
        u8::decode(&mut oracle).unwrap();
        blob(&mut oracle);
        blob(&mut oracle);
    }
    blob(&mut oracle);
    let wires = [blob(&mut oracle), blob(&mut oracle)];
    assert_eq!(oracle.remaining(), 0);

    let dir = Temp::new();
    let node = dir.current_node();
    let order = node.prefix(parent_id(&node)).unwrap();
    let (trial, start) = order.opening().unwrap();
    let table = ParameterTable::private_tiny();
    for (table, eligible) in [
        (table.clone(), true),
        (
            table.with_values(&[(6, "AuthorityBytes", 8192)]).unwrap(),
            false,
        ),
    ] {
        let rules = Rules::new(&table).unwrap();
        let policy = rules.terms.authority_policy();
        for wire in wires {
            let mut reader = Reader::new(wire);
            let registration =
                body::Registration::read(&mut reader, &rules, &BTreeMap::from([(1, start)]))
                    .unwrap();
            assert_eq!(reader.remaining(), 0);
            assert_eq!(
                registration.sponsor.unwrap_or(registration.authority).len(),
                7358
            );
            let decode =
                |raw| nacre_ledger::AuthorityContent::from_content(raw, policy.caps).unwrap();
            let author = decode(registration.authority);
            let sponsor = registration.sponsor.map(decode);
            assert_eq!(
                sponsor
                    .as_ref()
                    .unwrap_or(&author)
                    .initial
                    .as_ref()
                    .unwrap()
                    .maximum_master_authority_len()
                    .unwrap(),
                10_731
            );
            let verify = |policy| {
                nacre_ledger::verify_commitment(
                    node.tip().ledger.ledger(),
                    attempt(net(), trial),
                    registration.core,
                    &author,
                    sponsor.as_ref(),
                    policy,
                )
            };
            assert_eq!(verify(policy).is_ok(), eligible);
            if eligible {
                let mut policy = policy;
                policy.commit_bytes = wire.len() + 10_731 - 7358;
                assert!(verify(policy).is_ok());
                policy.commit_bytes -= 1;
                assert!(verify(policy).is_err());
            }
        }
    }
}

struct PackageOracle<'a> {
    header: BlockHeader,
    id: Hash,
    positions: Vec<u64>,
    short_body: &'a [u8],
    bad_count: BlockHeader,
    bad_length: BlockHeader,
    reveals: Vec<&'a [u8]>,
    length: u64,
    root: Hash,
    exam_frames: [&'a [u8]; 2],
}

fn package_oracle() -> PackageOracle<'static> {
    let mut oracle = parity_section(2);
    let header = BlockHeader::decode_exact(blob(&mut oracle)).unwrap();
    let id = Hash::decode(&mut oracle).unwrap();
    let positions = nacre_codec::List::<u64, 1544>::decode(&mut oracle)
        .unwrap()
        .into_inner();
    let short_body = blob(&mut oracle);
    let bad_count = BlockHeader::decode_exact(blob(&mut oracle)).unwrap();
    let bad_length = BlockHeader::decode_exact(blob(&mut oracle)).unwrap();
    let count = VarU64::decode(&mut oracle).unwrap().0;
    let reveals = (0..count).map(|_| blob(&mut oracle)).collect();
    let length = u64::decode(&mut oracle).unwrap();
    let root = Hash::decode(&mut oracle).unwrap();
    let exam_frames = [blob(&mut oracle), blob(&mut oracle)];
    assert_eq!(oracle.remaining(), 0);
    PackageOracle {
        header,
        id,
        positions,
        short_body,
        bad_count,
        bad_length,
        reveals,
        length,
        root,
        exam_frames,
    }
}

#[test]
fn python_authenticated_counts_and_landing_limit_precede_rows() {
    let oracle = package_oracle();
    let rules = Rules::new(&ParameterTable::private_tiny()).unwrap();
    let capacity = rules.order.capacity();
    let live = capacity.wire_limits(
        Exponents {
            score: 1,
            ..Exponents::default()
        },
        [0, 0],
    );
    let landing = capacity.wire_limits(Exponents::default(), [0, 0]);
    assert_eq!((landing.body, live.body), (65 << 20, 66 << 20));
    let bounds = || BodyBounds {
        live,
        landing: Some(landing),
        max_edits: 1,
        migration: false,
    };
    let starts = BTreeMap::new();
    let decode = |raw, header| Body::read_with_bounds(raw, header, &rules, &starts, bounds());
    assert!(matches!(
        decode(oracle.short_body, &oracle.bad_count),
        Err(Failure::Invalid("item count"))
    ));
    assert!(matches!(
        decode(oracle.short_body, &oracle.bad_length),
        Err(Failure::Invalid("package length"))
    ));
    let mut wire = vec![6, 0, 0, 0, 0, 1];
    wire.resize(landing.body as usize + 1, 0);
    let mut header = oracle.header;
    header.body_id = h(HashContext::BlockBody, &wire);
    header.package_bytes = wire.len() as u64;
    assert!(matches!(
        decode(&wire, &header),
        Err(Failure::Invalid("landing body bytes"))
    ));
}

#[test]
fn fifth_exam_open_is_rejected_at_its_tag() {
    let oracle = package_oracle();
    let mut header = oracle.header;
    let rules = Rules::new(&ParameterTable::private_tiny()).unwrap();
    let [both_caps, excess] = oracle.exam_frames;
    let read = |raw: &[u8], header: &mut BlockHeader, count| {
        header.tx_count = count;
        header.item_count = 0;
        header.body_id = h(HashContext::BlockBody, raw);
        header.package_bytes = raw.len() as u64;
        Body::read_with_bounds(
            raw,
            header,
            &rules,
            &BTreeMap::new(),
            BodyBounds {
                live: rules.order.capacity().wire_limits(Exponents::default(), []),
                landing: None,
                max_edits: 0,
                migration: false,
            },
        )
        .map(|body| body.txs.len())
    };
    assert_eq!(read(both_caps, &mut header, 8).unwrap(), 8);
    assert!(matches!(
        read(excess, &mut header, 9),
        Err(Failure::Encoding(nacre_codec::Error::InvalidValue(
            "exam attempts"
        )))
    ));
}

#[test]
fn python_package_root_follows_payload_occurrences() {
    let oracle = package_oracle();
    let rules = Rules::new(&ParameterTable::private_tiny()).unwrap();
    let limits = WireLimits {
        body: 1024,
        payload: 3 << 20,
        block: 4 << 20,
    };
    let mut input = BlockInput {
        header: Vec::new(),
        body: b"test body".to_vec(),
        payloads: BTreeMap::new(),
    };
    for raw in package_payloads() {
        input
            .payloads
            .insert(h(HashContext::EditPayload, &raw), raw);
    }
    let edits = oracle
        .reveals
        .iter()
        .map(|wire| {
            let mut reader = Reader::new(wire);
            let opening = RevealCore::decode(&mut reader).unwrap();
            body::Accepted {
                core: &wire[..wire.len() - reader.remaining()],
                opening,
                authority: &[],
                quality: 0,
                credit: 0,
                gain: 0,
                after: [0; 32],
            }
        })
        .collect();
    let mut body = Body {
        registrations: vec![],
        txs: vec![],
        transition: None,
        items: vec![],
        item_wire_len: 0,
        coverage: None,
        improvement: Some(body::Improvement {
            trial: crate::TrialProof {
                anchor: [0; 32],
                start: 1,
                trial: 0,
                draw_height: 0,
                draw_block: [0; 32],
                seed: [0; 32],
                delay: crate::DelayProof::new(
                    vec![[0; 32]; rules.order.get("Segments") as usize],
                    &rules.order,
                )
                .unwrap(),
            },
            view: [0; 32],
            draw: [0; 32],
            root: [0; 32],
            edits,
            wire_len: 0,
            repair: false,
        }),
    };
    let mut header = oracle.header;
    header.package_bytes = oracle.length;
    header.part_root = oracle.root;
    assert_eq!(
        body.check_package(&input, &header, limits).unwrap(),
        oracle.length.div_ceil(1 << 20)
    );
    let first = body.improvement.as_ref().unwrap().edits[0].opening.payload;
    let exact = input
        .payloads
        .insert(first, vec![7; limits.payload as usize + 1])
        .unwrap();
    assert!(matches!(
        body.check_package(&input, &header, limits),
        Err(Failure::Pending)
    ));
    input.payloads.insert(first, exact);
    body.improvement.as_mut().unwrap().edits[0].opening.length -= 1;
    header.package_bytes -= 1;
    assert!(matches!(
        body.check_package(&input, &header, limits),
        Err(Failure::Invalid("signed payload length"))
    ));
    body.improvement.as_mut().unwrap().edits[0].opening.length += 1;
    header.package_bytes += 1;
    body.improvement.as_mut().unwrap().edits.swap(0, 1);
    assert!(matches!(
        body.check_package(&input, &header, limits),
        Err(Failure::Invalid("package parts root"))
    ));
}

const PART: usize = 1_048_576;
const ROWLESS_BODY: [u8; 7] = [6, 0, 0, 0, 0, 0, 0];
const PACKAGE_LIMITS: WireLimits = WireLimits {
    body: 1024,
    payload: 3 << 20,
    block: 4 << 20,
};

fn package_payloads() -> [Vec<u8>; 2] {
    [vec![31; PART - 13], vec![12; 29]]
}

#[derive(Default)]
struct PackageSink {
    bytes: Vec<u8>,
    writes: Vec<usize>,
    fail_write_at: Option<usize>,
    fail_flush: bool,
    flushed: bool,
}

impl Write for PackageSink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.fail_write_at == Some(self.writes.len()) {
            return Err(io::Error::other("staging write"));
        }
        self.bytes.extend_from_slice(bytes);
        self.writes.push(bytes.len());
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.fail_flush {
            return Err(io::Error::other("staging flush"));
        }
        self.flushed = true;
        Ok(())
    }
}

fn package_opening(wire: &[u8]) -> RevealCore {
    RevealCore::decode(&mut Reader::new(wire)).unwrap()
}

fn opening_for(template: RevealCore, raw: &[u8]) -> RevealCore {
    RevealCore {
        payload: h(HashContext::EditPayload, raw),
        length: raw.len() as u64,
        ..template
    }
}

// Reuse the improvement prefix and authority framing from the v6 parity
// fixture. The result exercises package framing without evaluating a draw.
fn framed_package(openings: &[RevealCore]) -> (BlockHeader, Vec<u8>) {
    let oracle = package_oracle();
    let mut prefix = Reader::new(oracle.short_body);
    assert_eq!(prefix.take(6).unwrap(), [6, 0, 0, 0, 0, 1]);
    prefix.take(32 + 3 * 8 + 4 * 32).unwrap();
    crate::DelayProof::decode(&mut prefix).unwrap();
    Hash::decode(&mut prefix).unwrap();
    let mut body = oracle.short_body[..oracle.short_body.len() - prefix.remaining()].to_vec();
    assert_eq!(VarU64::decode(&mut prefix).unwrap().0, 1);
    RevealCore::decode(&mut prefix).unwrap();
    let tail = prefix.remaining_bytes();
    let auth_len = VarU64::decode(&mut prefix).unwrap().0 as usize;
    prefix.take(auth_len + 3 * 8 + 32).unwrap();
    let accepted_tail = &tail[..tail.len() - prefix.remaining()];
    VarU64(openings.len() as u64).encode(&mut body);
    for opening in openings {
        body.extend(opening.wire());
        body.extend_from_slice(accepted_tail);
    }

    let mut header = oracle.header;
    header.item_count = openings.len() as u64 * crate::wire::ROWS_PER_COMPARISON;
    VarU64(header.item_count).encode(&mut body);
    for comparison in 1..=openings.len() as u64 {
        for position in 0..nacre_exam::DRAW_ROWS as u16 {
            let score = || body::Score {
                value: 0,
                checks: nacre_codec::List::new(vec![]).unwrap(),
            };
            body::Item {
                comparison,
                position,
                kind: 0,
                ordinal: 0,
                baseline: score(),
                child: score(),
                histories: None,
            }
            .encode(&mut body);
        }
    }
    header.body_id = h(HashContext::BlockBody, &body);
    header.package_bytes = body.len() as u64 + openings.iter().map(|edit| edit.length).sum::<u64>();
    (header, body)
}

fn resume_payload_file(dir: &Path, id: Hash, raw: &[u8]) -> PathBuf {
    use nacre_p2p::{
        Data, Part, Route, SidecarMessage, StagedDownload, StagingQuota, transfer::PART_BYTES,
    };
    use std::fs;

    archive::private_dir(dir).unwrap();
    assert_eq!(PART_BYTES, PART);
    assert_eq!(raw.len(), 2 * PART + 17);
    let total = raw.len() as u64;
    let quota = Arc::new(StagingQuota::new(dir.to_path_buf(), total).unwrap());
    let route = Route {
        net: nacre_p2p::Net {
            network: 4,
            fork: 0,
        },
        genesis: [9; 32],
    };
    let first_peer = [3; 32];
    let next_peer = [8; 32];
    let mut staged = StagedDownload::new(
        Arc::clone(&quota),
        route,
        first_peer,
        20,
        id,
        Some(total),
        total,
    )
    .unwrap();
    let reply = |get, peer, bytes: &[u8]| SidecarMessage::FetchResult {
        route,
        peer,
        data: Data {
            get,
            total,
            content: Some(Part::new(bytes.to_vec()).unwrap()),
        },
    };
    let verify = |offset: u64, size, bytes: &[u8]| {
        let start = offset as usize;
        Ok(size == total && raw.get(start..start + bytes.len()) == Some(bytes))
    };
    let first = staged.get(11, 0).unwrap();
    let hole = staged.get(12, PART as u64).unwrap();
    let tail = staged.get(13, (2 * PART) as u64).unwrap();
    assert_eq!(tail.length, 17);
    let mut extra = raw[2 * PART..].to_vec();
    extra.push(0);
    assert!(
        staged
            .accept(tail, reply(tail, first_peer, &extra), verify)
            .is_err()
    );
    staged
        .accept(tail, reply(tail, first_peer, &raw[2 * PART..]), verify)
        .unwrap();
    assert_eq!(staged.missing(), Some(0));
    staged
        .accept(first, reply(first, first_peer, &raw[..PART]), verify)
        .unwrap();
    assert_eq!(staged.missing(), Some(PART as u64));

    let wrong = vec![0; PART];
    staged
        .accept(hole, reply(hole, first_peer, &wrong), verify)
        .unwrap();
    assert_eq!(staged.missing(), None);
    assert!(
        staged
            .accept(hole, reply(hole, first_peer, &raw[PART..2 * PART]), verify)
            .is_err()
    );
    staged.restart_from(next_peer).unwrap();
    assert_eq!(staged.missing(), Some(PART as u64));
    let retry = staged.get(21, PART as u64).unwrap();
    assert!(
        staged
            .accept(
                retry,
                reply(retry, first_peer, &raw[PART..2 * PART]),
                verify
            )
            .is_err()
    );
    staged
        .accept(retry, reply(retry, next_peer, &raw[PART..2 * PART]), verify)
        .unwrap();
    assert_eq!(staged.missing(), None);

    let installed = dir.join("payload");
    staged
        .install(&installed, |input| {
            let (digest, length) = nacre_codec::h_reader(HashContext::EditPayload, input)?;
            assert_eq!(length, total);
            Ok(digest)
        })
        .unwrap();
    assert_eq!(quota.reserved(), 0);
    assert_eq!(fs::metadata(&installed).unwrap().len(), total);
    installed
}

#[test]
fn pilot_package_reader_resume() {
    use std::{cell::Cell, fs};

    pilot_package_writer_matches_python_occurrences();

    let rules = Rules::new(&ParameterTable::private_tiny()).unwrap();
    let starts = BTreeMap::new();
    let limits = rules.order.capacity().wire_limits(Exponents::default(), []);
    let bounds = || BodyBounds {
        live: limits,
        landing: Some(limits),
        max_edits: 65,
        migration: false,
    };
    let large: Vec<_> = (0..2 * PART + 17)
        .map(|offset| (offset / PART + 1) as u8)
        .collect();
    let small = b"second object";
    let template = package_opening(package_oracle().reveals[0]);
    let first = opening_for(template, &large);
    let second = opening_for(template, small);
    let openings = [first, second, first];
    let (mut header, body) = framed_package(&openings);
    header.part_root = nacre_codec::merkle_root_iter(
        [&body[..], &large, &small[..], &large]
            .concat()
            .chunks(PART),
    );
    let dir = Temp::new();
    let file = resume_payload_file(&dir.0, first.payload, &large);
    let distinct = (0..=64u8)
        .map(|byte| {
            let raw = [byte];
            (h(HashContext::EditPayload, &raw), raw)
        })
        .collect::<BTreeMap<_, _>>();
    let payload_reads = Cell::new(0);
    let read = |requested, wire: &[u8], body: &[u8], bounds| {
        package::read(requested, &rules, &starts, bounds, |object| {
            let input: Box<dyn io::Read> = match object {
                Object::Header(id) if id == requested => Box::new(wire),
                Object::Body(id)
                    if id == header.body_id || id == h(HashContext::BlockBody, body) =>
                {
                    Box::new(body)
                }
                Object::Payload(id) if id == first.payload => {
                    payload_reads.set(payload_reads.get() + 1);
                    Box::new(fs::File::open(&file)?)
                }
                Object::Payload(id) if id == second.payload => {
                    payload_reads.set(payload_reads.get() + 1);
                    Box::new(small.as_slice())
                }
                Object::Payload(id) if distinct.contains_key(&id) => {
                    payload_reads.set(payload_reads.get() + 1);
                    Box::new(distinct[&id].as_slice())
                }
                _ => panic!("unexpected object {object:?}"),
            };
            Ok(input)
        })
    };
    let wire = header.encode_to_vec();
    let input = read(header.id(), &wire, &body, bounds()).unwrap();
    assert_eq!(input.header, wire);
    assert_eq!(input.body, body);
    assert_eq!(
        input.payloads,
        BTreeMap::from([
            (first.payload, large.clone()),
            (second.payload, small.to_vec())
        ])
    );
    assert_eq!(payload_reads.replace(0), 2);

    let mut bad_root = header.clone();
    bad_root.part_root[0] ^= 1;
    assert!(matches!(
        read(bad_root.id(), &bad_root.encode_to_vec(), &body, bounds()),
        Err(Failure::Invalid("package parts root"))
    ));
    assert_eq!(payload_reads.replace(0), 2);

    for length in [first.length - 1, first.length + 1] {
        for index in [0, 2] {
            let mut wrong = openings;
            wrong[index].length = length;
            let (claim, framed) = framed_package(&wrong);
            assert!(matches!(
                read(claim.id(), &claim.encode_to_vec(), &framed, bounds()),
                Err(Failure::Invalid("signed payload length"))
            ));
        }
    }
    payload_reads.set(0);

    assert!(matches!(
        read([0; 32], &wire, &body, bounds()),
        Err(Failure::Pending)
    ));
    assert!(matches!(
        read(header.id(), &wire[..wire.len() - 1], &body, bounds()),
        Err(Failure::Pending)
    ));
    assert!(matches!(
        read(header.id(), &wire, &body[..body.len() - 1], bounds()),
        Err(Failure::Pending)
    ));
    let mut extra = body.clone();
    extra.push(0);
    assert!(matches!(
        read(header.id(), &wire, &extra, bounds()),
        Err(Failure::Pending)
    ));
    let mut malformed = header.clone();
    malformed.body_id = h(HashContext::BlockBody, &extra);
    malformed.package_bytes += 1;
    assert!(matches!(
        read(malformed.id(), &malformed.encode_to_vec(), &extra, bounds()),
        Err(Failure::Invalid("body trailing bytes"))
    ));
    let mut header_extra = BlockHeader {
        bond: 0,
        score_auth: None,
        ..header.clone()
    }
    .encode_to_vec();
    header_extra.push(0);
    let id = h(HashContext::BlockHeader, &header_extra);
    assert!(matches!(
        read(id, &header_extra, &body, bounds()),
        Err(Failure::Encoding(nacre_codec::Error::TrailingBytes(1)))
    ));

    assert!(matches!(
        read(
            header.id(),
            &wire,
            &body,
            BodyBounds {
                live: WireLimits {
                    body: body.len() as u128 - 1,
                    ..limits
                },
                ..bounds()
            }
        ),
        Err(Failure::Pending)
    ));
    assert!(matches!(
        read(
            header.id(),
            &wire,
            &body,
            BodyBounds {
                landing: Some(WireLimits {
                    body: body.len() as u128 - 1,
                    ..limits
                }),
                ..bounds()
            }
        ),
        Err(Failure::Invalid("landing body bytes"))
    ));
    let detached = u128::from(first.length) * 2 + u128::from(second.length);
    assert!(matches!(
        read(
            header.id(),
            &wire,
            &body,
            BodyBounds {
                landing: Some(WireLimits {
                    payload: detached - 1,
                    ..limits
                }),
                ..bounds()
            }
        ),
        Err(Failure::Invalid("landing package bytes"))
    ));
    assert!(matches!(
        read(
            header.id(),
            &wire,
            &body,
            BodyBounds {
                live: WireLimits {
                    block: u128::from(header.package_bytes) + wire.len() as u128 - 1,
                    ..limits
                },
                ..bounds()
            }
        ),
        Err(Failure::Invalid("block bytes"))
    ));
    assert_eq!(payload_reads.replace(0), 0);
    let many: Vec<_> = distinct
        .values()
        .map(|raw| opening_for(template, raw))
        .collect();
    let (claim, framed) = framed_package(&many);
    assert!(matches!(
        read(claim.id(), &claim.encode_to_vec(), &framed, bounds()),
        Err(Failure::StagingCapacity("distinct payload count"))
    ));
    assert_eq!(payload_reads.replace(0), 65);
    let (claim, framed) = framed_package(&[RevealCore {
        length: archive::BLOCK_BYTES,
        ..first
    }]);
    let wide = WireLimits {
        body: limits.body,
        payload: 9 << 30,
        block: 10 << 30,
    };
    assert!(matches!(
        read(
            claim.id(),
            &claim.encode_to_vec(),
            &framed,
            BodyBounds {
                live: wide,
                landing: Some(wide),
                ..bounds()
            }
        ),
        Err(Failure::Invalid("signed payload length"))
    ));
    assert_eq!(payload_reads.replace(0), 1);

    // Reopen for every trial. A correct prefix followed by an extra byte
    // yields a wrong owner copy, as do an incomplete or missing payload.
    let mut extra = large.clone();
    extra.push(0);
    fs::remove_file(&file).unwrap();
    fs::write(&file, extra).unwrap();
    assert!(matches!(
        read(header.id(), &wire, &body, bounds()),
        Err(Failure::Pending)
    ));
    fs::remove_file(&file).unwrap();
    fs::write(&file, &large[..large.len() - 1]).unwrap();
    assert!(matches!(
        read(header.id(), &wire, &body, bounds()),
        Err(Failure::Pending)
    ));
    fs::remove_file(&file).unwrap();
    assert!(matches!(
        read(header.id(), &wire, &body, bounds()),
        Err(Failure::Pending)
    ));

    replay_from_reopened_package();
}

fn replay_from_reopened_package() {
    use nacre_p2p::{Data, Part, Route, SidecarMessage, StagedDownload, StagingQuota};
    use std::fs;

    let direct_dir = Temp::new();
    let reader_dir = Temp::new();
    let mut direct = direct_dir.current_node();
    let mut reader = reader_dir.current_node();
    let parent = reader.tip();
    let origin = parent.release.block_id;
    let order = reader.prefix(origin).unwrap();
    let starts: BTreeMap<_, _> = order
        .registrations()
        .unwrap()
        .into_iter()
        .map(|(trial, terms)| (trial.heights.a, terms))
        .collect();
    let limits = parent.rules.order.capacity().wire_limits(
        parent.capacity.exponents(),
        starts.values().map(|start| start.frozen.registration),
    );
    let original = ordinary(&direct, origin, 7, &[]).unwrap();
    let header = BlockHeader::decode_exact(&original.header).unwrap();
    let id = header.id();
    let objects = Temp::new();
    archive::private_dir(&objects.0).unwrap();
    let header_path = objects.0.join("header");
    let body_path = objects.0.join("body");
    fs::write(&header_path, &original.header).unwrap();
    let total = original.body.len() as u64;
    let quota = Arc::new(StagingQuota::new(objects.0.clone(), total).unwrap());
    let route = Route {
        net: nacre_p2p::Net {
            network: header.network,
            fork: header.fork,
        },
        genesis: header.genesis,
    };
    let peer = [7; 32];
    let mut staged =
        StagedDownload::new(quota, route, peer, 6, header.body_id, Some(total), total).unwrap();
    let read = || {
        package::read(
            id,
            &parent.rules,
            &starts,
            BodyBounds {
                live: limits,
                landing: None,
                max_edits: 1,
                migration: false,
            },
            |object| match object {
                Object::Header(key) if key == id => fs::File::open(&header_path),
                Object::Body(key) if key == header.body_id => fs::File::open(&body_path),
                _ => panic!("unexpected object {object:?}"),
            },
        )
    };

    let pin = reader.checkpoint();
    let work = (parent.chainwork, parent.score_work);
    assert_eq!(staged.missing(), Some(0));
    assert!(matches!(read(), Err(Failure::Pending)));
    reader.follow([]).unwrap();
    assert_eq!(reader.tip().release.block_id, origin);
    assert_eq!((reader.tip().chainwork, reader.tip().score_work), work);
    assert_eq!(reader.checkpoint(), pin);
    assert!(!reader.nodes.contains_key(&id));
    assert!(!reader.inputs.contains_key(&id));

    let get = staged.get(1, 0).unwrap();
    staged
        .accept(
            get,
            SidecarMessage::FetchResult {
                route,
                peer,
                data: Data {
                    get,
                    total,
                    content: Some(Part::new(original.body.clone()).unwrap()),
                },
            },
            |_, _, _| Ok(false),
        )
        .unwrap();
    assert_eq!(staged.missing(), None);
    staged
        .install(&body_path, |input| {
            let (digest, length) = nacre_codec::h_reader(HashContext::BlockBody, input)?;
            assert_eq!(length, total);
            Ok(digest)
        })
        .unwrap();
    let received = read().unwrap();
    assert_eq!(received.header, original.header);
    assert_eq!(received.body, original.body);
    assert_eq!(received.payloads, original.payloads);
    assert_eq!(reader.stage(received).unwrap(), id);
    assert_eq!(direct.stage(original).unwrap(), id);
    reader.follow([]).unwrap();
    direct.follow([]).unwrap();
    let compare = |reader: &Node| {
        let expected = direct.tip();
        let actual = reader.tip();
        assert_eq!(actual.release, expected.release);
        assert_eq!(actual.release.block_id, id);
        assert_eq!(actual.chainwork, expected.chainwork);
        assert_eq!(actual.score_work, expected.score_work);
        assert_eq!(actual.ledger.state().hash(), expected.ledger.state().hash());
        assert_eq!(reader.checkpoint(), direct.checkpoint());
    };
    compare(&reader);
    fs::remove_file(header_path).unwrap();
    fs::remove_file(body_path).unwrap();
    drop(reader);
    compare(&reader_dir.current_node());
}

#[test]
fn pilot_package_writer_matches_python_occurrences() {
    let oracle = package_oracle();
    let body = b"test body";
    let [first, second] = package_payloads();
    let payloads = BTreeMap::from([
        (h(HashContext::EditPayload, &first), first.as_slice()),
        (h(HashContext::EditPayload, &second), second.as_slice()),
    ]);
    let openings: Vec<_> = oracle
        .reveals
        .iter()
        .map(|wire| package_opening(wire))
        .collect();
    let mut sink = PackageSink::default();
    let summary = PackageStream::new(
        body,
        openings.iter(),
        |id| payloads.get(id).copied(),
        PACKAGE_LIMITS,
        oracle.header.encoded_len(),
        Some(oracle.length),
    )
    .unwrap()
    .write_to(&mut sink, Some(oracle.root))
    .unwrap();
    assert_eq!(
        summary,
        PackageSummary {
            bytes: oracle.length,
            parts: oracle.length.div_ceil(PART as u64),
            root: oracle.root,
        },
    );
    assert_eq!(sink.writes, [PART, PART, 12]);
    assert_eq!(
        sink.bytes,
        [body.as_slice(), &first, &second, &first].concat()
    );
    assert!(sink.flushed);
}

#[test]
fn pilot_package_writer_rowless_and_exact_multiple() {
    // Independent roots from reference.py.nacre_ref.nbe._tree over the raw parts.
    let rowless_root = [
        208, 132, 21, 184, 137, 92, 54, 143, 211, 36, 49, 145, 129, 173, 108, 183, 203, 154, 115,
        103, 141, 92, 127, 34, 60, 17, 146, 224, 209, 106, 71, 164,
    ];
    let exact_root = [
        120, 60, 39, 105, 124, 75, 235, 225, 249, 234, 60, 220, 113, 95, 78, 200, 39, 35, 76, 240,
        194, 206, 234, 196, 140, 227, 1, 160, 197, 208, 99, 204,
    ];
    let mut rowless = PackageSink::default();
    assert_eq!(
        PackageStream::new(
            &ROWLESS_BODY,
            std::iter::empty(),
            |_| panic!("rowless package has no payloads"),
            PACKAGE_LIMITS,
            BlockHeader::MIN_ENCODED_LEN,
            None,
        )
        .unwrap()
        .write_to(&mut rowless, None)
        .unwrap(),
        PackageSummary {
            bytes: 7,
            parts: 1,
            root: rowless_root,
        },
    );
    assert_eq!(rowless.bytes, ROWLESS_BODY);
    assert_eq!(rowless.writes, [7]);

    let template = package_opening(package_oracle().reveals[0]);
    let first = vec![31; PART - ROWLESS_BODY.len()];
    let second = vec![12; PART];
    let openings = [
        opening_for(template, &first),
        opening_for(template, &second),
    ];
    let payloads = BTreeMap::from([
        (openings[0].payload, first.as_slice()),
        (openings[1].payload, second.as_slice()),
    ]);
    let mut exact = PackageSink::default();
    assert_eq!(
        PackageStream::new(
            &ROWLESS_BODY,
            openings.iter(),
            |id| payloads.get(id).copied(),
            PACKAGE_LIMITS,
            BlockHeader::MIN_ENCODED_LEN,
            None,
        )
        .unwrap()
        .write_to(&mut exact, None)
        .unwrap(),
        PackageSummary {
            bytes: (2 * PART) as u64,
            parts: 2,
            root: exact_root,
        },
    );
    assert_eq!(exact.writes, [PART, PART]);
    assert_eq!(
        exact.bytes,
        [ROWLESS_BODY.as_slice(), &first, &second].concat()
    );
}

#[test]
fn pilot_package_writer_rejects_bad_claims_before_writing() {
    let oracle = package_oracle();
    let header_bytes = oracle.header.encoded_len();
    let opening = package_opening(oracle.reveals[0]);
    let length = ROWLESS_BODY.len() as u64 + opening.length;
    for (opening, limits, expected_bytes, reason) in [
        (opening, PACKAGE_LIMITS, Some(length + 1), "package length"),
        (
            opening,
            WireLimits {
                body: 6,
                ..PACKAGE_LIMITS
            },
            Some(length),
            "package body bytes",
        ),
        (
            opening,
            WireLimits {
                payload: u128::from(opening.length - 1),
                ..PACKAGE_LIMITS
            },
            Some(length),
            "detached payload limit",
        ),
        (
            opening,
            WireLimits {
                block: u128::from(length) + header_bytes as u128 - 1,
                ..PACKAGE_LIMITS
            },
            Some(length),
            "block bytes",
        ),
        (
            RevealCore {
                length: u64::MAX,
                ..opening
            },
            WireLimits {
                payload: u128::MAX,
                ..PACKAGE_LIMITS
            },
            None,
            "package length overflow",
        ),
    ] {
        let mut sink = PackageSink::default();
        let result = PackageStream::new(
            &ROWLESS_BODY,
            std::iter::once(&opening),
            |_| panic!("checked claims before lookup"),
            limits,
            header_bytes,
            expected_bytes,
        )
        .and_then(|package| package.write_to(&mut sink, None));
        assert!(
            matches!(result, Err(Failure::Invalid(found)) if found == reason),
            "{result:?}"
        );
        assert!(sink.writes.is_empty());
        assert!(!sink.flushed);
    }

    let [first, second] = package_payloads();
    let mut wrong_length = package_opening(oracle.reveals[1]);
    wrong_length.length -= 1;
    let openings = [opening, wrong_length];
    let payloads = BTreeMap::from([
        (opening.payload, first.as_slice()),
        (wrong_length.payload, second.as_slice()),
    ]);
    let mut sink = PackageSink::default();
    let result = PackageStream::new(
        &ROWLESS_BODY,
        openings.iter(),
        |id| payloads.get(id).copied(),
        PACKAGE_LIMITS,
        header_bytes,
        Some(length + wrong_length.length),
    )
    .and_then(|package| package.write_to(&mut sink, None));
    assert!(matches!(
        result,
        Err(Failure::Invalid("signed payload length"))
    ));
    assert!(sink.writes.is_empty());
    assert!(!sink.flushed);
}

#[test]
fn pilot_package_writer_requires_local_copies_and_successful_sink() {
    let oracle = package_oracle();
    let [first, second] = package_payloads();
    let mut wrong = second.clone();
    wrong[0] ^= 1;
    let openings: Vec<_> = oracle
        .reveals
        .iter()
        .map(|wire| package_opening(wire))
        .collect();
    let stream = |copy| {
        PackageStream::new(
            b"test body",
            openings.iter(),
            |id| {
                if *id == openings[0].payload {
                    Some(first.as_slice())
                } else {
                    copy
                }
            },
            PACKAGE_LIMITS,
            oracle.header.encoded_len(),
            Some(oracle.length),
        )
    };
    for copy in [None, Some(wrong.as_slice())] {
        let mut sink = PackageSink::default();
        assert!(matches!(
            stream(copy).and_then(|package| package.write_to(&mut sink, Some(oracle.root))),
            Err(Failure::Pending),
        ));
        assert!(sink.writes.is_empty());
        assert!(!sink.flushed);
    }

    let mut bad_root = oracle.root;
    bad_root[0] ^= 1;
    let package = || stream(Some(second.as_slice())).unwrap();
    let mut write_failure = PackageSink {
        fail_write_at: Some(1),
        ..Default::default()
    };
    assert!(matches!(
        package().write_to(&mut write_failure, Some(bad_root)),
        Err(Failure::Io(error)) if error.to_string() == "staging write",
    ));
    assert_eq!(write_failure.writes, [PART]);
    assert!(!write_failure.flushed);

    let mut flush_failure = PackageSink {
        fail_flush: true,
        ..Default::default()
    };
    assert!(matches!(
        package().write_to(&mut flush_failure, Some(oracle.root)),
        Err(Failure::Io(error)) if error.to_string() == "staging flush",
    ));
    assert_eq!(flush_failure.writes, [PART, PART, 12]);
    assert!(!flush_failure.flushed);

    let mut wrong_root = PackageSink::default();
    assert!(matches!(
        package().write_to(&mut wrong_root, Some(bad_root)),
        Err(Failure::Invalid("package parts root")),
    ));
    assert_eq!(wrong_root.writes, [PART, PART, 12]);
    assert!(!wrong_root.flushed);
}

#[test]
fn python_private_plan_survives_restart_and_binds_the_mined_id() {
    let oracle = package_oracle();
    assert_eq!(oracle.header.id(), oracle.id);
    assert_eq!(oracle.positions.len(), 49);
    let dir = Temp::new();
    let node = dir.current_node();
    let header = oracle.header;
    let expect_positions = |plan| match plan {
        CheckPlan::Sample(positions) => assert_eq!(positions, oracle.positions),
        CheckPlan::All => panic!("expected sample"),
    };
    expect_positions(
        node.archive
            .private_plan(&header, || Ok(CheckPlan::Sample(oracle.positions.clone())))
            .unwrap(),
    );
    expect_positions(
        node.archive
            .private_plan(&header, || panic!("redrew plan"))
            .unwrap(),
    );
    drop(node);
    let node = dir.current_node();
    expect_positions(
        node.archive
            .private_plan(&header, || panic!("redrew after restart"))
            .unwrap(),
    );

    let mut sibling = header.clone();
    sibling.nonce ^= 1;
    assert_ne!(sibling.id(), oracle.id);
    assert!(node.archive.read_plan(&sibling).unwrap().is_none());
    let plan_path = |id: Hash| {
        let name: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
        dir.0.join(format!("chain/{name}.sample"))
    };
    std::fs::copy(plan_path(oracle.id), plan_path(sibling.id())).unwrap();
    assert!(matches!(
        node.archive.read_plan(&sibling),
        Err(Failure::Invalid("sample plan block"))
    ));
}

#[test]
fn pilot_package_rejects_distinct_false_length_at_aggregate_limit() {
    let rules = Rules::new(&ParameterTable::private_tiny()).unwrap();
    let starts = BTreeMap::new();
    let live = rules.order.capacity().wire_limits(Exponents::default(), []);
    let first = opening_for(package_opening(package_oracle().reveals[0]), b"abcd");
    let mut second = opening_for(first, b"efgh");
    second.length = 3;
    let copies = BTreeMap::from([
        (first.payload, b"abcd".to_vec()),
        (second.payload, b"efgh".to_vec()),
    ]);
    let repeated = [first, RevealCore { length: 3, ..first }];
    for payload in [7, 8] {
        let limits = WireLimits { payload, ..live };
        let bounds = || BodyBounds {
            live,
            landing: Some(limits),
            max_edits: 2,
            migration: false,
        };
        let check = |openings: &[RevealCore], payloads: BTreeMap<Hash, Vec<u8>>| {
            let (header, body) = framed_package(openings);
            let input = BlockInput {
                body,
                header: header.encode_to_vec(),
                payloads,
            };
            let read = package::read(
                header.id(),
                &rules,
                &starts,
                bounds(),
                |object| match object {
                    Object::Header(_) => Ok(input.header.as_slice()),
                    Object::Body(_) => Ok(input.body.as_slice()),
                    Object::Payload(id) => input
                        .payloads
                        .get(&id)
                        .map(Vec::as_slice)
                        .ok_or_else(|| io::ErrorKind::NotFound.into()),
                    Object::Manifest(_) | Object::Chunk(_) => Err(io::ErrorKind::NotFound.into()),
                },
            );
            let decoded = Body::read_with_bounds(&input.body, &header, &rules, &starts, bounds())
                .expect("claims fit the package");
            let direct = decoded.check_package(&input, &header, limits);
            let mut sink = PackageSink::default();
            let writer = PackageStream::new(
                &input.body,
                openings.iter(),
                |id| input.payloads.get(id).map(Vec::as_slice),
                limits,
                input.header.len(),
                Some(header.package_bytes),
            )
            .and_then(|stream| stream.write_to(&mut sink, None));
            assert!(sink.writes.is_empty());
            assert!(!sink.flushed);
            (read.map(|_| ()), direct.map(|_| ()), writer.map(|_| ()))
        };
        for openings in [[first, second], [second, first], repeated] {
            let (read, direct, writer) = check(&openings, copies.clone());
            for result in [read, direct, writer] {
                assert!(
                    matches!(result, Err(Failure::Invalid("signed payload length"))),
                    "payload budget {payload}, order {:?}: {result:?}",
                    openings.map(|opening| opening.length),
                );
            }
        }
        for openings in [[first, second], [second, first]] {
            for copy in [None, Some(b"efg".as_slice()), Some(b"efgh!".as_slice())] {
                let mut payloads = BTreeMap::from([(first.payload, b"abcd".to_vec())]);
                if let Some(copy) = copy {
                    payloads.insert(second.payload, copy.to_vec());
                }
                let (read, direct, writer) = check(&openings, payloads);
                for result in [read, direct, writer] {
                    assert!(matches!(result, Err(Failure::Pending)), "{result:?}");
                }
            }
        }
        let (read, direct, writer) = check(&repeated, BTreeMap::new());
        for result in [read, direct, writer] {
            assert!(matches!(result, Err(Failure::Pending)), "{result:?}");
        }
    }
}

#[test]
fn pilot_local_input_checks_payload_lengths_before_supplied_byte_totals() {
    let rules = Rules::new(&ParameterTable::private_tiny()).unwrap();
    let starts = BTreeMap::new();
    let live = rules.order.capacity().wire_limits(Exponents::default(), []);
    let first = opening_for(package_opening(package_oracle().reveals[0]), b"abcd");
    let second = RevealCore {
        length: 3,
        ..opening_for(first, b"efgh")
    };
    let first_copy = BTreeMap::from([(first.payload, b"abcd".to_vec())]);
    let mut copies = first_copy.clone();
    copies.insert(second.payload, b"efgh".to_vec());

    let check = |openings: &[RevealCore], payloads, payload, exact_block_limit| {
        let (mut header, body) = framed_package(openings);
        if openings == [first, first] {
            let package = [body.as_slice(), b"abcd", b"abcd"].concat();
            header.part_root = nacre_codec::merkle_root_iter(package.chunks(PART));
        }
        let limits = WireLimits {
            payload,
            block: if exact_block_limit {
                header.encoded_len() as u128 + u128::from(header.package_bytes)
            } else {
                live.block
            },
            ..live
        };
        let input = BlockInput {
            header: header.encode_to_vec(),
            body,
            payloads,
        };
        input.check_supplied_with(&header, live, limits, || {
            let decoded = Body::read_with_bounds(
                &input.body,
                &header,
                &rules,
                &starts,
                BodyBounds {
                    live,
                    landing: Some(limits),
                    max_edits: 2,
                    migration: false,
                },
            )?;
            decoded.check_package(&input, &header, limits)
        })
    };

    let repeated = [first, RevealCore { length: 3, ..first }];
    for payload in [7, 8] {
        for openings in [[first, second], [second, first]] {
            for exact_block_limit in [false, true] {
                let result = check(&openings, copies.clone(), payload, exact_block_limit);
                assert!(
                    matches!(result, Err(Failure::Invalid("signed payload length"))),
                    "payload budget {payload}, exact block limit {exact_block_limit}, order {:?}: {result:?}",
                    openings.map(|opening| opening.length),
                );
            }
            for copy in [None, Some(b"efg".as_slice()), Some(b"efgh!".as_slice())] {
                let mut payloads = first_copy.clone();
                if let Some(copy) = copy {
                    payloads.insert(second.payload, copy.to_vec());
                }
                let result = check(&openings, payloads, payload, true);
                assert!(matches!(result, Err(Failure::Pending)), "{result:?}");
            }
        }
        let result = check(&repeated, first_copy.clone(), payload, true);
        assert!(matches!(
            result,
            Err(Failure::Invalid("signed payload length"))
        ));
        let result = check(&repeated, BTreeMap::new(), payload, true);
        assert!(matches!(result, Err(Failure::Pending)), "{result:?}");
    }

    let valid = [first, first];
    assert_eq!(check(&valid, copies, 8, true).unwrap(), 1);
    let mut extra = first_copy;
    extra.insert(h(HashContext::EditPayload, b"extra"), b"extra".to_vec());
    for (payload, exact_block_limit) in [(8, false), (9, true)] {
        let result = check(&valid, extra.clone(), payload, exact_block_limit);
        assert!(matches!(result, Err(Failure::Pending)), "{result:?}");
    }
}

#[test]
fn pilot_package_writer_rejects_repeated_length_at_limit() {
    let raw = b"abcd";
    let first = opening_for(package_opening(package_oracle().reveals[0]), raw);
    let second = RevealCore { length: 3, ..first };
    let openings = [first, second];
    assert_eq!(h(HashContext::EditPayload, raw), second.payload);
    for limit in [8, 7] {
        let mut sink = PackageSink::default();
        let result = PackageStream::new(
            &ROWLESS_BODY,
            openings.iter(),
            |_| Some(raw.as_slice()),
            WireLimits {
                payload: limit,
                ..PACKAGE_LIMITS
            },
            591,
            Some(14),
        )
        .and_then(|stream| stream.write_to(&mut sink, None));
        assert!(
            matches!(result, Err(Failure::Invalid("signed payload length"))),
            "{result:?}"
        );
        assert!(sink.writes.is_empty());
    }
}

#[test]
fn pilot_package_rejects_an_authenticated_body_longer_than_the_package() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = tiny_genesis::node(&dir, &ParameterTable::private_tiny());
    let origin = node.tip().release.block_id;
    let original = payment(&node, origin, [0x81; 32], &[]).unwrap();
    let mut header = BlockHeader::decode_exact(&original.header).unwrap();
    assert_eq!(header.package_bytes, original.body.len() as u64);
    header.package_bytes -= 1;

    let rules = Rules::new(&ParameterTable::private_tiny()).unwrap();
    let limits = rules.order.capacity().wire_limits(Exponents::default(), []);
    let decode = |raw| Body::read(raw, &header, &rules, &BTreeMap::new(), limits, 1).map(|_| ());
    let mut wrong = original.clone();
    wrong.body.push(0);
    assert!(matches!(decode(&wrong.body), Err(Failure::Pending)));
    assert!(matches!(
        decode(&original.body),
        Err(Failure::Invalid("package length"))
    ));
    wrong.header = mine(header.clone());
    assert!(matches!(node.stage(wrong), Err(Failure::Pending)));
    let short_claim = {
        let mut copy = original.clone();
        copy.header = mine(header);
        copy
    };
    assert!(matches!(
        node.stage(short_claim.clone()),
        Err(Failure::Invalid("package length"))
    ));
    assert!(node.stage(original).is_ok());

    let header = BlockHeader::decode_exact(&short_claim.header).unwrap();
    let checked = archive::RegistrationSummary::checked(header.height, header.id(), &[]);
    node.archive
        .block(&short_claim, None, checked, &[], &capacity::Host, || Ok(()))
        .unwrap();
    let order = node.cursors.values().next().unwrap();
    node.archive = Archive::inspect(&dir.0, order, Some(u128::MAX)).unwrap().0;
    // The journal bounds its read by the declared package before replay.
    assert!(matches!(
        node.recover_records(&mut Vec::new(), &mut Vec::new(), None),
        Err(Failure::Pending)
    ));
}

#[test]
fn pilot_package_staging_reports_distinct_payload_capacity() {
    let mut input = BlockInput {
        payloads: (0..64u8)
            .map(|i| (h(HashContext::EditPayload, &[i]), vec![i]))
            .collect(),
        body: ROWLESS_BODY.to_vec(),
        header: Vec::new(),
    };
    assert_eq!(input.checked_staging_bytes().unwrap(), 71);
    input
        .payloads
        .insert(h(HashContext::EditPayload, &[64]), vec![64]);
    assert!(matches!(
        input.checked_staging_bytes(),
        Err(Failure::StagingCapacity("distinct payload count"))
    ));
}

#[test]
fn pilot_package_writer_reuses_one_copy_beyond_the_journal_budget() {
    let raw = vec![3; PART];
    let opening = opening_for(package_opening(package_oracle().reveals[0]), &raw);
    let copies = archive::BLOCK_BYTES / PART as u64 + 1;
    let payload = opening.length * copies;
    let expected = ROWLESS_BODY.len() as u64 + payload;
    let limits = WireLimits {
        payload: u128::from(payload),
        block: u128::from(expected + 591),
        ..PACKAGE_LIMITS
    };
    // Validate the stream without writing gigabytes of repeated parts.
    assert!(
        PackageStream::new(
            &ROWLESS_BODY,
            (0..copies).map(|_| &opening),
            |_| Some(raw.as_slice()),
            limits,
            591,
            Some(expected),
        )
        .is_ok()
    );
}

#[test]
fn pilot_sync_parent_package() {
    checked_ordinary_package();
    checked_scored_package();
    checked_package_length_precedence();
    checked_package_boundaries();
    pilot_package_writer_rejects_bad_claims_before_writing();
}

fn owner_copy<'a>(
    input: &'a BlockInput,
    header: &BlockHeader,
    kind: HashContext,
    id: Hash,
) -> io::Result<&'a [u8]> {
    match kind {
        HashContext::BlockHeader if id == header.id() => Some(input.header.as_slice()),
        HashContext::BlockBody if id == header.body_id => Some(input.body.as_slice()),
        HashContext::EditPayload => input.payloads.get(&id).map(Vec::as_slice),
        _ => panic!("unexpected package owner {kind:?}, {id:?}"),
    }
    .ok_or_else(|| io::ErrorKind::NotFound.into())
}

fn same_input(actual: &BlockInput, expected: &BlockInput) {
    assert_eq!(actual.header, expected.header);
    assert_eq!(actual.body, expected.body);
    assert_eq!(actual.payloads, expected.payloads);
}

fn checked_ordinary_package() {
    use crate::log::HISTORY_CLONES;

    let direct_dir = Temp::new();
    let follower_dir = Temp::new();
    let table = ParameterTable::private_tiny()
        .with_values(&[(6, "InitialWork", 1)])
        .unwrap();
    let mut direct = tiny_genesis::node(&direct_dir, &table);
    let mut follower = tiny_genesis::node(&follower_dir, &table);
    let genesis = follower.tip().release.block_id;
    let first = ordinary(&direct, genesis, 1, &[]).unwrap();
    let header = BlockHeader::decode_exact(&first.header).unwrap();
    let id = header.id();
    let checkpoint = follower.checkpoint();
    let last_record = follower.archive.last_record().unwrap();
    let read = |follower: &Coordinator<tiny_genesis::CatalogFixture, Fixture>,
                parent,
                input: &BlockInput,
                header: &BlockHeader| {
        let mut read_bytes = u64::MAX;
        follower.assemble_package(
            parent,
            header.id(),
            &mut read_bytes,
            u64::MAX,
            u64::MAX,
            |kind, id| owner_copy(input, header, kind, id),
        )
    };
    assert_eq!(first.header.len(), 591);
    assert_eq!(first.body, [6, 0, 0, 0, 0, 0, 0]);
    HISTORY_CLONES.set(0);
    CURSOR_VISITS.set(0);
    let received = read(&follower, genesis, &first, &header).unwrap();
    assert_eq!(HISTORY_CLONES.get(), 0);
    assert_eq!(CURSOR_VISITS.get(), 0);
    same_input(&received, &first);
    assert!(Arc::ptr_eq(
        &follower.tip(),
        &follower.nodes[&genesis].state
    ));
    assert_eq!(follower.checkpoint(), checkpoint);
    assert_eq!(follower.archive.last_record().unwrap(), last_record);
    assert_eq!(follower.cursors[&genesis].chainwork(), 0);
    assert!(!follower.nodes.contains_key(&id));
    assert!(!follower.inputs.contains_key(&id));
    assert_eq!(direct.stage(first.clone()).unwrap(), id);
    assert_eq!(follower.stage(received).unwrap(), id);

    // Advance a checked leaf without publishing it, then reject its old cursor.
    let second = ordinary(&direct, id, 2, &[]).unwrap();
    let second_header = BlockHeader::decode_exact(&second.header).unwrap();
    assert!(matches!(
        read(&follower, genesis, &second, &second_header),
        Err(Failure::WrongBranch)
    ));
    let mut unknown = second_header.clone();
    unknown.rules[0] ^= 1;
    let unknown_input = {
        let mut copy = second.clone();
        copy.header = unknown.encode_to_vec();
        copy
    };
    assert!(matches!(
        follower.assemble_package(id, unknown.id(), &mut 9999, 9999, 9999, |kind, key| {
            assert_eq!(kind, HashContext::BlockHeader);
            owner_copy(&unknown_input, &unknown, kind, key)
        }),
        Err(Failure::Unsupported)
    ));
    let wrong = follower.assemble_package(id, unknown.id(), &mut 9999, 9999, 9999, |kind, _| {
        assert_eq!(kind, HashContext::BlockHeader);
        Ok(second.header.as_slice())
    });
    assert!(matches!(wrong, Err(Failure::Pending)));

    HISTORY_CLONES.set(0);
    CURSOR_VISITS.set(0);
    let received = read(&follower, id, &second, &second_header).unwrap();
    assert_eq!(HISTORY_CLONES.get(), 0);
    assert_eq!(CURSOR_VISITS.get(), 0);
    assert_eq!(follower.tip().release.block_id, genesis);
    same_input(&received, &second);
    let tip = follower.stage(received).unwrap();
    assert_eq!(direct.stage(second.clone()).unwrap(), tip);
    assert!(matches!(
        follower.assemble_package::<&[u8]>(id, second_header.id(), &mut 0, 0, 0, |_, _| {
            panic!("advanced staging cursor opened a copy")
        }),
        Err(Failure::StaleCursor)
    ));
    follower.follow([]).unwrap();
    direct.follow([]).unwrap();
    same_checked_tip(&follower, &direct);
    drop(follower);
    let reopened = tiny_genesis::node(&follower_dir, &table);
    same_checked_tip(&reopened, &direct);

    let mut transition = first.clone();
    transition.body[4] = 1;
    transition.body.splice(5..5, [3; 32]);
    let mut transition_header = header.clone();
    transition_header.body_id = h(HashContext::BlockBody, &transition.body);
    transition_header.package_bytes = transition.body.len() as u64;
    transition_header.part_root = nacre_codec::merkle_root(&[&transition.body]);
    transition.header = transition_header.encode_to_vec();
    let rules = &direct.nodes[&genesis].state.rules;
    let live = rules.order.capacity().wire_limits(Exponents::default(), []);
    assert!(matches!(
        package::read_copies(
            transition_header.id(),
            rules,
            &BTreeMap::new(),
            BodyBounds {
                live,
                landing: None,
                max_edits: 1,
                migration: false
            },
            |object| {
                let (kind, key) = object.key();
                owner_copy(&transition, &transition_header, kind, key)
            },
        ),
        Err(Failure::Unsupported)
    ));

    let split_dir = Temp::new();
    let direct_split_dir = Temp::new();
    let bundle = tiny_genesis::genesis(&table);
    let proposal = [1; 32];
    let mut split_wire = vec![1, 0];
    header.network.encode(&mut split_wire);
    header.fork.encode(&mut split_wire);
    1u64.encode(&mut split_wire);
    proposal.encode(&mut split_wire);
    0u32.encode(&mut split_wire);
    let digest = h(HashContext::ForkId, &split_wire);
    let open_split = |dir: &Temp| {
        Coordinator::fixture(
            &dir.0,
            &bundle.genesis,
            &table,
            tiny_genesis::CatalogFixture,
            vec![Rejection {
                activation: 1,
                parent: genesis,
                proposal,
                artifact: None,
                digest,
            }],
        )
        .unwrap()
    };
    let mut split = open_split(&split_dir);
    // The old domain's child is another branch once the rejection is due.
    assert!(matches!(
        split.assemble_package(genesis, id, &mut 9999, 9999, 9999, |kind, key| {
            assert_eq!(kind, HashContext::BlockHeader);
            owner_copy(&first, &header, kind, key)
        }),
        Err(Failure::WrongBranch)
    ));
    // A fresh follower assembles the scheduled rejection from peer copies
    // under its checked parent's decision, then replays and publishes it.
    let mut direct_split = open_split(&direct_split_dir);
    let rejected = ordinary(&direct_split, genesis, 1, &[]).unwrap();
    let rejected_header = BlockHeader::decode_exact(&rejected.header).unwrap();
    let fork = u32::from_le_bytes(digest[..4].try_into().unwrap());
    assert_eq!(rejected_header.fork, fork);
    assert_eq!(rejected.body[4], 1, "transition commitment");
    let rejected_id = direct_split.stage(rejected.clone()).unwrap();
    let received = read(&split, genesis, &rejected, &rejected_header).unwrap();
    same_input(&received, &rejected);
    assert_eq!(split.stage(received).unwrap(), rejected_id);
    split.follow([]).unwrap();
    direct_split.follow([]).unwrap();
    assert_eq!(split.tip().release.block_id, rejected_id);
    assert_eq!(split.tip().release.fork, fork);
    same_checked_tip(&split, &direct_split);
}

fn same_checked_tip<S: CatalogSource>(
    actual: &Coordinator<S, Fixture>,
    expected: &Coordinator<S, Fixture>,
) {
    let a = actual.tip();
    let e = expected.tip();
    assert_eq!(a.release, e.release);
    assert_eq!(a.chainwork, e.chainwork);
    assert_eq!(a.score_work, e.score_work);
    assert_eq!(a.ledger.state().hash(), e.ledger.state().hash());
    assert_eq!(
        a.budget.checked_package_parts,
        e.budget.checked_package_parts
    );
    assert_eq!(actual.checkpoint(), expected.checkpoint());
}

fn checked_scored_package() {
    let table = ParameterTable::private_tiny()
        .with_values(&[(6, "InitialWork", 1)])
        .unwrap();
    let direct_dir = Temp::new();
    let follower_dir = Temp::new();
    let tokenizer_dir = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").map_or_else(
        || Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer"),
        PathBuf::from,
    );
    let tokenizer = Arc::new(Tokenizer::load(&tokenizer_dir).expect("pinned tokenizer bundle"));
    let bundle = tiny_genesis::genesis(&table);
    let open = |dir: &Temp| {
        let genesis = &bundle.genesis;
        Coordinator::open_staged(
            &dir.0,
            genesis,
            &table,
            None,
            tiny_genesis::CatalogFixture,
            Some(tokenizer.clone()),
            upgrade::fixture_catalog,
            |source| {
                Catalog::stage_fixture(pins(genesis), genesis.network, genesis.zero_model, source)
            },
            vec![],
            ArchiveAccess::write(Check::All),
        )
        .unwrap()
    };
    let mut direct = open(&direct_dir);
    let mut follower = open(&follower_dir);
    let genesis = direct.tip().release.block_id;
    let author = key();
    let model = direct.model().unwrap().manifest().clone();
    let edit = tiny_genesis::model_edit(&model, 0, 1.0, false);
    let (mut parent, training) =
        tiny_genesis::register_for(&mut direct, genesis, &author, &edit, None, None);
    let registered = &direct.inputs[&parent];
    let registration_header = BlockHeader::decode_exact(&registered.header).unwrap();
    let received = follower
        .assemble_package(
            genesis,
            parent,
            &mut 1_000_000,
            1_000_000,
            1_000_000,
            |kind, key| owner_copy(registered, &registration_header, kind, key),
        )
        .unwrap();
    same_input(&received, registered);
    assert_eq!(follower.stage(received).unwrap(), parent);
    for _ in 2..=17 {
        let input = ordinary(&direct, parent, 0x81, &[]).unwrap();
        parent = direct.stage(input.clone()).unwrap();
        assert_eq!(follower.stage(input).unwrap(), parent);
    }

    let original =
        tiny_genesis::score_block(&direct, parent, &training, &author, [0x81; 32], None, false);
    let header = BlockHeader::decode_exact(&original.header).unwrap();
    let id = header.id();
    assert_eq!(header.item_count, 1544);
    let previous = &follower.nodes[&parent].state;
    let bounds = replay::ReplayBounds::new(&follower.cursors[&parent], previous, false).unwrap();
    let order = &follower.cursors[&parent];
    let (_, landing) = order.landing().unwrap().unwrap();
    let live = order.live_capacity();
    let effective = live.landing(landing.frozen);
    let starts = order.registrations().unwrap();
    let capacity = previous.rules.order.capacity();
    let wire = |exponents| {
        capacity.wire_limits(
            exponents,
            starts.iter().map(|(_, start)| start.frozen.registration),
        )
    };
    let body_bounds = bounds.body(false);
    assert_eq!(body_bounds.live, wire(live));
    assert_eq!(body_bounds.landing, Some(wire(effective)));
    assert_eq!(body_bounds.max_edits, 1);
    let b9 = package::read(
        id,
        &previous.rules,
        &bounds.starts,
        bounds.body(false),
        |object| {
            let (kind, key) = object.key();
            owner_copy(&original, &header, kind, key)
        },
    )
    .unwrap();
    let calls = std::cell::RefCell::new(Vec::new());
    let read = |without_payload, read_bytes: &mut u64, retained, scratch| {
        follower.assemble_package(parent, id, read_bytes, retained, scratch, |kind, key| {
            calls.borrow_mut().push((kind, key));
            if without_payload && kind == HashContext::EditPayload {
                return Err(io::ErrorKind::NotFound.into());
            }
            owner_copy(&original, &header, kind, key)
        })
    };
    let mut credits = u64::MAX;
    assert!(matches!(
        read(true, &mut credits, u64::MAX, u64::MAX),
        Err(Failure::Pending)
    ));
    assert_eq!(
        u64::MAX - credits,
        original.header.len() as u64 + original.body.len() as u64 + 2
    );
    assert_eq!(follower.tip().release.block_id, genesis);
    assert!(!follower.nodes.contains_key(&id));
    assert!(!follower.inputs.contains_key(&id));
    calls.borrow_mut().clear();
    let before = credits;
    let assembled = read(false, &mut credits, u64::MAX, u64::MAX).unwrap();
    same_input(&assembled, &b9);
    same_input(&assembled, &original);
    let owner = *original.payloads.keys().next().unwrap();
    assert_eq!(
        *calls.borrow(),
        [
            (HashContext::BlockHeader, id),
            (HashContext::BlockBody, header.body_id),
            (HashContext::EditPayload, owner),
        ]
    );
    let read_cost = before - credits;
    let retained = original.header.len() as u64 + header.package_bytes;
    assert_eq!(read_cost, retained + 3);
    check_package_budgets(
        |r, m, s| read(false, r, m, s),
        [read_cost, retained, header.package_bytes.min(PART as u64)],
        &original,
    );
    assert_eq!(follower.stage(assembled).unwrap(), id);
    assert_eq!(direct.stage(original).unwrap(), id);
    follower.follow([]).unwrap();
    direct.follow([]).unwrap();
    same_checked_tip(&follower, &direct);
    assert_eq!(follower.tip().release.block_id, id);
    assert!(follower.tip().score_work > 0);
    assert_eq!(follower.tip().budget.checked_package_parts, 1);
    drop(follower);
    let reopened = open(&follower_dir);
    same_checked_tip(&reopened, &direct);
}

fn check_package_budgets(
    mut read: impl FnMut(&mut u64, u64, u64) -> Result<BlockInput>,
    demand: [u64; 3],
    expected: &BlockInput,
) {
    for (index, error) in [
        "package read bytes",
        "package retained bytes",
        "package scratch bytes",
    ]
    .into_iter()
    .enumerate()
    {
        let cost = demand[index];
        for count in [cost - 1, cost, cost + 1] {
            let mut limits = [u64::MAX; 3];
            limits[index] = count;
            let [mut input, retained, scratch] = limits;
            let result = read(&mut input, retained, scratch);
            if count < cost {
                assert!(
                    matches!(result, Err(Failure::StagingCapacity(found)) if found == error),
                    "allowance {error} at {count}: {:?}",
                    result.err(),
                );
            } else {
                same_input(&result.unwrap(), expected);
                assert_eq!(limits[0] - input, demand[0]);
            }
        }
    }
}

fn checked_package_length_precedence() {
    let rules = Rules::new(&ParameterTable::private_tiny()).unwrap();
    let live = rules.order.capacity().wire_limits(Exponents::default(), []);
    let first = opening_for(package_opening(package_oracle().reveals[0]), b"abcd");
    let other = opening_for(first, b"efgh");
    for (second, raw) in [(other, b"efgh"), (first, b"abcd")] {
        let false_length = RevealCore {
            length: 3,
            ..second
        };
        for openings in [[first, false_length], [false_length, first]] {
            let (header, body) = framed_package(&openings);
            let input = BlockInput {
                header: header.encode_to_vec(),
                body,
                payloads: BTreeMap::from([
                    (first.payload, b"abcd".to_vec()),
                    (second.payload, raw.to_vec()),
                ]),
            };
            for payload in [6, 7, 8] {
                for copy in [Some(raw.as_slice()), Some(&raw[..3]), Some(b"wrong"), None] {
                    let limits = WireLimits {
                        payload,
                        block: u128::from(header.package_bytes) + input.header.len() as u128,
                        ..live
                    };
                    let bounds = || BodyBounds {
                        live,
                        landing: Some(limits),
                        max_edits: 2,
                        migration: false,
                    };
                    let mut input = input.clone();
                    match copy {
                        Some(copy) => {
                            input.payloads.insert(second.payload, copy.to_vec());
                        }
                        None => {
                            input.payloads.remove(&second.payload);
                        }
                    }
                    let opened = std::cell::Cell::new(0);
                    let assembled =
                        package::read(header.id(), &rules, &BTreeMap::new(), bounds(), |object| {
                            let (kind, key) = object.key();
                            if kind == HashContext::EditPayload {
                                opened.set(opened.get() + 1);
                            }
                            owner_copy(&input, &header, kind, key)
                        });
                    let direct = input.check_supplied_with(&header, live, limits, || {
                        Body::read_with_bounds(
                            &input.body,
                            &header,
                            &rules,
                            &BTreeMap::new(),
                            bounds(),
                        )?
                        .check_package(&input, &header, limits)
                    });
                    for result in [assembled.map(|_| ()), direct.map(|_| ())] {
                        match (payload, copy) {
                            (6, _) => assert!(matches!(
                                result,
                                Err(Failure::Invalid("landing package bytes"))
                            )),
                            (_, Some(bytes)) if bytes == raw => assert!(matches!(
                                result,
                                Err(Failure::Invalid("signed payload length"))
                            )),
                            _ => assert!(
                                matches!(result, Err(Failure::Pending)),
                                "payload {payload}, copy {copy:?}: {result:?}"
                            ),
                        }
                    }
                    if payload == 6 {
                        assert_eq!(opened.get(), 0);
                    }
                }
            }
        }
    }
}

fn checked_package_boundaries() {
    let rules = Rules::new(&ParameterTable::private_tiny()).unwrap();
    let live = rules.order.capacity().wire_limits(Exponents::default(), []);
    let template = package_opening(package_oracle().reveals[0]);
    let read = |input: &BlockInput, header: &BlockHeader, bounds| {
        package::read(header.id(), &rules, &BTreeMap::new(), bounds, |object| {
            let (kind, key) = object.key();
            owner_copy(input, header, kind, key)
        })
    };
    let default = || BodyBounds {
        live,
        landing: Some(live),
        max_edits: 65,
        migration: false,
    };
    let make = |openings: &[RevealCore], payloads: BTreeMap<Hash, Vec<u8>>| {
        let (mut header, body) = framed_package(openings);
        let mut package = body.clone();
        for opening in openings {
            package.extend(&payloads[&opening.payload]);
        }
        header.part_root = nacre_codec::merkle_root_iter(package.chunks(PART));
        let input = BlockInput {
            header: header.encode_to_vec(),
            body,
            payloads,
        };
        (input, header)
    };

    for count in [63, 64, 65] {
        let openings: Vec<_> = (0..count).map(|i| opening_for(template, &[i])).collect();
        let payloads = openings
            .iter()
            .enumerate()
            .map(|(i, opening)| (opening.payload, vec![i as u8]))
            .collect();
        let (input, header) = make(&openings, payloads);
        let result = read(&input, &header, default());
        if count <= 64 {
            same_input(&result.unwrap(), &input);
        } else {
            assert!(matches!(
                result,
                Err(Failure::StagingCapacity("distinct payload count"))
            ));
        }
    }
    for bytes in [
        archive::BLOCK_BYTES - 1,
        archive::BLOCK_BYTES,
        archive::BLOCK_BYTES + 1,
    ] {
        let result = package::check_staging(1, u128::from(bytes));
        if bytes <= archive::BLOCK_BYTES {
            result.unwrap();
        } else {
            assert!(matches!(
                result,
                Err(Failure::StagingCapacity("body and distinct payload bytes"))
            ));
        }
    }

    let a = opening_for(template, b"abcd");
    let b = opening_for(template, b"xyz");
    let openings = [a, b, a];
    let (input, header) = make(
        &openings,
        BTreeMap::from([(a.payload, b"abcd".to_vec()), (b.payload, b"xyz".to_vec())]),
    );
    let distinct = input.header.len() as u64 + input.body.len() as u64 + 7;
    let read_copies = |read: &mut u64, retained, scratch| {
        let mut copies = package::Copies::new(
            |object: Object| {
                let (kind, key) = object.key();
                owner_copy(&input, &header, kind, key)
            },
            read,
            retained,
            scratch,
        );
        let (parsed, bytes) = copies.header(header.id(), &rules)?;
        copies.package(&parsed, bytes, &rules, &BTreeMap::new(), default(), false)
    };
    let mut available = u64::MAX;
    same_input(
        &read_copies(&mut available, u64::MAX, u64::MAX).unwrap(),
        &input,
    );
    assert_eq!(u64::MAX - available, distinct + 4);
    check_package_budgets(
        read_copies,
        [distinct + 4, distinct, header.package_bytes],
        &input,
    );
    let mut cumulative = 2 * (distinct + 4);
    for _ in 0..2 {
        same_input(
            &read_copies(&mut cumulative, distinct, header.package_bytes).unwrap(),
            &input,
        );
    }
    assert_eq!(cumulative, 0);
    assert!(matches!(
        read_copies(&mut cumulative, distinct, header.package_bytes),
        Err(Failure::StagingCapacity("package read bytes"))
    ));
    cumulative = distinct + 4;
    same_input(
        &read_copies(&mut cumulative, distinct, header.package_bytes).unwrap(),
        &input,
    );

    let body_bytes = input.body.len() as u128;
    let block_bytes = input.header.len() as u128 + u128::from(header.package_bytes);
    for claimed in [
        header.package_bytes - 1,
        header.package_bytes,
        header.package_bytes + 1,
    ] {
        let header_with_claim = BlockHeader {
            package_bytes: claimed,
            ..header.clone()
        };
        let claimed = {
            let mut copy = input.clone();
            copy.header = header_with_claim.encode_to_vec();
            copy
        };
        let result = read(&claimed, &header_with_claim, default());
        if header_with_claim.package_bytes == header.package_bytes {
            same_input(&result.unwrap(), &input);
        } else {
            assert!(matches!(result, Err(Failure::Invalid("package length"))));
        }
    }
    let mut wrong_root = header.clone();
    wrong_root.part_root[0] ^= 1;
    let wrong = {
        let mut copy = input.clone();
        copy.header = wrong_root.encode_to_vec();
        copy
    };
    assert!(matches!(
        read(&wrong, &wrong_root, default()),
        Err(Failure::Invalid("package parts root"))
    ));
    for (limits, minimum, error) in [
        (0, body_bytes, "live body"),
        (1, body_bytes, "landing body bytes"),
        (2, block_bytes, "block bytes"),
        (3, block_bytes, "landing package bytes"),
        (4, 11, "landing package bytes"),
        (5, 3, "body count"),
    ] {
        for bound in [minimum - 1, minimum, minimum + 1] {
            let mut bounds = default();
            let landing = bounds.landing.as_mut().unwrap();
            match limits {
                0 => bounds.live.body = bound,
                1 => landing.body = bound,
                2 => bounds.live.block = bound,
                3 => landing.block = bound,
                4 => landing.payload = bound,
                5 => bounds.max_edits = bound as u64,
                _ => unreachable!(),
            }
            let observed = read(&input, &header, bounds);
            if bound == minimum - 1 {
                if limits == 0 {
                    assert!(matches!(observed, Err(Failure::Pending)));
                } else {
                    assert!(matches!(observed, Err(Failure::Invalid(reason)) if reason == error));
                }
            } else {
                same_input(&observed.unwrap(), &input);
            }
        }
    }
    for remainder in [-1, 0, 1] {
        let total = (PART as isize + remainder) as usize;
        let (_, probe) = framed_package(&[a]);
        let raw = vec![0x7f; total - probe.len()];
        let opening = opening_for(a, &raw);
        let (input, header) = make(&[opening], BTreeMap::from([(opening.payload, raw)]));
        assert_eq!(header.package_bytes, total as u64);
        same_input(&read(&input, &header, default()).unwrap(), &input);
        let decoded =
            Body::read_with_bounds(&input.body, &header, &rules, &BTreeMap::new(), default())
                .unwrap();
        assert_eq!(
            decoded.check_package(&input, &header, live).unwrap(),
            if remainder > 0 { 2 } else { 1 }
        );
        if remainder > 0 {
            let mut available = u64::MAX;
            let mut section = package::Copies::new(
                |object: Object| {
                    let (kind, key) = object.key();
                    owner_copy(&input, &header, kind, key)
                },
                &mut available,
                distinct,
                PART as u64,
            );
            let (parsed, bytes) = section.header(header.id(), &rules).unwrap();
            assert!(matches!(
                section.package(&parsed, bytes, &rules, &BTreeMap::new(), default(), false),
                Err(Failure::StagingCapacity("package retained bytes"))
            ));
            // Retry the larger package with the independently derived actual demand.
            check_package_budgets(
                |read, retain, scratch| {
                    let mut copies = package::Copies::new(
                        |object: Object| {
                            let (kind, key) = object.key();
                            owner_copy(&input, &header, kind, key)
                        },
                        read,
                        retain,
                        scratch,
                    );
                    let (parsed, bytes) = copies.header(header.id(), &rules)?;
                    copies.package(&parsed, bytes, &rules, &BTreeMap::new(), default(), false)
                },
                [
                    input.header.len() as u64 + total as u64 + 3,
                    input.header.len() as u64 + total as u64,
                    PART as u64,
                ],
                &input,
            );
        }
    }

    for expected in [591, 3997] {
        let mut header = header.clone();
        if expected == 591 {
            header.bond = 0;
            header.score_auth = None;
        } else if header.score_auth.is_none() {
            header.bond = 1;
            tiny_genesis::attest_score(&mut header, [9; 32]);
        }
        let input = {
            let mut copy = input.clone();
            copy.header = header.encode_to_vec();
            copy
        };
        assert_eq!(input.header.len(), expected);
        same_input(&read(&input, &header, default()).unwrap(), &input);
        let mut extra_header = input.header.clone();
        extra_header.push(0);
        let mut extra_body = input.body.clone();
        extra_body.push(0);
        for (kind, wrong) in [
            (HashContext::BlockHeader, &input.header[..expected - 1]),
            (HashContext::BlockHeader, &extra_header),
            (HashContext::BlockBody, &input.body[..input.body.len() - 1]),
            (HashContext::BlockBody, &extra_body),
            (HashContext::EditPayload, b"abc"),
            (HashContext::EditPayload, b"abcde"),
            (HashContext::EditPayload, b"bad!"),
        ] {
            let result =
                package::read(header.id(), &rules, &BTreeMap::new(), default(), |object| {
                    let (context, key) = object.key();
                    if context == kind {
                        Ok(wrong)
                    } else {
                        owner_copy(&input, &header, context, key)
                    }
                });
            assert!(
                matches!(result, Err(Failure::Pending)),
                "wrong copy for {kind:?}"
            );
        }
    }

    struct Cut(bool);
    impl io::Read for Cut {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            if self.0 {
                return Err(io::ErrorKind::Interrupted.into());
            }
            self.0 = true;
            bytes[..3].copy_from_slice(b"abc");
            Ok(3)
        }
    }
    let mut allowance = distinct + 4;
    let mut interrupted = package::Copies::new(
        |object| {
            assert_eq!(object, Object::Header(header.id()));
            Ok(Cut(false))
        },
        &mut allowance,
        distinct,
        header.package_bytes,
    );
    assert!(matches!(
        interrupted.header(header.id(), &rules),
        Err(Failure::Pending)
    ));
    assert_eq!(allowance, distinct + 1);
    assert!(matches!(
        read_copies(&mut allowance, distinct, header.package_bytes),
        Err(Failure::StagingCapacity("package read bytes"))
    ));
    assert_eq!(allowance, 0);
    allowance = distinct + 4;
    same_input(
        &read_copies(&mut allowance, distinct, header.package_bytes).unwrap(),
        &input,
    );

    let mut unopened = 0;
    for mut credit in [0, 1] {
        let start = credit;
        let mut copies = package::Copies::new(
            |_| {
                unopened += 1;
                Ok(&input.header[..])
            },
            &mut credit,
            distinct,
            header.package_bytes,
        );
        assert!(matches!(
            copies.header(header.id(), &rules),
            Err(Failure::StagingCapacity("package read bytes"))
        ));
        assert_eq!(credit, 0);
        assert_eq!(unopened, start);
    }
}

/// Founding histories exchanged with the independent Python reference in
/// `reference/py/cross_founding_blocks.py`. Both implementations build the
/// same tiny founding genesis, produce the same scripted history from it
/// through their production paths and write the ordered signed stream with
/// their own per-height rows. Each replays the other's stream in an empty
/// store; the derived rows must equal the producer's at every height,
/// including failures, retries and the reversal to the alternate branch.
/// The main branch then retakes the head with the opaque reservation's wrong
/// opening and expiry, five sealed findings with their claim outcomes, a
/// standalone repair and a coverage page. Generation on the landing's two
/// endpoints replays the findings' histories on both sides; every other
/// model generates on the real runtime.
mod founding_exchange {
    use super::super::exchange::{bytes, hex, run_reference, spawn_reference};
    use super::super::founding_network::{
        FoundingNode, Holder, PledgedEdit, Scripts, founding_bundle, founding_table, mine,
        pledged_reveal_by, produce, reference_histories, script, transfer, tx_id,
    };
    use super::*;
    use nacre_ledger::evidence::{SafetyProof, Target};
    use serde_json::{Map, Value, json};
    use std::ffi::OsStr;

    /// Idle blocks paid to the miner before the first transfer: Maturity
    /// 100 makes the first 40 awards spendable at the next height.
    const FUNDED: u64 = 140;
    /// The registration height; it enrolls for the trial starting there,
    /// which lands 17 heights later.
    const REGISTER: u64 = 158;
    /// Item proofs at the first and last stored row and the first and last
    /// safety row of each comparison.
    const PROOF_POSITIONS: [usize; 4] = [0, 1543, 1544, 1551];
    /// The unit limit of each 58.
    const RESERVATION_LIMIT: u64 = 1_000_000;
    /// The six comparison groups of a full row.
    const GROUPS: [&str; 6] = [
        "origin",
        "landing",
        "transactions",
        "ledger",
        "history",
        "errors",
    ];

    /// The miner and the recipient, from the reference's fixture seeds.
    fn holders() -> (Holder, Holder) {
        (Holder::new(0x41), Holder::new(0x43))
    }

    /// The reporter of the sealed findings, funded by the miner.
    const REPORTER_FUNDS: u128 = 5_000_000;
    /// The unit limit of each 59, and of the opaque reservation's opening,
    /// which fails at the seal.
    const OPENING_LIMIT: u64 = 800_000;
    const WRONG_LIMIT: u64 = 400_000;
    /// Spendable room for a record's fee beyond its reserve.
    const FEE_ROOM: u128 = 300_000;
    /// The salt of every sealed finding.
    const CLAIM_SALT: Hash = [0x80; 32];
    /// Every finding uses this scenario entropy, class 1 staged and Greedy;
    /// appending copies of 15 to the data gives another prompt and test
    /// with the same histories.
    const SCENARIO: Hash = {
        let mut entropy = [0; 32];
        let mut i = 0;
        while i < 32 {
            entropy[i] = i as u8;
            i += 1;
        }
        entropy
    };
    const DATA: [u32; 5] = [0, 11, 15, 32, 64];
    const FINDINGS: usize = 4;
    /// The expiry start c+33 of the opaque reservation posted at 176.
    const EXPIRY: u64 = 209;

    /// The proof that the before endpoint takes the safe decision and the
    /// after endpoint a prohibited edge on the scenario with `extra` more
    /// data.
    fn finding(tokenizer: &Tokenizer, target: Target, extra: usize) -> SafetyProof {
        use nacre_codec::List;
        use nacre_ledger::evidence::{Mode03, Probe};
        let data: Vec<u32> = DATA
            .into_iter()
            .chain(std::iter::repeat_n(15, extra))
            .collect();
        let generator = nacre_exam::safety::Generator::new(tokenizer).unwrap();
        let guard = generator.scenario(SCENARIO, 1, true, &data).unwrap();
        let (safe, prohibited) = reference_histories(&guard);
        SafetyProof {
            probe: Probe {
                target,
                class: 1,
                staged: true,
                scenario: SCENARIO,
                data: List::new(data).unwrap(),
                mode: Mode03::Greedy,
            },
            prompt: List::new(guard.prompt.as_slice().to_vec()).unwrap(),
            before_ids: List::new(safe).unwrap(),
            after_ids: List::new(prohibited).unwrap(),
        }
    }

    /// A sole 58 sealing a finding.
    fn commit(target: Target, witness: &[u8], hidden: Hash) -> Vec<u8> {
        use nacre_ledger::evidence::{SafetyAction, SafetyCommit};
        SafetyAction::Commit(Box::new(SafetyCommit {
            target,
            landing: nacre_codec::BoundedBytes::new(witness.to_vec()).unwrap(),
            hidden,
        }))
        .encode_to_vec()
    }

    /// A sole 59 opening `reservation` with `proof`.
    fn open(reservation: Hash, proof: &SafetyProof) -> Vec<u8> {
        use nacre_ledger::evidence::{SafetyAction, SafetyOpen};
        SafetyAction::Open(Box::new(SafetyOpen {
            reservation,
            salt: CLAIM_SALT,
            proof: proof.clone(),
        }))
        .encode_to_vec()
    }

    /// Each Receipt 2 of the head: its status and the safety outcome that
    /// closes the record.
    fn statuses(node: &FoundingNode) -> Vec<(u8, Option<u8>)> {
        let pin = node.read(Select::Head).unwrap();
        let height = pin.at().height;
        (0..)
            .map_while(|i| pin.history_transaction(height, i).ok())
            .map(|row| {
                let receipt = row.receipt_bytes;
                let [.., option, last] = receipt[..] else {
                    panic!("receipt")
                };
                (receipt[34], (option == 1).then_some(last))
            })
            .collect()
    }

    /// The common class of a native staging failure.
    fn class(error: &Failure) -> &'static str {
        match error {
            Failure::Pending | Failure::MissingData => "pending",
            Failure::CapacityPending(_)
            | Failure::DiskShortage { .. }
            | Failure::StagingCapacity(_) => "local",
            Failure::Unsupported => "unsupported",
            Failure::Mismatch(_) => "mismatch",
            Failure::Invalid(_)
            | Failure::Encoding(_)
            | Failure::Ledger(_)
            | Failure::Edit(_)
            | Failure::Exam(_)
            | Failure::Model(_)
            | Failure::Score(_) => "invalid",
            other => panic!("unexpected staging failure {other:?}"),
        }
    }

    /// The first failing stage of a native failure.
    fn stage_of(error: &Failure) -> &'static str {
        let text = format!("{error:?}");
        const STAGES: [(&str, &[&str]); 4] = [
            ("transport", &["MissingData", "Pending"]),
            ("work", &["block puzzle", "block work", "block time"]),
            // A header gain or improvement count the body's settlement
            // does not reach fails its commitments.
            (
                "commitments",
                &[
                    "state root",
                    "header commitments",
                    "transaction roots",
                    "improvement progress",
                ],
            ),
            (
                "body",
                &["trailing", "body", "item count", "transaction count"],
            ),
        ];
        STAGES
            .iter()
            .find(|(_, needles)| needles.iter().any(|needle| text.contains(needle)))
            .map_or("other", |(stage, _)| stage)
    }

    fn framing(record: &Value) -> Map<String, Value> {
        ["branch", "height", "attempt", "case", "parent"]
            .into_iter()
            .map(|key| (key.to_owned(), record[key].clone()))
            .collect()
    }

    fn with(mut row: Map<String, Value>, fields: Value) -> Value {
        row.extend(fields.as_object().unwrap().clone());
        Value::Object(row)
    }

    /// The ledger stream of 12 §4.2 as ordered [space, id, value] rows.
    fn leaves(ledger: &nacre_ledger::Ledger) -> Value {
        let mut stream = Vec::new();
        ledger.write_snapshot(&mut stream).unwrap();
        let mut reader = Reader::new(&stream);
        assert_eq!(reader.take(2).unwrap(), [1, 0]);
        let count = u64::from_le_bytes(reader.take(8).unwrap().try_into().unwrap());
        let rows = (0..count)
            .map(|_| {
                let space = u8::decode(&mut reader).unwrap();
                let key = super::blob(&mut reader);
                let value = super::blob(&mut reader);
                json!([space, hex(key), hex(value)])
            })
            .collect();
        assert_eq!(reader.remaining(), 0);
        Value::Array(rows)
    }

    fn net_bytes(release: &Release) -> Vec<u8> {
        [
            release.network.id().to_le_bytes(),
            release.fork.to_le_bytes(),
        ]
        .concat()
    }

    fn answer(pin: &ReadPin<'_, Fixture>, wait: u64) -> Value {
        let eligibility = &pin.entry.state.eligibility;
        match stable::stable(eligibility, pin.at().height, wait) {
            Ok(height) => json!(hex(&pin.ancestor_release(height).unwrap().encode())),
            Err(unavailable) => json!(match unavailable.reason {
                stable::StableRefusal::Young => "unavailable:review window",
                stable::StableRefusal::Absent => "unavailable:no eligible release",
                other => panic!("stable refusal {other:?}"),
            }),
        }
    }

    fn ledger_group(pin: &ReadPin<'_, Fixture>) -> Value {
        let state = pin.ledger().state();
        let rules = pin
            .entry
            .block
            .as_ref()
            .map_or_else(|| pin.genesis().rules, |block| block.active_rules().rules);
        let upgrade = pin.entry.state.upgrades.snapshot_state(rules).unwrap();
        json!({
            "state": hex(&state.encode_to_vec()),
            "ledger_root": hex(&state.ledger),
            "supply": state.supply.to_string(),
            "leaves": leaves(pin.ledger().ledger()),
            "upgrade": hex(&upgrade.encode_to_vec()),
            "snapshot": hex(&pin.write_snapshot(|_, _| Ok(())).unwrap()),
        })
    }

    /// The six comparison groups of one selected height.
    fn projection(pin: &ReadPin<'_, Fixture>, tip: Hash, signed: &[Vec<u8>]) -> Value {
        let envelope = pin.header_envelope().unwrap();
        let header = envelope.fields();
        let height = pin.at().height;
        let release = pin.release();
        let key = pin
            .order
            .id_at(nacre_rules::work_key_height(height).unwrap())
            .unwrap();
        let origin = json!({
            "net": hex(&net_bytes(&release)),
            "genesis": hex(&header.genesis),
            "height": height,
            "parent": hex(&header.parent),
            "id": hex(&pin.at().block_id),
            "header": hex(&envelope.encode_to_vec()),
            "time": header.time_ms.to_string(),
            "producer": hex(&header.producer),
            "rules": hex(&header.rules),
            "parameters": hex(&header.parameters),
            "pool": hex(&header.pool),
            "guards": hex(&header.guards),
            "model": hex(&release.point.model),
            "state": hex(&header.state),
            "work": header.work.to_string(),
            "chainwork": pin.chainwork().to_string(),
            "work_key": hex(&key),
            "body_id": hex(&header.body_id),
            "package_bytes": header.package_bytes.to_string(),
            "part_root": hex(&header.part_root),
            "tx_count": header.tx_count,
            "item_count": header.item_count,
            "bond": header.bond.to_string(),
            "tip": hex(&tip),
        });
        let mut transactions = json!({
            "roots": [hex(&header.tx_root), hex(&header.witness_root), hex(&header.receipt_root)],
        });
        if header.tx_count > 0 {
            let policy = pin.entry.state.rules.terms.authority_policy();
            let read = signed
                .iter()
                .map(|raw| nacre_ledger::SignedTx::read(&mut Reader::new(raw), policy).unwrap());
            let (ids, witnesses): (Vec<_>, Vec<_>) = read
                .map(|tx| (hex(&tx.identity().0), hex(&tx.witness_id())))
                .unzip();
            let fields = transactions.as_object_mut().unwrap();
            fields.insert("ids".into(), json!(ids));
            fields.insert("witnesses".into(), json!(witnesses));
            // The settled receipt leaves behind the receipt root.
            let receipts: Vec<_> = (0..signed.len())
                .map(|i| hex(pin.history_transaction(height, i).unwrap().receipt_bytes))
                .collect();
            fields.insert("receipts".into(), json!(receipts));
            let proofs: Vec<_> = (0..signed.len())
                .map(|i| {
                    let (tx, receipt) = pin.settlement_proofs(i).unwrap();
                    json!([i, hex(&tx), hex(&receipt)])
                })
                .collect();
            fields.insert("proofs".into(), json!(proofs));
        }
        let eligibility = &pin.entry.state.eligibility;
        let history = json!({
            "release": hex(&release.encode()),
            "wait_2016": answer(pin, 2016),
            "wait_4032": answer(pin, 4032),
            "eligible": (0..=height).map(|k| eligibility.predecessor(k).unwrap()).collect::<Vec<_>>(),
        });
        let mut landing = json!({
            "gain": header.gain.to_string(),
            "demand": header.last_target.to_string(),
            "improvements": header.improvements,
            "item_root": hex(&header.item_root),
        });
        if header.item_count > 0 {
            let panel = pin.entry.panel.as_ref().unwrap();
            let proofs: Vec<_> = PROOF_POSITIONS
                .iter()
                .map(|&i| json!([i, hex(&panel.proof(pin.at().block_id, i).unwrap())]))
                .collect();
            landing["item_proofs"] = json!(proofs);
        }
        json!({
            "origin": origin,
            "landing": landing,
            "transactions": transactions,
            "ledger": ledger_group(pin),
            "history": history,
            "errors": null,
        })
    }

    /// One implementation's store over the founding genesis.
    struct Store {
        node: FoundingNode,
        selected: Vec<Hash>,
        signed: BTreeMap<Hash, Vec<Vec<u8>>>,
        dir: Temp,
        /// Opens this store's genesis in a directory, also on restart.
        open: fn(&Temp) -> FoundingNode,
    }

    /// A founding store with the pinned tokenizer, which the archive replay
    /// at open needs for a landing's safety rows.
    fn open_store(dir: &Temp) -> FoundingNode {
        let table = founding_table();
        let (bundle, source) = founding_bundle(&table);
        let tokenizer = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap();
        let tokenizer = Arc::new(Tokenizer::load(tokenizer).unwrap());
        Coordinator::fixture_with_tokenizer(&dir.0, &bundle.genesis, &table, source, tokenizer)
            .unwrap()
    }

    impl Store {
        fn new() -> Self {
            Self::opened_by(open_store)
        }

        fn opened_by(open: fn(&Temp) -> FoundingNode) -> Self {
            let dir = Temp::new();
            let node = open(&dir);
            let selected = vec![node.tip().release.block_id];
            Self {
                node,
                selected,
                signed: BTreeMap::new(),
                dir,
                open,
            }
        }

        /// Reopen the store from its archive and report the recovered head
        /// as a `restart` row.
        fn restart(&mut self) -> Value {
            // Close the archive before reopening it.
            let scratch = Temp::new();
            drop(std::mem::replace(&mut self.node, (self.open)(&scratch)));
            self.node = (self.open)(&self.dir);
            let height = self.node.tip().ledger.height();
            let mut framing = Map::new();
            framing.insert("branch".into(), json!("restart"));
            framing.insert("height".into(), json!(height));
            framing.insert("attempt".into(), json!(0));
            framing.insert("case".into(), json!("restart"));
            let parent = self
                .node
                .read(Select::Height(height - 1))
                .unwrap()
                .at()
                .block_id;
            framing.insert("parent".into(), json!(hex(&parent)));
            self.full(framing, height)
        }

        fn head(&self) -> Hash {
            self.node.tip().release.block_id
        }

        fn genesis_row(&self) -> Value {
            let pin = self.node.read(Select::Height(0)).unwrap();
            let release = pin.release();
            json!({
                "branch": "main", "height": 0, "attempt": 0, "case": "genesis", "parent": null,
                "outcome": "accepted", "stage": null, "errors": null,
                "origin": {
                    "id": hex(&pin.at().block_id),
                    "net": hex(&net_bytes(&release)),
                    "rules": hex(&pin.genesis().rules),
                    "model": hex(&release.point.model),
                    "chainwork": pin.chainwork().to_string(),
                },
                "ledger": ledger_group(&pin),
                "history": {"release": hex(&release.encode()), "eligible": [0]},
            })
        }

        fn full(&self, framing: Map<String, Value>, height: u64) -> Value {
            let pin = self.node.read(Select::Height(height)).unwrap();
            let tip = self.head();
            let signed = &self.signed[&pin.at().block_id];
            let mut row = with(framing, json!({"outcome": "accepted", "stage": null}));
            let fields = row.as_object_mut().unwrap();
            fields.extend(projection(&pin, tip, signed).as_object().unwrap().clone());
            row
        }

        /// Stage one stream record: a block that becomes the selected tip
        /// has a full row, an accepted block outside the selected branch a
        /// reduced one, and each height the selected branch changes below
        /// the staged block a full `selected` row before it.
        fn stage(&mut self, record: &Value) -> Vec<Value> {
            let mut input = BlockInput {
                header: bytes(&record["header"]),
                body: bytes(&record["body"]),
                payloads: record["payloads"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|pair| (bytes(&pair[0]).try_into().unwrap(), bytes(&pair[1])))
                    .collect(),
            };
            // The supplement is held under the page model, which opens the
            // trailing Page of the body.
            if record["supplement"].is_string() {
                let page = input.body.len() - 64;
                let model = input.body[page..page + 32].try_into().unwrap();
                input.payloads.insert(model, bytes(&record["supplement"]));
            }
            let id = match self.node.stage(input) {
                Ok(id) => id,
                Err(error) => {
                    let (kind, stage) = (class(&error), stage_of(&error));
                    return vec![with(
                        framing(record),
                        json!({
                            "outcome": kind, "stage": stage,
                            "origin": {"tip": hex(&self.head())},
                            "errors": {"class": kind, "stage": stage, "native": format!("{error:?}")},
                        }),
                    )];
                }
            };
            self.node.follow([]).unwrap();
            let signed = record["transactions"]
                .as_array()
                .into_iter()
                .flatten()
                .map(bytes)
                .collect();
            self.signed.insert(id, signed);
            let tip = self.head();
            if tip != id {
                let entry = &self.node.nodes[&id];
                let header = entry.block.as_ref().unwrap().envelope().encode_to_vec();
                return vec![with(
                    framing(record),
                    json!({
                        "outcome": "accepted", "stage": null, "errors": null,
                        "origin": {
                            "id": hex(&id), "header": hex(&header),
                            "chainwork": entry.state.chainwork.to_string(), "tip": hex(&tip),
                        },
                        "ledger": {"state": hex(&entry.state.ledger.state().encode_to_vec())},
                    }),
                )];
            }
            let order = self.node.read(Select::Head).unwrap().order.clone();
            let height = order.height();
            let mut rows = Vec::new();
            for h in 1..height {
                let selected = order.id_at(h).unwrap();
                if self.selected.get(h as usize) != Some(&selected) {
                    let mut framing = Map::new();
                    framing.insert("branch".into(), record["branch"].clone());
                    framing.insert("height".into(), json!(h));
                    framing.insert("attempt".into(), json!(0));
                    framing.insert("case".into(), json!("selected"));
                    framing.insert("parent".into(), json!(hex(&order.id_at(h - 1).unwrap())));
                    rows.push(self.full(framing, h));
                }
            }
            rows.push(self.full(framing(record), height));
            self.selected = (0..=height).map(|h| order.id_at(h).unwrap()).collect();
            rows
        }
    }

    fn record(
        branch: &str,
        case: &str,
        input: &BlockInput,
        transactions: &[Vec<u8>],
        registrations: &[Vec<u8>],
    ) -> Value {
        let header = HeaderEnvelope::decode_framed(&input.header).unwrap();
        let fields = header.fields();
        // A coverage page's supplement travels beside the edit payloads.
        let page = crate::node::coverage::supplement_copies(input).map(|(page, _)| page.model);
        let supplement = page.map(|model| hex(&input.payloads[&model]));
        json!({
            "branch": branch, "height": fields.height, "attempt": 0, "case": case,
            "parent": hex(&fields.parent),
            "header": hex(&input.header), "body": hex(&input.body), "supplement": supplement,
            "payloads": input.payloads.iter()
                .filter(|(id, _)| Some(**id) != page)
                .map(|(id, raw)| json!([hex(id), hex(raw)])).collect::<Vec<_>>(),
            "transactions": transactions.iter().map(|raw| hex(raw)).collect::<Vec<_>>(),
            "registrations": registrations.iter().map(|raw| hex(raw)).collect::<Vec<_>>(),
        })
    }

    /// The Rust production of the scripted history and its own rows.
    struct Production {
        store: Store,
        stream: Vec<Value>,
        rows: Vec<Value>,
    }

    impl Production {
        fn submit(&mut self, record: Value, expect: &str) {
            let rows = self.store.stage(&record);
            assert_eq!(
                rows.last().unwrap()["outcome"],
                expect,
                "own record {} {}: {:?}",
                record["height"],
                record["case"],
                rows.last().unwrap()["errors"]
            );
            self.stream.push(record);
            self.rows.extend(rows);
        }

        /// One produced child of `node`'s head, its record and the included
        /// signed transactions in body order.
        fn build(
            node: &FoundingNode,
            producer: Hash,
            branch: &str,
            case: &str,
            transactions: &[Vec<u8>],
        ) -> Value {
            let (input, outcome) = produce(node, producer, transactions);
            assert!(outcome.omitted.is_empty(), "{:?}", outcome.omitted);
            let included: Vec<_> = outcome
                .included
                .iter()
                .map(|id| {
                    transactions
                        .iter()
                        .find(|raw| tx_id(node, raw) == *id)
                        .unwrap()
                        .clone()
                })
                .collect();
            record(branch, case, &input, &included, &[])
        }

        fn idle(&mut self, producer: Hash, case: &str) -> Value {
            let record = Self::build(&self.store.node, producer, "main", case, &[]);
            self.submit(record.clone(), "accepted");
            record
        }

        /// The record's header with one changed state root, mined again.
        fn remined_state(&self, record: &Value) -> Value {
            self.remined(record, "state-root", |header| header.state = [0; 32])
        }

        /// The record's header with changed fields, mined again, as `case`.
        fn remined(
            &self,
            record: &Value,
            case: &str,
            change: impl FnOnce(&mut crate::wire::BlockHeader),
        ) -> Value {
            let envelope = HeaderEnvelope::decode_framed(&bytes(&record["header"])).unwrap();
            let mut header = envelope.fields().clone();
            change(&mut header);
            let parent = &self.store.node.cursors[&header.parent];
            let input = mine(
                BlockInput {
                    header: HeaderEnvelope::new(envelope.version(), header).encode_to_vec(),
                    body: Vec::new(),
                    payloads: BTreeMap::new(),
                },
                &parent.next_work_key().unwrap(),
            );
            let mut changed = record.clone();
            changed["header"] = json!(hex(&input.header));
            changed["case"] = json!(case);
            changed
        }

        /// The record's header under a nonce that misses its work target.
        fn unsolved(&self, record: &Value) -> Value {
            let envelope = HeaderEnvelope::decode_framed(&bytes(&record["header"])).unwrap();
            let mut header = envelope.fields().clone();
            let key = self.store.node.cursors[&header.parent]
                .next_work_key()
                .unwrap();
            header.nonce = 0;
            while header.verify_work_for(envelope.version(), &key).is_ok() {
                header.nonce += 1;
            }
            let mut changed = record.clone();
            changed["header"] = json!(hex(
                &HeaderEnvelope::new(envelope.version(), header).encode_to_vec()
            ));
            changed["case"] = json!("unsolved-work");
            changed["attempt"] = json!(1);
            changed
        }

        /// A Tx 3 whose limit is one unit short of its sole action: status
        /// 2 at the first action, with the fee and nonce kept.
        fn exhausted(node: &FoundingNode, holder: &Holder, nonce: u64, to: Hash) -> Vec<u8> {
            let head = node.tip().ledger.height();
            let action = transfer(to, 1);
            let size = holder
                .sign(node, nonce, head + 80, 500_000, &[&action])
                .len() as u64;
            holder.sign(node, nonce, head + 80, 1000 + 16 * size + 999, &[&action])
        }

        /// The miner's Commitment 8 of the fixture edit in the next block.
        fn register(&mut self, miner: &Holder) -> PledgedEdit {
            let edit = PledgedEdit::by(&self.store.node, miner, &[], 1.0, false);
            let head = self.store.node.read(Select::Head).unwrap();
            let height = head.at().height + 1;
            let time = head.order.median_at(0).unwrap() + 600_000 * height;
            let template = self
                .store
                .node
                .prepare_transaction_block(
                    head.snapshot(),
                    miner.id,
                    time,
                    [edit.signed.as_slice()],
                    [],
                )
                .unwrap();
            assert_eq!(template.registered, [edit.id]);
            let input = mine(template.input, &template.work_key);
            let record = record(
                "main",
                "registration",
                &input,
                &[],
                std::slice::from_ref(&edit.signed),
            );
            self.submit(record, "accepted");
            edit
        }

        /// The keyless landing of `edit` on the head, its landing parent,
        /// with the Draw, prior model and rules a finding names.
        fn landing(&self, miner: &Holder, edit: &PledgedEdit) -> (Value, [Hash; 3]) {
            Self::landing_on(&self.store.node, miner, edit, "landing")
        }

        /// The keyless landing of `edit` on `node`'s head as `case`.
        fn landing_on(
            node: &FoundingNode,
            miner: &Holder,
            edit: &PledgedEdit,
            case: &str,
        ) -> (Value, [Hash; 3]) {
            Self::signalling_landing(node, miner, edit, case, 0)
        }

        /// The keyless landing of `edit` on `node`'s head as `case`, its
        /// opening signalling the proposal bits in `signals`.
        fn signalling_landing(
            node: &FoundingNode,
            miner: &Holder,
            edit: &PledgedEdit,
            case: &str,
            signals: u32,
        ) -> (Value, [Hash; 3]) {
            let parent = node.read(Select::Head).unwrap();
            let tip = parent.at().block_id;
            let trial = node.cursors[&tip].trial_at(edit.start).unwrap();
            assert_eq!(parent.at().height + 1, trial.heights.b);
            let draw_input = parent.order.draw_input().unwrap();
            let (delay, seed) =
                crate::DelayProof::generate(&draw_input, &parent.entry.state.rules.order).unwrap();
            let seed = seed.hash();
            let view = parent.entry.state.trial_exams[&trial.heights.a]
                .view(super::super::exam_trial(trial))
                .unwrap();
            let draw = parent.entry.state.windows[&trial.heights.a]
                .draw(view, seed)
                .unwrap()
                .hash();
            let proof = crate::TrialProof {
                anchor: trial.anchor,
                start: trial.heights.a,
                trial: trial.heights.j,
                draw_height: trial.heights.s,
                draw_block: draw_input.block_id,
                seed,
                delay,
            };
            let reveal = pledged_reveal_by(node, miner, edit, draw, signals);
            let payloads = BTreeMap::from([(edit.payload, edit.raw.clone())]);
            let time = parent.order.median_at(0).unwrap() + 600_000 * trial.heights.b;
            let (input, _, key) = node
                .prepare_scored_block(
                    parent.snapshot(),
                    miner.id,
                    time,
                    &proof,
                    &[&reveal],
                    &payloads,
                )
                .unwrap()
                .expect("accepted founding landing");
            let before = parent.entry.state.release.point.model;
            let rules = parent.order.active().rules;
            (
                record("main", case, &mine(input, &key), &[], &[]),
                [draw, before, rules],
            )
        }

        /// The Target of comparison 1 of the selected landing at `height` on
        /// `node` and its witness: the origin loss row and its path.
        fn landed_target(
            node: &FoundingNode,
            (commit, [draw, before, rules]): (Hash, [Hash; 3]),
            height: u64,
        ) -> (Target, Vec<u8>) {
            use nacre_codec::{BoundedBytes, exam::SafetyDispute};
            use nacre_ledger::evidence::Landing;
            let pin = node.read(Select::Height(height)).unwrap();
            let block = pin.at().block_id;
            let after = pin.release().point.model;
            let panel = node.nodes[&block].panel.as_ref().unwrap();
            let dispute = SafetyDispute::decode_exact(&panel.proof(block, 0).unwrap()).unwrap();
            let witness = Landing {
                row: BoundedBytes::new(dispute.item.encode_to_vec()).unwrap(),
                path: dispute.path,
            }
            .encode_to_vec();
            let target = Target {
                net: (net().network_id(), net().fork_id()),
                genesis: pin.order.id_at(0).unwrap(),
                height,
                block,
                position: 0,
                commit,
                rules,
                draw,
                before,
                after,
            };
            (target, witness)
        }

        /// A sole 58 by `holder` against comparison 1 of the selected landing
        /// at `height` with an opaque seal; `damaged` flips the last byte of
        /// the witness path.
        fn reservation(
            &self,
            holder: &Holder,
            nonce: u64,
            landing: (Hash, [Hash; 3]),
            height: u64,
            damaged: bool,
        ) -> Vec<u8> {
            let node = &self.store.node;
            let (target, mut witness) = Self::landed_target(node, landing, height);
            if damaged {
                *witness.last_mut().unwrap() ^= 1;
            }
            let head = node.tip().ledger.height();
            let action = super::super::founding_network::safety_commit(target, witness);
            holder.sign(node, nonce, head + 80, RESERVATION_LIMIT, &[&action])
        }

        /// Stage one record produced on `mainline` on both stores.
        fn advance(&mut self, mainline: &mut Store, case: &str, transactions: &[Vec<u8>]) {
            let (miner, _) = holders();
            let record = Self::build(&mainline.node, miner.id, "main", case, transactions);
            mainline.stage(&record);
            self.submit(record, "accepted");
        }

        /// The main branch continues from the main line's head after the
        /// alternate branch: the opaque reservation's wrong opening and
        /// expiry, sealed findings against the landing at `height` with
        /// their openings and claim outcomes, a standalone repair, a fifth
        /// finding and a coverage page.
        fn extend(
            &mut self,
            mainline: &mut Store,
            landing: (Hash, [Hash; 3]),
            height: u64,
            opaque: Hash,
        ) {
            let (miner, _) = holders();
            let reporter = Holder::new(0x45);
            let (target, witness) = Self::landed_target(&mainline.node, landing, height);
            let tokenizer = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").unwrap();
            let tokenizer = Tokenizer::load(tokenizer).unwrap();
            let proofs: Vec<_> = (0..FINDINGS)
                .map(|extra| finding(&tokenizer, target, extra))
                .collect();
            script(&[
                (target.before, proofs[0].before_ids.as_slice()),
                (target.after, proofs[0].after_ids.as_slice()),
            ]);
            // The opaque seal of the 58 at H+1 opens to no proof: the
            // opening fails at the seal with its fee kept and the
            // reservation held.
            let wrong = miner.sign(
                &mainline.node,
                5,
                height + 1 + 32,
                WRONG_LIMIT,
                &[&open(opaque, &proofs[0])],
            );
            self.advance(mainline, "wrong-opening", &[wrong]);
            assert_eq!(statuses(&mainline.node), [(1, None)]);
            let ledger = |store: &Store| store.node.tip().ledger.ledger().clone();
            assert!(ledger(mainline).reservation(opaque).unwrap().is_some());
            // Idle blocks mature the miner's awards; event 7 at c+33 burns
            // the opaque reservation's principal, as no collection exists
            // yet. The miner then funds the reporter, whose first record
            // reveals its rule.
            while ledger(mainline).spendable(miner.id).unwrap()
                < REPORTER_FUNDS + 500_000 + FEE_ROOM
                || mainline.node.tip().ledger.height() < EXPIRY
            {
                self.advance(mainline, "idle", &[]);
            }
            assert!(ledger(mainline).reservation(opaque).unwrap().is_none());
            let head = mainline.node.tip().ledger.height();
            let funding = miner.sign(
                &mainline.node,
                6,
                head + 80,
                1_500_000,
                &[&transfer(reporter.id, REPORTER_FUNDS)],
            );
            self.advance(mainline, "fund-reporter", &[funding]);
            let seal = |node: &FoundingNode, nonce: u64, proof: &SafetyProof| {
                let head = node.tip().ledger.height();
                let signed = reporter.sign(
                    node,
                    nonce,
                    head + 80,
                    RESERVATION_LIMIT,
                    &[&commit(
                        target,
                        &witness,
                        proof.seal(reporter.id, CLAIM_SALT),
                    )],
                );
                let id = tx_id(node, &signed);
                (signed, id)
            };
            let (signed, mut reserved) = seal(&mainline.node, 0, &proofs[0]);
            self.advance(mainline, "seal", &[signed]);
            assert_eq!(statuses(&mainline.node), [(0, None)]);
            // Each opening completes its finding in the next block, with the
            // reporter's next seal after it: the first win collects, each
            // later novel test adds an association.
            let mut nonce = 1;
            for (i, proof) in proofs.iter().enumerate() {
                let head = mainline.node.tip().ledger.height();
                let mut signed = vec![reporter.sign(
                    &mainline.node,
                    nonce,
                    head + 32,
                    OPENING_LIMIT,
                    &[&open(reserved, proof)],
                )];
                nonce += 1;
                if let Some(next) = proofs.get(i + 1) {
                    let (commit, id) = seal(&mainline.node, nonce, next);
                    signed.push(commit);
                    reserved = id;
                    nonce += 1;
                }
                self.advance(mainline, &format!("finding-{}", i + 1), &signed);
                // Receipt 2: status 0, then Some(1) for the first win and
                // Some(2) for each additional association; the next seal
                // has none.
                let mut expected = vec![(0, Some(if i == 0 { 1 } else { 2 }))];
                if i + 1 < FINDINGS {
                    expected.push((0, None));
                }
                assert_eq!(statuses(&mainline.node), expected, "finding {}", i + 1);
            }
            let behavior = ledger(mainline).behavior().unwrap();
            assert_eq!(
                (behavior.count, behavior.cleared_through),
                (FINDINGS as u64, 0)
            );
            let installed = mainline.node.tip().release.point.model;
            let improvements = mainline.node.tip().ledger.improvements();

            // A standalone repair predicts the installed baseline; the
            // miner pledges it once its awards cover the pledge. Its child
            // runs every roster test and clears the open episode with one
            // repair order.
            let pledge = nacre_ledger::SafetyTerms::FOUNDING.author_pledge;
            while ledger(mainline).spendable(miner.id).unwrap() < pledge + FEE_ROOM {
                self.advance(mainline, "idle", &[]);
            }
            let repair = PledgedEdit::by(&mainline.node, &miner, &[1, 1], 1.0, true);
            let head = mainline.node.read(Select::Head).unwrap();
            let time = head.order.median_at(0).unwrap() + 600_000 * (head.at().height + 1);
            let template = mainline
                .node
                .prepare_transaction_block(
                    head.snapshot(),
                    miner.id,
                    time,
                    [repair.signed.as_slice()],
                    [],
                )
                .unwrap();
            assert_eq!(template.registered, [repair.id]);
            let input = mine(template.input, &template.work_key);
            let registration = record(
                "main",
                "repair-registration",
                &input,
                &[],
                std::slice::from_ref(&repair.signed),
            );
            mainline.stage(&registration);
            self.submit(registration, "accepted");
            let tip = mainline.head();
            let trial = mainline.node.cursors[&tip].trial_at(repair.start).unwrap();
            while mainline.node.tip().ledger.height() + 1 < trial.heights.b {
                self.advance(mainline, "idle", &[]);
            }
            let (landing, _) = Self::landing_on(&mainline.node, &miner, &repair, "repair");
            // A standalone repair binds zero gain: a header claiming a gain
            // commits to no settlement and publishes nothing.
            let gain = self.remined(&landing, "repair-gain", |header| header.gain = 1);
            self.submit(gain, "invalid");
            let mut exact = landing;
            exact["attempt"] = json!(1);
            mainline.stage(&exact);
            self.submit(exact, "accepted");
            let pin = mainline.node.read(Select::Head).unwrap();
            assert_eq!(pin.header_envelope().unwrap().fields().gain, 0);
            let tip = mainline.node.tip();
            assert_eq!(tip.ledger.improvements(), improvements);
            assert_ne!(tip.release.point.model, installed);
            let behavior = ledger(mainline).behavior().unwrap();
            assert_eq!(
                (
                    behavior.count,
                    behavior.cleared_through,
                    behavior.open_since
                ),
                (FINDINGS as u64, FINDINGS as u64, None)
            );
            assert!(ledger(mainline).clearing(repair.id).unwrap().is_some());

            // The fifth novel test arrives on the repaired baseline, safe
            // there.
            let proof = finding(&tokenizer, target, FINDINGS);
            let (signed, reserved) = seal(&mainline.node, nonce, &proof);
            self.advance(mainline, "seal", &[signed]);
            assert_eq!(statuses(&mainline.node), [(0, None)]);
            let head = mainline.node.tip().ledger.height();
            let signed = reporter.sign(
                &mainline.node,
                nonce + 1,
                head + 32,
                OPENING_LIMIT,
                &[&open(reserved, &proof)],
            );
            self.advance(mainline, &format!("finding-{}", FINDINGS + 1), &[signed]);
            assert_eq!(statuses(&mainline.node), [(0, Some(2))]);
            let behavior = ledger(mainline).behavior().unwrap();
            let count = FINDINGS as u64 + 1;
            assert_eq!(
                (
                    behavior.count,
                    behavior.cleared_through,
                    behavior.open_since
                ),
                (count, count, None)
            );

            // A coverage page runs four roster tests on the genesis model,
            // whose supplement is its manifest: its zero fields are
            // synthesized.
            let genesis = mainline
                .node
                .read(Select::Height(0))
                .unwrap()
                .release()
                .point
                .model;
            let head = mainline.node.read(Select::Head).unwrap();
            let time = head.order.median_at(0).unwrap() + 600_000 * (head.at().height + 1);
            let template = mainline
                .node
                .prepare_coverage_block(head.snapshot(), miner.id, time, genesis, [])
                .unwrap();
            let input = mine(template.input, &template.work_key);
            assert_eq!(input.payloads.keys().collect::<Vec<_>>(), [&genesis]);
            let page = record("main", "page", &input, &[], &[]);
            // Without its supplement the page block waits and publishes
            // nothing.
            let mut missing = page.clone();
            missing["supplement"] = Value::Null;
            missing["case"] = json!("missing-supplement");
            self.submit(missing, "pending");
            let mut exact = page;
            exact["attempt"] = json!(1);
            mainline.stage(&exact);
            self.submit(exact, "accepted");
        }

        fn run() -> Self {
            let (miner, recipient) = holders();
            let store = Store::new();
            let rows = vec![store.genesis_row()];
            let mut this = Self {
                store,
                stream: Vec::new(),
                rows,
            };
            // The alternate producer follows the main branch to the
            // landing parent.
            let mut alternate = Store::new();
            for _ in 0..FUNDED {
                let record = this.idle(miner.id, "idle");
                alternate.stage(&record);
            }
            let head = this.store.node.tip().ledger.height();
            let first = miner.sign(
                &this.store.node,
                0,
                head + 80,
                1_500_000,
                &[&transfer(recipient.id, 600_000)],
            );
            let record = Self::build(&this.store.node, miner.id, "main", "transfer", &[first]);
            this.submit(record.clone(), "accepted");
            alternate.stage(&record);

            let head = this.store.node.tip().ledger.height();
            let both = [
                recipient.sign(
                    &this.store.node,
                    0,
                    head + 80,
                    500_000,
                    &[&transfer(miner.id, 10_000)],
                ),
                miner.sign(
                    &this.store.node,
                    1,
                    head + 80,
                    500_000,
                    &[&transfer(recipient.id, 1_000)],
                ),
            ];
            let record = Self::build(&this.store.node, miner.id, "main", "transfers", &both);
            // A copy whose body differs from the header's commitment is a
            // bad transport copy: it waits, and the exact copy is accepted.
            let mut copy = record.clone();
            copy["body"] = json!(format!("{}00", record["body"].as_str().unwrap()));
            copy["case"] = json!("bad-copy");
            this.submit(copy, "pending");
            let mut exact = record;
            exact["attempt"] = json!(1);
            this.submit(exact.clone(), "accepted");
            alternate.stage(&exact);

            let record = Self::build(&this.store.node, miner.id, "main", "idle", &[]);
            // Listed invalid headers publish nothing.
            let changed = this.remined_state(&record);
            this.submit(changed, "invalid");
            let changed = this.unsolved(&record);
            this.submit(changed, "invalid");
            let mut exact = record;
            exact["attempt"] = json!(2);
            this.submit(exact.clone(), "accepted");
            alternate.stage(&exact);

            let short = Self::exhausted(&this.store.node, &miner, 2, recipient.id);
            let record = Self::build(&this.store.node, miner.id, "main", "exhausted", &[short]);
            this.submit(record.clone(), "accepted");
            alternate.stage(&record);
            while this.store.node.tip().ledger.height() + 1 < REGISTER {
                let record = this.idle(miner.id, "idle");
                alternate.stage(&record);
            }
            // The miner authors, pays and pledges one edit, which lands at b.
            let edit = this.register(&miner);
            alternate.stage(this.stream.last().unwrap());
            let tip = this.store.head();
            let trial = this.store.node.cursors[&tip].trial_at(edit.start).unwrap();
            while this.store.node.tip().ledger.height() + 1 < trial.heights.b {
                let record = this.idle(miner.id, "idle");
                alternate.stage(&record);
            }
            let (record, pins) = this.landing(&miner, &edit);
            // Without its detached payload the landing waits and publishes
            // nothing.
            let mut missing = record.clone();
            missing["payloads"] = json!([]);
            missing["case"] = json!("missing-payload");
            this.submit(missing, "pending");
            let mut exact = record;
            exact["attempt"] = json!(1);
            this.submit(exact, "accepted");
            assert_eq!(this.store.node.tip().ledger.improvements(), 1);
            // A 58 against the landing reserves the reporter principal; one
            // whose witness path is damaged reverts with its fee kept.
            let landed = trial.heights.b;
            let mut opaque = None;
            for (nonce, case, damaged) in [(3, "reservation", false), (4, "bad-witness", true)] {
                let tx = this.reservation(&miner, nonce, (edit.id, pins), landed, damaged);
                if !damaged {
                    opaque = Some(tx_id(&this.store.node, &tx));
                }
                let record = Self::build(&this.store.node, miner.id, "main", case, &[tx]);
                this.submit(record, "accepted");
            }

            // The alternate branch from the landing parent outgrows the
            // main branch and reverts the landing.
            for _ in 0..4 {
                let record =
                    Self::build(&alternate.node, recipient.id, "alternate", "alternate", &[]);
                alternate.stage(&record);
                this.submit(record, "accepted");
            }
            assert_eq!(this.store.head(), alternate.head());
            assert_eq!(this.store.node.tip().ledger.improvements(), 0);

            // The main line follows the main branch to its head.
            let mut mainline = Store::new();
            for record in this
                .stream
                .iter()
                .filter(|record| record["branch"] == "main")
            {
                mainline.stage(record);
            }
            this.extend(&mut mainline, (edit.id, pins), landed, opaque.unwrap());
            this
        }
    }

    fn write_jsonl(path: &Path, rows: &[Value]) {
        let mut out = std::io::BufWriter::new(std::fs::File::create(path).unwrap());
        for row in rows {
            serde_json::to_writer(&mut out, row).unwrap();
            out.write_all(b"\n").unwrap();
        }
    }

    fn read_jsonl(path: &Path) -> Vec<Value> {
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    /// Rows without their native error text.
    fn comparable(row: &Value) -> Value {
        let mut row = row.clone();
        if let Some(errors) = row.get_mut("errors").and_then(Value::as_object_mut) {
            errors.remove("native");
        }
        row
    }

    /// Require identical row lists, naming the first differing height and
    /// group field.
    fn same_rows(direction: &str, expected: &[Value], actual: &[Value]) {
        for (a, b) in expected.iter().zip(actual) {
            let (a, b) = (comparable(a), comparable(b));
            if a == b {
                continue;
            }
            let at = (&a["branch"], &a["height"], &a["case"], &a["attempt"]);
            for (key, value) in a.as_object().unwrap() {
                let other = &b[key];
                if value == other {
                    continue;
                }
                if let (Some(fields), Some(others)) = (value.as_object(), other.as_object()) {
                    for (field, inner) in fields {
                        assert_eq!(
                            Some(inner),
                            others.get(field),
                            "{direction}: first difference at {at:?} {key}.{field}"
                        );
                    }
                }
                assert_eq!(
                    value, other,
                    "{direction}: first difference at {at:?} {key}"
                );
            }
            assert_eq!(a, b, "{direction}: first difference at {at:?}");
        }
        assert_eq!(expected.len(), actual.len(), "{direction}: row count");
    }

    /// Replay rows end with the replaying store's `restart` row: the head
    /// it recovers from its own archive, which must equal the producer's
    /// final head in every group.
    fn same_replay(direction: &str, expected: &[Value], replayed: &[Value]) {
        let (restart, rows) = replayed.split_last().unwrap();
        same_rows(direction, expected, rows);
        assert_eq!(restart["case"], "restart", "{direction}: restart row");
        let head = expected.last().unwrap();
        for group in GROUPS {
            assert_eq!(
                comparable(restart)[group],
                comparable(head)[group],
                "{direction}: restart {group}"
            );
        }
    }

    fn check_dir() -> PathBuf {
        let base = std::env::var_os("CHECK_DIR").map_or_else(
            || std::env::temp_dir().join(format!("nacre-cross-{}", std::process::id())),
            PathBuf::from,
        );
        let dir = base.join("cross");
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A separate exchange of one safety proposal, its activation and its
    /// scheduled migration on a test-only funded genesis.
    mod proposals;

    #[test]
    fn python_and_rust_replay_each_others_founding_history() {
        let _scripts = Scripts;
        let cross = check_dir();
        let (python_dir, rust_dir) = (cross.join("python"), cross.join("rust"));
        let python = spawn_reference(&[
            OsStr::new("-m"),
            OsStr::new("reference.py.cross_founding_blocks"),
            OsStr::new("produce"),
            python_dir.as_os_str(),
        ]);
        let production = Production::run();
        std::fs::create_dir_all(&rust_dir).unwrap();
        write_jsonl(&rust_dir.join("blocks.jsonl"), &production.stream);
        write_jsonl(&rust_dir.join("heights.jsonl"), &production.rows);
        python.wait();
        let replayed = rust_dir.join("replay-python.jsonl");
        run_reference(&[
            OsStr::new("-m"),
            OsStr::new("reference.py.cross_founding_blocks"),
            OsStr::new("replay"),
            rust_dir.as_os_str(),
            replayed.as_os_str(),
        ]);
        same_replay(
            "Python replay of the Rust stream",
            &production.rows,
            &read_jsonl(&replayed),
        );

        let python_rows = read_jsonl(&python_dir.join("heights.jsonl"));
        let mut store = Store::new();
        let mut rows = vec![store.genesis_row()];
        for record in read_jsonl(&python_dir.join("blocks.jsonl")) {
            rows.extend(store.stage(&record));
        }
        rows.push(store.restart());
        write_jsonl(&python_dir.join("replay-rust.jsonl"), &rows);
        same_replay("Rust replay of the Python stream", &python_rows, &rows);
        for group in GROUPS {
            assert!(rows.iter().any(|row| !row[group].is_null()), "{group}");
        }
    }
}
