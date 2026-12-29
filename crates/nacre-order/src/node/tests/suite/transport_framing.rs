use super::super::*;
use nacre_codec::{ListProof, VarU64};
use nacre_edit::{Declaration, Mode, Region, Span, Use};
use nacre_ledger::AuthorityContent;
use nacre_p2p::{
    Channel, Data, DisputedHistory, Download, Inv, Part, Payload, Route, SidecarMessage,
    gossip::{gossip_id, transport_hasher},
    message::{decode_sidecar, encode_sidecar},
};
use nacre_rules::{admission::CommitmentCore, capacity::Exponents, trials::TrainingVersion};
use nacre_store::Layout;

const SKIPPED: &[u8] =
    include_bytes!("../../../../../../sidecar/test/fixtures/skipped-registration.body");
const SKIPPED_HEADER: &[u8] =
    include_bytes!("../../../../../../sidecar/test/fixtures/transport-framing-skipped.header");
const ENROLLED: &[u8] =
    include_bytes!("../../../../../../sidecar/test/fixtures/transport-framing-enrolled.body");
const ENROLLED_HEADER: &[u8] =
    include_bytes!("../../../../../../sidecar/test/fixtures/transport-framing-enrolled.header");
const PEER: Hash = [12; 32];

fn inventory(route: Route, kind: u8, bytes: &[u8]) -> Inv {
    let id = if let Some(mut transport) = transport_hasher(kind) {
        transport.update(bytes);
        transport.finalize()
    } else {
        gossip_id(route.net, kind, bytes).unwrap()
    };
    Inv {
        net: route.net,
        kind,
        id,
        length: bytes.len() as u64,
    }
}

fn downloaded(route: Route, inv: Inv, bytes: &[u8]) -> Download {
    let mut download =
        Download::new(route, PEER, inv.kind, inv.id, Some(inv.length), inv.length).unwrap();
    let get = download.get(1, 0).unwrap();
    let reply = SidecarMessage::FetchResult {
        route,
        peer: PEER,
        data: Data {
            get,
            total: inv.length,
            content: Some(Part::new(bytes.to_vec()).unwrap()),
        },
    };
    download.accept(get, reply).unwrap();
    download
}

fn inline(route: Route, inv: Inv, bytes: &[u8], family: &str) -> Option<Payload> {
    let channel = Channel::new(format!(
        "nacre/{}/{}/{family}",
        route.net.network, route.net.fork
    ))
    .unwrap();
    let payload = Payload::announce(&channel, inv, Some(bytes), 4_194_304).ok()?;
    let message = SidecarMessage::Deliver {
        channel,
        from_peer: PEER,
        payload: payload.clone(),
    };
    assert_eq!(
        decode_sidecar(&encode_sidecar(0, &message).unwrap())
            .unwrap()
            .message,
        message,
    );
    Some(payload)
}

fn route(header: &BlockHeader) -> Route {
    Route {
        net: nacre_p2p::Net {
            network: header.network,
            fork: header.fork,
        },
        genesis: header.genesis,
    }
}

fn retained(
    header_wire: &[u8],
    header: &BlockHeader,
    bytes: &[u8],
    evidence: &[u8],
    kind: u8,
) -> DisputedHistory {
    let route = route(header);
    let inv = inventory(route, 6, bytes);
    assert_eq!(inv.id, header.body_id);
    assert_eq!(
        inline(route, inv, bytes, "blocks").unwrap().inline(),
        Some(bytes)
    );
    let head = inventory(route, 5, header_wire);
    assert_eq!(
        downloaded(route, inv, bytes).finish().unwrap().as_deref(),
        Some(bytes)
    );

    let mut history = DisputedHistory::new(route, head.id).unwrap();
    assert!(history.stage(downloaded(route, head, header_wire)).unwrap());
    history.expect_body(inv.id).unwrap();
    let evidence_inv = inventory(route, kind, evidence);
    history.expect_evidence(evidence_inv).unwrap();
    assert!(
        history
            .stage(downloaded(route, evidence_inv, evidence))
            .unwrap()
    );
    let mut wrong = bytes.to_vec();
    *wrong.last_mut().unwrap() = 1;
    assert_eq!(
        history.stage(downloaded(route, inv, &wrong)),
        Err(nacre_codec::Error::InvalidValue("disputed history digest"))
    );
    assert_eq!(history.resolve(|_, _, _| Ok::<_, ()>(Some(()))), Ok(None));
    assert!(history.stage(downloaded(route, inv, bytes)).unwrap());
    assert_eq!(
        history.stage(downloaded(route, inv, &wrong)),
        Err(nacre_codec::Error::InvalidValue("disputed history digest"))
    );
    history
}

#[test]
fn mined_registrations_survive_transport_and_owner_replay() {
    assert_eq!((SKIPPED.len(), ENROLLED.len()), (5632, 5729));
    for (header_wire, bytes, enrolled) in [
        (SKIPPED_HEADER, SKIPPED, false),
        (ENROLLED_HEADER, ENROLLED, true),
    ] {
        let header = BlockHeader::decode_exact(header_wire).unwrap();
        // These are rowless blocks. A v1 evidence marker completes the transport
        // triplet. This test exercises registration replay, with no dispute verdict.
        let history = retained(header_wire, &header, bytes, &[1, 0], 64);
        let dir = Temp::new();
        let mut node = dir.current_node();
        let origin = node.tip().release.block_id;
        let id = history
            .resolve(|head, body, _| {
                let input = BlockInput {
                    header: head.to_vec(),
                    body: body.to_vec(),
                    payloads: BTreeMap::new(),
                };
                assert_eq!(node.retain_sibling(input.clone()).unwrap(), header.id());
                assert_eq!(node.tip().release.block_id, origin);
                node.stage(input).map(Some)
            })
            .unwrap()
            .unwrap();
        let stored = &node.nodes[&id].state.registered;
        let prior = &node.nodes[&header.parent].state.registered;
        assert_eq!(stored.len(), prior.len() + usize::from(enrolled));
        let registration = &bytes[3..bytes.len() - 4];
        if enrolled {
            let id = h(HashContext::Commit, registration);
            assert!(stored.iter().any(|entry| entry.id == id));
            assert!(prior.iter().all(|entry| entry.id != id));
        } else {
            let parsed = CommitmentCore::decode_prefix::<nacre_codec::Error>(
                &mut Reader::new(registration),
                |r| r.take(13).map(|_| ()),
            )
            .unwrap();
            assert_eq!(parsed.declaration, &[2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        }
        let route = route(&header);
        assert_eq!(
            inline(
                route,
                inventory(route, 8, registration),
                registration,
                "commits"
            )
            .is_some(),
            enrolled
        );
    }
}

#[test]
fn active_sibling_uses_bulk_evidence_and_selected_owner_grammar() {
    let mut header = BlockHeader::decode_exact(SKIPPED_HEADER).unwrap();
    let mut body = SKIPPED.to_vec();
    body[0] = 7;
    body[3] = 7;
    header.body_id = h(HashContext::BlockBody, &body);
    let mut header_wire = header.encode_to_vec();
    header_wire[0] = 7;
    let route = route(&header);
    let target = inventory(route, 5, &header_wire);
    let inv = inventory(route, 6, &body);
    inv.check_historical_copy(route, route.net, TrainingVersion::Active, &body)
        .unwrap();
    assert!(
        inv.check_historical_copy(route, route.net, TrainingVersion::Prepared, &body)
            .is_err()
    );

    // A context-free bulk frame for an active generated row. Its ancestry and
    // path are checked by the owner after transport.
    let mut evidence = 3u16.encode_to_vec();
    evidence.extend(target.id);
    1u64.encode(&mut evidence);
    1544u64.encode(&mut evidence);
    evidence.push(25);
    0u32.encode(&mut evidence);
    evidence.extend([0; 18]);
    for _ in 0..2 {
        VarU64(512).encode(&mut evidence);
        evidence.extend([0; 512 * 4]);
    }
    ListProof::build(&vec![[0; 32]; 2104], 1544)
        .unwrap()
        .encode(&mut evidence);
    let proof = inventory(route, 70, &evidence);
    assert!(proof.length > 2648);
    assert!(
        inline(route, proof, &evidence, "disputes")
            .unwrap()
            .inline()
            .is_none()
    );
    let history = retained(&header_wire, &header, &body, &evidence, 70);
    assert_eq!(
        history.resolve(|head, wire, claim| {
            assert_eq!(
                (head, wire, claim),
                (header_wire.as_slice(), body.as_slice(), evidence.as_slice())
            );
            Ok::<_, ()>(Some(()))
        }),
        Ok(Some(()))
    );
}

fn writes(count: u32) -> Declaration {
    Declaration {
        rebase: false,
        layout_version: 0,
        changes: Vec::new(),
        uses: (0..count)
            .map(|index| {
                let lo = u32::from_le_bytes(index.to_be_bytes());
                Use {
                    mode: Mode::Write,
                    region: Region {
                        tensor_id: 0,
                        slot: None,
                        axes: vec![Span { lo, hi: lo + 1 }],
                    },
                    expected: 0,
                }
            })
            .collect(),
    }
}

fn with_declaration(core: CommitmentCore<'_>, declaration: &[u8], auth: &[u8]) -> Vec<u8> {
    let mut wire = CommitmentCore {
        declaration,
        ..core
    }
    .wire();
    wire.extend(auth);
    wire
}

#[test]
fn scaled_registration_uses_and_minimum_commitment() {
    let header = BlockHeader::decode_exact(SKIPPED_HEADER).unwrap();
    let route = route(&header);
    let dir = Temp::new();
    let node = dir.current_node();
    let prior = node.prefix(header.parent).unwrap();
    let (_, start) = prior.opening().unwrap();
    let rules = &node.env.rules;
    let caps = rules.terms.authority_policy().caps;
    let mut reader = Reader::new(&SKIPPED[3..SKIPPED.len() - 4]);
    let core = CommitmentCore::decode_prefix::<nacre_codec::Error>(&mut reader, |r| {
        r.take(13).map(|_| ())
    })
    .unwrap();
    let auth = AuthorityContent::read(&mut reader, caps).unwrap();
    assert!(!bool::decode(&mut reader).unwrap());
    let mut auth = auth.to_nbe(caps).unwrap();
    auth.push(0);

    let one = rules.scaled_limits(Exponents::default());
    let model = node.model().unwrap();
    let mut minimal = writes(1);
    minimal.uses[0].region.tensor_id = model
        .manifest()
        .geometries()
        .position(|(name, _)| name == "norm.weight")
        .unwrap() as u64;
    minimal
        .check(
            &model,
            nacre_edit::TrialContext {
                anchor: *model.release(),
                rules: core.rules,
                start: start.context.start,
                trial: start.context.trial,
                first_inclusion: start.heights.first_use,
                last_inclusion: start.heights.landing,
            },
            &one,
        )
        .unwrap();
    let declaration = minimal.encode(&one).unwrap();
    assert_eq!(declaration.len(), 40);
    let record = with_declaration(core, &declaration, &auth);
    assert_eq!(record.len(), 5652);
    assert!(inline(route, inventory(route, 8, &record), &record, "commits").is_some());

    let four = rules.scaled_limits(Exponents {
        registration: 2,
        ..Exponents::default()
    });
    for count in [65_535, 65_536, 65_537, 131_071, 131_072, 131_073] {
        let declaration = writes(count).encode(&four).unwrap();
        let mut wire = vec![6, 0, 1];
        wire.extend(with_declaration(core, &declaration, &auth));
        wire.extend([0; 4]);
        let inv = inventory(route, 6, &wire);
        assert_eq!(
            inline(route, inv, &wire, "blocks").unwrap().inline(),
            Some(wire.as_slice())
        );
        let mut header = header.clone();
        header.body_id = inv.id;
        header.package_bytes = inv.length;
        let limits = rules
            .order
            .capacity()
            .wire_limits(Exponents::default(), [0]);
        for exponent in [0, 1, 2] {
            let start = nacre_rules::admission::RegistrationStart {
                frozen: Exponents {
                    registration: exponent,
                    ..start.frozen
                },
                ..start
            };
            let starts = BTreeMap::from([(start.context.start, start)]);
            let framed = body::Body::read_sibling(&wire, &header, rules, &starts, limits, 1, false);
            match framed {
                Err(Failure::Model(nacre_store::Error::Limit("list or byte count"))) => {
                    assert!(count > 131_072 << exponent);
                }
                Ok(body) => {
                    assert!(count <= 131_072 << exponent);
                    let parsed = body.registrations[0].declaration;
                    assert_eq!(parsed.uses.len(), count as usize);
                    assert_eq!(
                        parsed.decode(&rules.scaled_limits(start.frozen)).is_ok(),
                        count <= 65_536 << exponent
                    );
                }
                Err(other) => panic!("unexpected registration framing error: {other:?}"),
            }
        }
        let unknown = BTreeMap::from([(start.context.start + 1, start)]);
        assert!(matches!(
            body::Body::read(&wire, &header, rules, &unknown, limits, 1),
            Err(Failure::Invalid("registration start"))
        ));
    }
}
