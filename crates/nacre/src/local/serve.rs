//! The daemon's serving owner (11 §§2 and 6, 12 §3 publication and custody).
//!
//! Peers locate, fetch and prove this node's retained checked history. The
//! owner answers Locate from the selected checked branch, Get with the owner
//! copies of its blocks (header, body, edit payloads and, on a founding
//! domain, the Manifest and Chunk records of a coverage page supplement), and
//! Find with the following bulk Gets for package part proofs (71) and
//! comparison proofs (72). It advertises only what it can serve. A Locate
//! page ends before the first selected block whose retained input is
//! missing, an absent object or proof is answered as absent, and an offer is
//! withdrawn once its branch is replaced or it expires. While the node stops advancing on a finality
//! conflict, or is stopping, nothing is advertised. Each answer takes the
//! writer only for its read and is sent outside the admission section.

use std::{
    collections::{HashMap, VecDeque, hash_map::Entry},
    ops::Range,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, RecvTimeoutError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use nacre_codec::{Hash, HashContext};
use nacre_order::node::{Coordinator, Failure, ReadPin, Select, coverage};
use nacre_p2p::{Control, Data, DataProtocol, Find, Get, Locate, Part, Route};
use nacre_scorer::allowance::{Amounts, Meter, ResourceKind};

use crate::{
    failure::Failure as Startup,
    proofs::{Disputes, KIND as DISPUTE, comparison, parts},
    status::Objects,
};

use super::{
    admit::Admission,
    daemon::Node,
    manifest::schema::Code,
    network::{Inbound, Network},
    relay,
};

/// Owner copies of a block: header, body and edit payload (11 §6).
const HEADER: u8 = 5;
const BODY: u8 = 6;
const PAYLOAD: u8 = 20;
/// The owner copies of a coverage page supplement: its Chunk records and
/// target Manifest (16 Coverage and availability).
const CHUNK: u8 = 16;
const MANIFEST: u8 = 17;
/// The kinds this owner serves, in Hello order. Pending signed items come
/// from the relay pool (11 §2.2).
pub(super) const KINDS: [u8; 9] = [
    HEADER,
    BODY,
    CHUNK,
    MANIFEST,
    PAYLOAD,
    DISPUTE,
    parts::KIND,
    comparison::KIND,
    relay::KIND,
];

/// The served kinds a domain's protocol enables, in Hello order. A founding
/// domain advertises the same owner copies and proofs on `nacre-data/8`,
/// none of them the disabled bridge kind, and the supplement owners of its
/// coverage pages. An earlier domain has no pages and keeps its kinds.
pub(super) fn kinds(protocol: DataProtocol) -> Vec<u8> {
    KINDS
        .into_iter()
        .filter(|&kind| {
            protocol.enabled(kind)
                && (protocol == DataProtocol::Founding || !matches!(kind, CHUNK | MANIFEST))
        })
        .collect()
}

const POLL: Duration = Duration::from_millis(100);
/// New selected blocks indexed per answer. Later blocks are advertised by
/// later answers, so one request never holds the writer for a long walk.
const INDEX_STEP: u64 = 1024;
/// Proof offers kept for their bulk Gets. The oldest is withdrawn first.
const OFFERS: usize = 32;
/// An offer unused this long is withdrawn. The sidecar retires an incoming
/// request after 20 s, so a requester's next part arrives well before.
const OFFER_TTL: Duration = Duration::from_secs(60);
/// Encoded proof bytes held for outstanding offers and their parts.
const RESERVED: u64 = 64 * 1024 * 1024;

/// A claim needs the live serving path for every package through the point.
/// Building part zero reads and checks the whole package. It also exercises
/// the largest part and longest proof against the serving allowances.
pub(super) fn available(node: &Node, point: &ReadPin<'_>, split: Option<Hash>) -> bool {
    let Some(hello) = node.16.local() else {
        return false;
    };
    let at = point.at();
    if hello.split != split
        || (at.network, at.fork) != (hello.route.net.network, hello.route.net.fork)
        || selected(node, hello.route).is_none()
    {
        return false;
    }
    let reservations = parts::Reservations::new(RESERVED);
    (1..=at.height).all(|height| {
        let Ok(block) = node.0.read_on(point.snapshot(), Select::Height(height)) else {
            return false;
        };
        let query = Find {
            request: 1,
            kind: parts::KIND,
            anchor: block.at().block_id,
            key: [0; 32],
            index: 0,
        };
        let Ok((
            Control::Found {
                item: Some(item), ..
            },
            Some(offer),
        )) = parts::find(
            hello.route,
            &block,
            query,
            &mut part_allowance(),
            &reservations,
        )
        else {
            return false;
        };
        Get::from_inventory(1, item, 0).is_ok_and(|get| {
            offer
                .data(hello.route, &block, get, &mut part_allowance())
                .is_ok()
        })
    }) && node.16.serving()
}

/// The selected branch, unless nothing may be advertised.
fn selected(node: &Node, route: Route) -> Option<ReadPin<'_>> {
    if !serving(node) {
        return None;
    }
    let pin = node.0.read(Select::Head).ok()?;
    let at = pin.at();
    (pin.genesis().hash() == route.genesis
        && at.network == route.net.network
        && at.fork == route.net.fork)
        .then_some(pin)
}

/// The data protocol of the attached domain. Without a transport attached,
/// nothing is negotiated and the origin protocol applies.
fn protocol(node: &Node) -> DataProtocol {
    node.16
        .local()
        .map_or(DataProtocol::Origin, |hello| hello.protocol)
}

/// Selected checked blocks this node can serve, by height, and the owner
/// copies their retained inputs hold.
#[derive(Default)]
struct Index {
    /// Block IDs by height, genesis at zero, through the last block whose
    /// retained input is complete.
    ids: Vec<Hash>,
    /// The lowest selected height whose input holds each owner copy.
    objects: HashMap<(u8, Hash), u64>,
    /// Where a supplement owner copy lies: the page model its input keeps
    /// the supplement under, and the copy's bytes there.
    supplements: HashMap<(u8, Hash), (Hash, Range<usize>)>,
}

impl Index {
    /// Follow the branch `pin` selects. A replaced suffix is forgotten and
    /// blocks after a missing input stay unadvertised.
    fn sync(&mut self, node: &Coordinator<Objects>, pin: &ReadPin<'_>) {
        let head = pin.at().height;
        // Block IDs commit to their parents: a matching top keeps the prefix.
        let mut keep = self.ids.len();
        while keep > 0 {
            let height = keep as u64 - 1;
            if height <= head
                && pin
                    .ancestor(height)
                    .is_ok_and(|at| at.block_id == self.ids[keep - 1])
            {
                break;
            }
            keep -= 1;
        }
        if keep < self.ids.len() {
            self.ids.truncate(keep);
            self.objects.retain(|_, height| *height < keep as u64);
            let objects = &self.objects;
            self.supplements.retain(|key, _| objects.contains_key(key));
        }
        let snapshot = pin.snapshot();
        let start = self.ids.len() as u64;
        let end = head.min(start.saturating_add(INDEX_STEP));
        for height in start..=end {
            let Ok(at) = pin.ancestor(height) else {
                return;
            };
            if height > 0 {
                let Ok(block) = node.read_on(snapshot, Select::At(at)) else {
                    return;
                };
                let (Some(header), Ok(input)) = (block.header(), block.inputs()) else {
                    // Missing data: stop advertising here.
                    return;
                };
                let body = header.body_id;
                // A page's supplement is no edit payload: it is served as
                // its Manifest and Chunk owner copies.
                let page = coverage::supplement_copies(&input);
                let supplement = page.as_ref().map(|(page, _)| page.model);
                for key in [(HEADER, at.block_id), (BODY, body)].into_iter().chain(
                    input
                        .payloads
                        .keys()
                        .filter(|&&id| Some(id) != supplement)
                        .map(|id| (PAYLOAD, *id)),
                ) {
                    self.objects.entry(key).or_insert(height);
                }
                if let Some((page, copies)) = page {
                    for copy in copies {
                        let kind = if copy.context == HashContext::Manifest {
                            MANIFEST
                        } else {
                            CHUNK
                        };
                        if let Entry::Vacant(entry) = self.objects.entry((kind, copy.id)) {
                            entry.insert(height);
                            self.supplements
                                .insert((kind, copy.id), (page.model, copy.range));
                        }
                    }
                }
            }
            self.ids.push(at.block_id);
        }
    }

    fn id(&self, height: u64) -> Option<Hash> {
        self.ids.get(usize::try_from(height).ok()?).copied()
    }
}

enum Proof {
    Part(Box<parts::Offer<'static>>),
    Comparison(Box<comparison::Offer>),
}

/// One Found answer's bytes, bound to the asking peer and child.
struct Offered {
    peer: Hash,
    generation: u64,
    /// The Find selector without its request number.
    selector: (u8, Hash, Hash, u64),
    id: Hash,
    expires: Instant,
    proof: Proof,
}

/// Answers for one checked domain. Holds no node reference between answers.
pub(super) struct Owner {
    route: Route,
    index: Index,
    offers: VecDeque<Offered>,
    reservations: &'static parts::Reservations,
    responses: Meter,
    comparison_pages: Option<comparison::PageCache>,
    /// A stopped clock that a test moves. Every other build reads the
    /// monotonic clock.
    #[cfg(test)]
    clock: Option<Instant>,
}

impl Owner {
    pub(super) fn new(route: Route) -> Self {
        // One shared reservation for the daemon's lifetime. Each offer
        // returns its bytes when withdrawn.
        let reservations = Box::leak(Box::new(parts::Reservations::new(RESERVED)));
        Self {
            route,
            index: Index::default(),
            offers: VecDeque::new(),
            reservations,
            responses: Meter::new(
                Amounts::default().with(ResourceKind::HostBytes, u128::from(RESERVED)),
                Default::default(),
            ),
            comparison_pages: None,
            #[cfg(test)]
            clock: None,
        }
    }

    fn now(&self) -> Instant {
        #[cfg(test)]
        if let Some(now) = self.clock {
            return now;
        }
        Instant::now()
    }

    /// Answer as if the time were `now` until the clock is moved again, so
    /// a slow host does not expire an offer that a test still uses.
    #[cfg(test)]
    pub(super) fn set_clock(&mut self, now: Instant) {
        self.clock = Some(now);
    }

    /// The first shared point and its checked successors. An empty page
    /// when nothing is shared or nothing may be advertised.
    pub(super) fn locate(&mut self, node: &Node, query: &Locate) -> Option<Control> {
        let pin = selected(node, self.route);
        if let Some(pin) = &pin {
            self.index.sync(&node.0, pin);
        } else {
            self.index = Index::default();
        }
        let index = &self.index;
        query
            .reply(self.route, |height| index.id(height))
            .ok()
            .map(Control::Page)
    }

    /// One part of an owner copy or of an offered proof, or absent.
    pub(super) fn get(&mut self, node: &Node, peer: Hash, generation: u64, get: Get) -> Data {
        let now = self.now();
        self.expire(now);
        let data = match get.kind {
            HEADER | BODY | PAYLOAD | CHUNK | MANIFEST => self.copy(node, get),
            parts::KIND | comparison::KIND => self.bulk(node, peer, generation, get, now),
            relay::KIND => selected(node, self.route).and_then(|_| node.16.relay_pool().copy(get)),
            _ => None,
        };
        data.unwrap_or(Data {
            get,
            total: 0,
            content: None,
        })
    }

    fn copy(&mut self, node: &Node, get: Get) -> Option<Data> {
        let pin = selected(node, self.route)?;
        self.index.sync(&node.0, &pin);
        let height = *self.index.objects.get(&(get.kind, get.id))?;
        let at = pin.ancestor(height).ok()?;
        let block = node.0.read_on(pin.snapshot(), Select::At(at)).ok()?;
        let input = block.inputs().ok()?;
        let raw = match get.kind {
            HEADER => input.header.as_slice(),
            BODY => input.body.as_slice(),
            CHUNK | MANIFEST => {
                let (model, range) = self.index.supplements.get(&(get.kind, get.id))?;
                input.payloads.get(model)?.get(range.clone())?
            }
            _ => input.payloads.get(&get.id)?.as_slice(),
        };
        // A founding domain serves only founding selectors.
        protocol(node).check_object(get.kind, raw).ok()?;
        slice(get, raw)
    }

    fn bulk(
        &mut self,
        node: &Node,
        peer: Hash,
        generation: u64,
        get: Get,
        now: Instant,
    ) -> Option<Data> {
        selected(node, self.route)?;
        let position = self.offers.iter().position(|offered| {
            (offered.peer, offered.generation, offered.id) == (peer, generation, get.id)
        })?;
        let offered = &mut self.offers[position];
        let data = match &offered.proof {
            Proof::Part(offer) => node
                .0
                .read_package_block(offered.selector.1)
                .and_then(|pin| {
                    offer
                        .data(self.route, &pin, get, &mut part_allowance())
                        .map(|bulk| bulk.data().clone())
                }),
            Proof::Comparison(offer) => offer
                .data(&node.0, self.route, get, &mut comparison_allowance())
                .map(|bulk| bulk.data().clone()),
        };
        match data {
            Ok(data) => {
                offered.expires = now + OFFER_TTL;
                Some(data)
            }
            Err(Failure::WrongBranch | Failure::NotFound) => {
                // The branch was replaced: withdraw the stale offer.
                self.offers.remove(position);
                None
            }
            Err(_) => None,
        }
    }

    /// One Found answer. A proof this node holds is offered to that peer for
    /// its bulk Gets. Otherwise, or when nothing may be advertised, absent.
    pub(super) fn find(
        &mut self,
        node: &Node,
        peer: Hash,
        generation: u64,
        query: Find,
    ) -> Control {
        let absent = Control::Found { query, item: None };
        let now = self.now();
        self.expire(now);
        if selected(node, self.route).is_none() {
            return absent;
        }
        // Make room first: each offer holds its reservation until withdrawn.
        // A repeated Find replaces the same peer's earlier offer.
        let selector = (query.kind, query.anchor, query.key, query.index);
        self.offers.retain(|offered| {
            (offered.peer, offered.generation, offered.selector) != (peer, generation, selector)
        });
        while self.offers.len() >= OFFERS {
            self.offers.pop_front();
        }
        let served = match query.kind {
            parts::KIND => parts::serve(
                self.route,
                &node.0,
                query,
                &mut part_allowance(),
                self.reservations,
            )
            .map(|(found, offer)| (found, offer.map(|offer| Proof::Part(Box::new(offer))))),
            comparison::KIND => comparison::serve_cached(
                self.route,
                &node.0,
                query,
                &mut comparison_allowance(),
                &self.responses,
                &mut self.comparison_pages,
            )
            .map(|(found, offer)| (found, offer.map(|offer| Proof::Comparison(Box::new(offer))))),
            _ => return absent,
        };
        let Ok((found, proof)) = served else {
            return absent;
        };
        if let (
            Control::Found {
                item: Some(inv), ..
            },
            Some(proof),
        ) = (&found, proof)
        {
            self.offers.push_back(Offered {
                peer,
                generation,
                selector,
                id: inv.id,
                expires: now + OFFER_TTL,
                proof,
            });
        }
        found
    }

    fn expire(&mut self, now: Instant) {
        self.offers.retain(|offered| offered.expires > now);
    }

    /// Outstanding offers after expiring those unused at `now`.
    #[cfg(test)]
    pub(super) fn offered_at(&mut self, now: Instant) -> usize {
        self.expire(now);
        self.offers.len()
    }
}

/// The requested part of `raw`, or None when the offset is past its end.
fn slice(get: Get, raw: &[u8]) -> Option<Data> {
    let rest = raw
        .get(usize::try_from(get.offset).ok()?..)
        .filter(|rest| !rest.is_empty())?;
    let content = rest[..rest.len().min(get.length as usize)].to_vec();
    let data = Data {
        get,
        total: raw.len() as u64,
        content: Some(Part::new(content).ok()?),
    };
    data.check().ok()?;
    Some(data)
}

/// Whether the node may advertise or serve anything: not while it stops
/// or stops advancing on a finality conflict (spec 11 §2.1).
fn serving(node: &Node) -> bool {
    node.6.check_open().is_ok() && node.0.conflict().is_none()
}

pub(super) fn dispute_copy(node: &Node, route: Route, get: Get) -> Option<Data> {
    if !serving(node) {
        return None;
    }
    let location = node.16.relayed_dispute(get.id)?;
    let disputes = Disputes::new(route).ok()?;
    let query = Find {
        request: get.request,
        kind: DISPUTE,
        anchor: location.block,
        key: [0; 32],
        index: location.index,
    };
    let (inventory, raw) = disputes.retained(&node.0, query).ok()??;
    (inventory.id == get.id).then(|| slice(get, raw)).flatten()
}

pub(super) fn dispute_find(node: &Node, route: Route, query: Find) -> Control {
    let disputes = Disputes::new(route).ok().filter(|_| serving(node));
    let item = disputes.and_then(|disputes| {
        let (inv, _) = disputes.retained(&node.0, query).ok()??;
        node.16.relayed_dispute(inv.id).map(|_| inv)
    });
    Control::Found { query, item }
}

/// One part proof: its package reads, hashes and one encoded reply.
fn part_allowance() -> parts::Allowance {
    parts::Allowance {
        read: 256 * 1024 * 1024,
        hash: 512 * 1024 * 1024,
        buffer: 2 * 1024 * 1024,
        scratch: 64 * 1024 * 1024,
        transport: 2 * 1024 * 1024,
    }
}

/// One comparison proof and one of its parts.
fn comparison_allowance() -> comparison::Allowance {
    comparison::Allowance {
        work: 1 << 36,
        response_bytes: 16 * 1024 * 1024,
        scratch_bytes: 64 * 1024 * 1024,
        transport_bytes: 2 * 1024 * 1024,
    }
}

/// The background serving owner.
pub(super) struct Worker {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Worker {
    pub(super) fn start(
        admission: &Arc<Admission<Node>>,
        network: &Network,
        route: Route,
    ) -> Result<Self, Startup> {
        let inbound = network.inbound();
        let stop = Arc::new(AtomicBool::new(false));
        let (admission, network, flag) =
            (Arc::clone(admission), network.clone(), Arc::clone(&stop));
        let thread = thread::Builder::new()
            .name("nacre-serve".into())
            .spawn(move || run(&admission, &network, &inbound, route, &flag))
            .map_err(|error| Startup::required_io(error, Code::Unavailable))?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }

    /// Stop after the current answer.
    pub(super) fn stop(mut self) {
        self.halt();
    }

    fn halt(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.halt();
    }
}

fn run(
    admission: &Admission<Node>,
    network: &Network,
    inbound: &Receiver<Inbound>,
    route: Route,
    stop: &AtomicBool,
) {
    let mut owner = Owner::new(route);
    while !stop.load(Ordering::Acquire) {
        let request = match inbound.recv_timeout(POLL) {
            Ok(request) => request,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        // A closed admission means the daemon is stopping: no answer.
        match request {
            Inbound::Locate {
                generation,
                peer,
                query,
            } => {
                if let Ok(Some(page)) = admission.update(|_, node| owner.locate(node, &query)) {
                    network.reply(generation, peer, page);
                }
            }
            Inbound::Find {
                generation,
                peer,
                query,
            } => {
                if let Ok(found) = admission.update(|_, node| {
                    if query.kind == DISPUTE {
                        dispute_find(node, route, query)
                    } else {
                        owner.find(node, peer, generation, query)
                    }
                }) {
                    network.reply(generation, peer, found);
                }
            }
            Inbound::Get {
                generation,
                peer,
                get,
                request,
            } => {
                if let Ok(data) = admission.update(|_, node| {
                    if get.kind == DISPUTE {
                        dispute_copy(node, route, get).unwrap_or(Data {
                            get,
                            total: 0,
                            content: None,
                        })
                    } else {
                        owner.get(node, peer, generation, get)
                    }
                }) {
                    network.serve(generation, request, data);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A founding domain advertises the supplement owners of its coverage
    /// pages between the block copies and the payloads; an earlier domain
    /// keeps its kinds. Both advertise pending signed items. Both lists are
    /// in Hello order.
    #[test]
    fn served_kinds_follow_the_data_protocol() {
        assert_eq!(kinds(DataProtocol::Origin), [5, 6, 20, 70, 71, 72, 74]);
        assert_eq!(
            kinds(DataProtocol::Founding),
            [5, 6, 16, 17, 20, 70, 71, 72, 74]
        );
        for protocol in [DataProtocol::Origin, DataProtocol::Founding] {
            let kinds = kinds(protocol);
            assert!(kinds.windows(2).all(|pair| pair[0] < pair[1]));
            assert!(kinds.iter().all(|&kind| protocol.enabled(kind)));
        }
    }
}
