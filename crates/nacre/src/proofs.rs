//! Item checks on the private disputes topic. The coordinator decides the
//! outcome and records it before a peer can announce it.

use std::collections::BTreeMap;

use nacre_codec::{
    Decode, Encode, Error, Hash, ListProof, Reader, VarU64,
    exam::{SAFETY_DISPUTE_VERSION, SafetyDispute},
};
use nacre_exam::{CatalogSource, DRAW_ROWS};
use nacre_order::{
    BlockHeader, Switch,
    node::{BlockInput, Coordinator, Failure, Select},
};
use nacre_p2p::{
    Channel, Control, CoreMessage, DisputedHistory, Download, Find, Inv, Payload, Route,
    SidecarMessage,
    gossip::{gossip_id, possible_length},
    message::{MAX_BODY, VERSION, encode_core},
};

#[path = "proofs/comparison.rs"]
#[allow(
    dead_code,
    reason = "The private comparison proof harness drives Find and bulk"
)]
pub(crate) mod comparison;

#[path = "proofs/parts.rs"]
#[allow(
    dead_code,
    reason = "The private availability proof harness drives Find and bulk"
)]
pub(crate) mod parts;

#[path = "sync.rs"]
#[allow(
    dead_code,
    reason = "The catch-up and retry suites drive the other entry points"
)]
pub(crate) mod sync;

#[cfg(unix)]
use nacre_p2p::{Get, Locate};
#[cfg(unix)]
use std::{io::Read, time::Instant};
#[cfg(unix)]
use sync::{Copies, FetchBudget, Peer, Wire, retry::Retry};

pub(crate) const KIND: u8 = 70;
const ROWS: u64 = DRAW_ROWS as u64;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct ItemLocation {
    pub(crate) block: Hash,
    pub(crate) index: u64,
}

impl ItemLocation {
    // All callers have already checked the full framing of the version they
    // read, or read the bytes of a recorded verdict. The coordinator checks
    // the exact path and row.
    pub(crate) fn read(bytes: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(bytes);
        match u16::decode(&mut reader)? {
            2 => Self::prepared(&mut reader),
            3 => Self::active(&mut reader),
            SAFETY_DISPUTE_VERSION => {
                let dispute = SafetyDispute::decode_exact(bytes)?;
                Ok(Self {
                    block: dispute.block,
                    index: dispute.path.index(),
                })
            }
            _ => Err(Error::InvalidValue("item dispute version")),
        }
    }

    fn prepared(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let block = Hash::decode(reader)?;
        let comparison = u64::decode(reader)?;
        let position = u64::from(u16::decode(reader)?);
        let index = comparison
            .saturating_sub(1)
            .checked_mul(ROWS)
            .and_then(|first| first.checked_add(position))
            .filter(|_| position < ROWS)
            .ok_or(Error::InvalidValue("item dispute position"))?;
        Ok(Self { block, index })
    }

    /// ItemDispute 3 rows per comparison follow the frozen schedule, so the
    /// flat leaf is the trailing ListProof's own index. The coordinator
    /// derives it again from the row coordinates and binds it to the
    /// installed target before scoring (spec 08 §6.5).
    fn active(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let block = Hash::decode(reader)?;
        reader.take(16)?; // comparison, position
        let kind = u8::decode(reader)?;
        reader.take(4)?; // ordinal
        for _ in 0..2 {
            reader.take(8)?; // value
            let checks = VarU64::decode(reader)?.0;
            take_units(reader, checks, 8)?;
        }
        if kind >= 17 {
            for _ in 0..2 {
                let ids = VarU64::decode(reader)?.0;
                take_units(reader, ids, 4)?;
            }
        }
        let path = ListProof::decode_exact(reader.remaining_bytes())?;
        Ok(Self {
            block,
            index: path.index(),
        })
    }

    fn from_find(query: Find) -> Result<Self, Error> {
        if query.kind != KIND || query.key != [0; 32] {
            return Err(Error::InvalidValue("item dispute selector"));
        }
        Ok(Self {
            block: query.anchor,
            index: query.index,
        })
    }

    fn index(self) -> Option<usize> {
        usize::try_from(self.index).ok()
    }
}

fn take_units(reader: &mut Reader<'_>, count: u64, width: usize) -> Result<(), Error> {
    let bytes = usize::try_from(count)
        .ok()
        .and_then(|count| count.checked_mul(width))
        .ok_or(Error::LengthOverflow)?;
    reader.take(bytes).map(drop)
}

/// In the active v1 Tx format, action 55 carries the complete public v2 proof.
#[allow(
    dead_code,
    reason = "Standalone proof tests include this module without the CLI"
)]
pub(crate) fn filing_proof(action: &[u8]) -> Result<&[u8], Error> {
    let Some((&55, proof)) = action.split_first() else {
        return Err(Error::InvalidValue("filing action"));
    };
    if u16::decode(&mut Reader::new(proof))? != 2 {
        return Err(Error::InvalidValue("item dispute version"));
    }
    ItemLocation::read(proof)?;
    let mut reader = Reader::new(proof);
    nacre_ledger::read_item_dispute(&mut reader)?;
    if reader.remaining() != 0 {
        return Err(Error::TrailingBytes(reader.remaining()));
    }
    Ok(proof)
}

pub(crate) struct Disputes {
    route: Route,
    channel: Channel,
}

pub(crate) struct Received {
    route: Route,
    payload: Payload,
    /// A complete dispute fetched by its inventory.
    bulk: Option<Vec<u8>>,
}

impl Received {
    pub(crate) fn inventory(&self) -> Inv {
        self.payload.inventory()
    }

    /// The complete evidence, once delivered inline or fetched in bulk.
    fn proof(&self) -> Option<&[u8]> {
        self.payload.inline().or(self.bulk.as_deref())
    }

    pub(crate) fn location(&self) -> Result<Option<ItemLocation>, Error> {
        self.proof().map(ItemLocation::read).transpose()
    }
}

impl Disputes {
    pub(crate) fn new(route: Route) -> Result<Self, Error> {
        let channel = Channel::new(format!(
            "nacre/{}/{}/disputes",
            route.net.network, route.net.fork
        ))?;
        Ok(Self { route, channel })
    }

    pub(crate) fn channel(&self) -> &Channel {
        &self.channel
    }

    /// Accept a delivery from the authenticated sidecar session and keep its
    /// immediate peer identity for the coordinator's scoring meter.
    pub(crate) fn receive_delivery(
        &self,
        message: SidecarMessage,
        envelope_bytes: usize,
    ) -> Result<(Hash, Received), Error> {
        let SidecarMessage::Deliver {
            channel,
            from_peer,
            payload,
        } = message
        else {
            return Err(Error::InvalidValue("item dispute delivery"));
        };
        Ok((
            from_peer,
            self.receive(&channel, payload.into_inner(), envelope_bytes)?,
        ))
    }

    /// The caller supplies payload bytes from a verified delivery. Limit the
    /// envelope and inventory before asking the transport codec to read a row.
    pub(crate) fn receive(
        &self,
        channel: &Channel,
        bytes: Vec<u8>,
        envelope_bytes: usize,
    ) -> Result<Received, Error> {
        if channel != &self.channel {
            return Err(Error::InvalidValue("item dispute channel"));
        }
        let cap = self.channel.inline_limit(KIND).expect("item check topic");
        let maximum = Payload::MIN_ENCODED_LEN + VarU64(cap as u64).encode_to_vec().len() + cap;
        let limit = maximum.min(envelope_bytes);
        if bytes.len() > limit {
            return Err(Error::LengthLimit {
                length: bytes.len() as u64,
                max: limit,
            });
        }
        let mut reader = Reader::new(&bytes);
        let version = u16::decode(&mut reader)?;
        if version != VERSION {
            return Err(Error::UnsupportedVersion {
                expected: VERSION,
                actual: version,
            });
        }
        self.check_inventory(Inv::decode(&mut reader)?)?;
        Ok(Received {
            route: self.route,
            payload: Payload::new(bytes)?,
            bulk: None,
        })
    }

    /// Validate a complete copy fetched by transport locator. An inventory
    /// alone can be fetched before its target block ID is known. The owner
    /// checks the selected historical rules after transport framing.
    pub(crate) fn receive_copy(&self, inv: Inv, proof: &[u8]) -> Result<Received, Error> {
        self.check_inventory(inv)?;
        let payload = Payload::announce(&self.channel, inv, Some(proof), MAX_BODY)?;
        let bulk = if payload.inline().is_some() {
            None
        } else {
            inv.check_bulk_dispute_copy(self.route, proof)?;
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(proof.len())
                .map_err(|_| Error::AllocationFailed)?;
            bytes.extend_from_slice(proof);
            Some(bytes)
        };
        Ok(Received {
            route: self.route,
            payload,
            bulk,
        })
    }

    #[cfg(unix)]
    pub(crate) fn fetch_copy(
        &self,
        inv: Inv,
        peer: Peer,
        wire: &mut impl Wire,
        copies: &Copies<'_>,
        requests: &mut u64,
        budget: &mut FetchBudget,
    ) -> Result<Received, sync::Error> {
        self.check_inventory(inv)?;
        let mut wire = ScopedWire {
            route: self.route,
            wire,
        };
        let copy = copies.evidence(&mut wire, peer, requests, budget, inv)?;
        Ok(self.receive_copy(inv, copy.filing().1)?)
    }

    #[cfg(unix)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn find_copy(
        &self,
        query: Find,
        retry: &mut Retry,
        peer: Peer,
        wire: &mut impl Wire,
        copies: &Copies<'_>,
        budget: &mut FetchBudget,
        deadline: Instant,
    ) -> Result<Received, sync::Error> {
        let expected = ItemLocation::from_find(query)?;
        let mut wire = ScopedWire {
            route: self.route,
            wire,
        };
        let mut file = retry.locate_copy(peer, &mut wire, query, copies, budget, deadline)?;
        let length = file.metadata()?.len();
        let limit = nacre_p2p::gossip::object_limit(KIND).expect("item check object");
        if length > limit {
            let max = usize::try_from(limit).unwrap_or(usize::MAX);
            return Err(Error::LengthLimit { length, max }.into());
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(length as usize)
            .map_err(|_| Error::AllocationFailed)?;
        bytes.resize(length as usize, 0);
        file.read_exact(&mut bytes)?;
        let received = self.receive_copy(self.inventory(&bytes)?, &bytes)?;
        if received.location()? != Some(expected) {
            return Err(Error::InvalidValue("item dispute Find index").into());
        }
        Ok(received)
    }

    fn check_inventory(&self, inv: Inv) -> Result<(), Error> {
        if inv.net != self.route.net || inv.kind != KIND || !possible_length(KIND, inv.length) {
            return Err(Error::InvalidValue("item dispute inventory"));
        }
        Ok(())
    }

    pub(crate) fn inventory(&self, bytes: &[u8]) -> Result<Inv, Error> {
        Ok(Inv {
            net: self.route.net,
            kind: KIND,
            length: bytes.len() as u64,
            id: gossip_id(self.route.net, KIND, bytes)?,
        })
    }

    fn check_node<S: CatalogSource, D: Clone>(
        &self,
        node: &Coordinator<S, D>,
    ) -> Result<(), Failure> {
        let genesis = node.read(Select::Height(0))?.at();
        let tip = node.tip().release;
        if genesis.block_id != self.route.genesis
            || tip.network.id() != self.route.net.network
            || tip.fork != self.route.net.fork
        {
            return Err(Failure::WrongBranch);
        }
        Ok(())
    }

    /// Read the endpoint work and owner limit for a recorded sibling verdict.
    pub(crate) fn checked_sibling_charge<S: CatalogSource, D: Clone>(
        &self,
        node: &Coordinator<S, D>,
        location: ItemLocation,
    ) -> Result<(u128, u128), Failure> {
        self.check_node(node)?;
        let index = location.index().ok_or(Failure::NotFound)?;
        node.checked_sibling_dispute_charge(location.block, index)
    }

    /// Serve an exact Find from the durable verdict index.
    pub(crate) fn retained<'a, S: CatalogSource, D: Clone>(
        &self,
        node: &'a Coordinator<S, D>,
        query: Find,
    ) -> Result<Option<(Inv, &'a [u8])>, Failure> {
        let location = ItemLocation::from_find(query)?;
        self.check_node(node)?;
        let Some(verdict) = location
            .index()
            .and_then(|i| node.verdict(location.block, i))
            .filter(|v| v.upheld)
        else {
            return Ok(None);
        };
        let bytes = verdict.proof.as_slice();
        let inv = self.inventory(bytes)?;
        self.check_inventory(inv)?;
        Ok(Some((inv, bytes)))
    }

    /// Budgets are for the available Gossip payload in the signed envelope
    /// and the full encoded core message body respectively.
    pub(crate) fn publish<S: CatalogSource, D: Clone>(
        &self,
        node: &Coordinator<S, D>,
        query: Find,
        envelope_bytes: usize,
        message_bytes: usize,
    ) -> Result<Option<CoreMessage>, Failure> {
        let Some((inv, bytes)) = self.retained(node, query)? else {
            return Ok(None);
        };
        Ok(Some(self.reply(
            inv,
            bytes,
            envelope_bytes,
            message_bytes,
        )?))
    }

    pub(crate) fn reply(
        &self,
        inv: Inv,
        bytes: &[u8],
        envelope_bytes: usize,
        message_bytes: usize,
    ) -> Result<CoreMessage, Failure> {
        let channel = self.channel.clone();
        let prefix = encode_core(
            1,
            &CoreMessage::Join {
                channel: channel.clone(),
            },
        )?
        .len();
        let budget = message_bytes
            .min(MAX_BODY)
            .saturating_sub(prefix)
            .min(envelope_bytes);
        let payload = Payload::announce(&channel, inv, Some(bytes), budget)?;
        Ok(CoreMessage::Publish { channel, payload })
    }

    /// Use a matched Find/Found exchange when the locator is unknown. A
    /// gossip locator can also start the same recovery without a Find.
    pub(crate) fn recover(
        &self,
        target: Hash,
        inv: Inv,
        query: Option<Find>,
    ) -> Result<Recovery, Error> {
        self.check_inventory(inv)?;
        let location = query.map(ItemLocation::from_find).transpose()?;
        if location.is_some_and(|location| location.block != target) {
            return Err(Error::InvalidValue("item dispute anchor"));
        }
        if let Some(query) = query {
            Control::Found {
                query,
                item: Some(inv),
            }
            .check(self.route)?;
        }
        let mut history = DisputedHistory::new(self.route, target)?;
        history.expect_evidence(inv)?;
        Ok(Recovery {
            route: self.route,
            history,
            inv,
            location,
        })
    }

    /// Fetch the package of an ordinary child of a checked cursor. The
    /// catch-up caller owns the cursor and schedules any missing ancestors.
    #[cfg(unix)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn retain_child<S: CatalogSource, D: Clone>(
        &self,
        node: &mut Coordinator<S, D>,
        parent: Hash,
        received: &Received,
        peer: Peer,
        wire: &mut impl Wire,
        copies: &Copies<'_>,
        requests: &mut u64,
        budget: &mut sync::Budget,
    ) -> Result<(), sync::Error> {
        if received.route != self.route {
            return Err(sync::Error::Domain);
        }
        self.check_node(node)?;
        let target = received.location()?.ok_or(sync::Error::Missing)?.block;
        if budget.blocks == 0 {
            return Err(sync::Error::Capacity("item target checks"));
        }
        let mut wire = ScopedWire {
            route: self.route,
            wire,
        };
        let mut missing = None;
        let input = node.assemble_package(
            parent,
            target,
            &mut budget.read_bytes,
            budget.retained_bytes,
            budget.scratch_bytes,
            |context, id| {
                copies
                    .open(&mut wire, peer, requests, &mut budget.fetch, context, id)
                    .map_err(|error| {
                        missing = Some(error);
                        std::io::Error::other("item check input unavailable")
                    })
            },
        );
        if let Some(error) = missing {
            return Err(error);
        }
        let input = input?;
        budget.blocks -= 1;
        node.retain_sibling(input)?;
        Ok(())
    }
}

#[cfg(unix)]
struct ScopedWire<'a, W> {
    route: Route,
    wire: &'a mut W,
}

#[cfg(unix)]
impl<W: Wire> ScopedWire<'_, W> {
    fn check(&self, message: SidecarMessage) -> Result<SidecarMessage, sync::Error> {
        match message {
            SidecarMessage::ReceiveControl { route, .. }
            | SidecarMessage::FetchResult { route, .. }
                if route != self.route =>
            {
                Err(sync::Error::Domain)
            }
            message => Ok(message),
        }
    }
}

#[cfg(unix)]
impl<W: Wire> Wire for ScopedWire<'_, W> {
    fn generation(&self) -> u64 {
        self.wire.generation()
    }

    fn invalid_copy(&mut self, peer: Peer) {
        self.wire.invalid_copy(peer);
    }

    fn locate(&mut self, _: Peer, _: &Locate) -> Result<SidecarMessage, sync::Error> {
        Err(sync::Error::Reply)
    }

    fn find_until(
        &mut self,
        peer: Peer,
        query: Find,
        deadline: Instant,
    ) -> Result<SidecarMessage, sync::Error> {
        let message = self.wire.find_until(peer, query, deadline)?;
        self.check(message)
    }

    fn fetch(&mut self, peer: Peer, get: Get) -> Result<SidecarMessage, sync::Error> {
        let message = self.wire.fetch(peer, get)?;
        self.check(message)
    }

    fn fetch_until(
        &mut self,
        peer: Peer,
        get: Get,
        deadline: Instant,
    ) -> Result<SidecarMessage, sync::Error> {
        let message = self.wire.fetch_until(peer, get, deadline)?;
        self.check(message)
    }
}

/// Keep recovered copies while their ancestry or checked dependencies are
/// pending. The sync caller acquires detached objects and supplies them by ID.
pub(crate) struct Recovery {
    route: Route,
    history: DisputedHistory,
    inv: Inv,
    location: Option<ItemLocation>,
}

impl Recovery {
    pub(crate) fn stage(&mut self, copy: Download) -> Result<bool, Error> {
        let staged = self.history.stage(copy)?;
        if let Some(header) = self.header()? {
            self.history.expect_body(header.body_id)?;
        }
        Ok(staged)
    }

    /// Fetch dependencies by commitments from this transport-checked header.
    /// Its original ancestry and work are checked by the coordinator.
    pub(crate) fn header(&self) -> Result<Option<BlockHeader>, Error> {
        self.history
            .header()
            .map(|raw| {
                nacre_order::HeaderEnvelope::decode_framed(raw)
                    .map(|envelope| envelope.fields().clone())
            })
            .transpose()
    }

    pub(crate) fn retain<S: CatalogSource, D: Clone>(
        &self,
        relay: &Disputes,
        node: &mut Coordinator<S, D>,
        payloads: BTreeMap<Hash, Vec<u8>>,
        input_bytes: usize,
    ) -> Result<Option<Received>, Failure> {
        if self.route != relay.route {
            return Err(Failure::WrongBranch);
        }
        relay.check_node(node)?;
        self.history.resolve(|header, body, proof| {
            let location = ItemLocation::read(proof)?;
            if self.location.is_some_and(|expected| location != expected) {
                return Err(Error::InvalidValue("item dispute Find index").into());
            }
            let size = header.len().checked_add(body.len()).and_then(|first| {
                payloads
                    .values()
                    .try_fold(first, |used, bytes| used.checked_add(bytes.len()))
            });
            if size.is_none_or(|size| size > input_bytes) {
                return Err(Failure::StagingCapacity("item dispute input bytes"));
            }
            let received = relay.receive_copy(self.inv, proof)?;
            node.retain_sibling(BlockInput {
                header: header.to_vec(),
                body: body.to_vec(),
                payloads,
            })?;
            Ok(Some(received))
        })
    }
}

/// Borrowed bytes stay available for retry, including when a batch contains a
/// mix of confirmed and pending proofs. Only the coordinator admits verdicts.
pub(crate) struct Batch<'a> {
    relay: &'a Disputes,
    proofs: Vec<(Hash, &'a [u8], ItemLocation)>,
    remaining: usize,
}

pub(crate) struct Follow {
    pub(crate) selection: Result<Switch, Failure>,
    pub(crate) upheld: Vec<ItemLocation>,
}

impl<'a> Batch<'a> {
    pub(crate) fn new(relay: &'a Disputes, queue_bytes: usize) -> Self {
        Self {
            relay,
            proofs: Vec::new(),
            remaining: queue_bytes,
        }
    }

    pub(crate) fn push(&mut self, peer: Hash, received: &'a Received) -> Result<(), Failure> {
        if received.route != self.relay.route {
            return Err(Failure::WrongBranch);
        }
        let proof = received.proof().ok_or(Failure::Pending)?;
        let remaining = self
            .remaining
            .checked_sub(proof.len())
            .ok_or(Failure::StagingCapacity("item dispute queue bytes"))?;
        let location = received.location()?.ok_or(Failure::Pending)?;
        self.proofs
            .try_reserve(1)
            .map_err(|_| Failure::StagingCapacity("item dispute queue allocation"))?;
        self.proofs.push((peer, proof, location));
        self.remaining = remaining;
        Ok(())
    }

    pub(crate) fn follow<S: CatalogSource, D: Clone>(
        &self,
        node: &mut Coordinator<S, D>,
    ) -> Result<Follow, Failure> {
        self.relay.check_node(node)?;
        let verdict = |node: &Coordinator<S, D>, location: ItemLocation| {
            location
                .index()
                .and_then(|index| node.verdict(location.block, index))
                .map(|v| v.upheld)
        };
        // Record which locations could yield a new announcement. All copies,
        // including duplicates, still go through the owner's authentication.
        let mut upheld = Vec::new();
        upheld
            .try_reserve_exact(self.proofs.len())
            .map_err(|_| Failure::StagingCapacity("item dispute outcome allocation"))?;
        upheld.extend(
            self.proofs
                .iter()
                .map(|&(_, _, location)| location)
                .filter(|&location| verdict(node, location).is_none()),
        );
        upheld.sort_unstable();
        upheld.dedup();
        let selection = node.follow(self.proofs.iter().map(|&(peer, proof, _)| (peer, proof)));
        upheld.retain(|&location| verdict(node, location) == Some(true));
        Ok(Follow { selection, upheld })
    }
}
