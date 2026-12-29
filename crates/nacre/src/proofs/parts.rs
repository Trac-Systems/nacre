//! Private Find/Found and bulk service for one checked package part.

use std::sync::atomic::{AtomicU64, Ordering};

use nacre_codec::{Decode, Encode, Error, Hash, ListProof};
use nacre_exam::CatalogSource;
use nacre_order::node::{At, BranchSnapshot, Coordinator, Failure, ReadPin};
use nacre_p2p::{
    Control, Data, Find, Get, Inv, Net, Part, Route,
    gossip::{object_limit, transport_hasher},
    sample::{SampleHeader, encode_part_prefix, verify_part},
};

pub(crate) const KIND: u8 = 71;

pub(crate) struct Allowance {
    pub(crate) read: u64,
    pub(crate) hash: u128,
    pub(crate) buffer: usize,
    pub(crate) scratch: u64,
    pub(crate) transport: u64,
}

/// A caller supplies one shared reservation for outstanding replies.
pub(crate) struct Reservations(AtomicU64);

impl Reservations {
    pub(crate) fn new(bytes: u64) -> Self {
        Self(AtomicU64::new(bytes))
    }

    fn reserve(&self, bytes: u64) -> Result<Lease<'_>, Failure> {
        self.0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |available| {
                available.checked_sub(bytes)
            })
            .map_err(|_| Failure::StagingCapacity("part reply reservation"))?;
        Ok(Lease {
            reservations: self,
            bytes,
        })
    }
}

struct Lease<'a> {
    reservations: &'a Reservations,
    bytes: u64,
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        self.reservations.0.fetch_add(self.bytes, Ordering::Release);
    }
}

fn check_find(route: Route, query: Find) -> Result<(), Failure> {
    Control::Find(query).check(route)?;
    if query.kind != KIND {
        return Err(Error::InvalidValue("part Find kind").into());
    }
    Ok(())
}

fn selected<D>(route: Route, pin: &ReadPin<'_, D>, query: Find) -> Result<SampleHeader, Failure> {
    check_find(route, query)?;
    let at = pin.at();
    let net = Net {
        network: at.network,
        fork: at.fork,
    };
    if pin.genesis().hash() != route.genesis || net != route.net || at.block_id != query.anchor {
        return Err(Failure::WrongBranch);
    }
    let header = pin.header().ok_or(Failure::NotFound)?;
    Ok(SampleHeader {
        net,
        block: at.block_id,
        package_bytes: header.package_bytes,
        part_root: header.part_root,
        item_count: header.item_count,
        item_root: header.item_root,
    })
}

pub(crate) use nacre_p2p::sample::part_proof_length as proof_length;

fn length_prefix(length: usize) -> usize {
    (length.ilog2() as usize / 7) + 1
}

pub(crate) struct Offer<'a> {
    at: At,
    branch: BranchSnapshot,
    route: Route,
    inv: Inv,
    bytes: Vec<u8>,
    reservation: Lease<'a>,
}

/// Resolve an incoming selector against the checked archive before serving.
pub(crate) fn serve<'a, S: CatalogSource, D: Clone>(
    route: Route,
    node: &Coordinator<S, D>,
    query: Find,
    allowance: &mut Allowance,
    reservations: &'a Reservations,
) -> Result<(Control, Option<Offer<'a>>), Failure> {
    check_find(route, query)?;
    let genesis = node.read(nacre_order::node::Select::Height(0))?.at();
    if genesis.block_id != route.genesis || genesis.network != route.net.network {
        return Err(Failure::WrongBranch);
    }
    let pin = match node.read_package_block(query.anchor) {
        Ok(pin) if pin.header().is_some() => pin,
        Ok(_) | Err(Failure::NotFound) => return Ok((Control::Found { query, item: None }, None)),
        Err(error) => return Err(error),
    };
    find(route, &pin, query, allowance, reservations)
}

/// A Find reply advertises the exact bytes that the returned offer can serve.
pub(crate) fn find<'a, D>(
    route: Route,
    pin: &ReadPin<'_, D>,
    query: Find,
    allowance: &mut Allowance,
    reservations: &'a Reservations,
) -> Result<(Control, Option<Offer<'a>>), Failure> {
    let header = selected(route, pin, query)?;
    let Some((length, siblings)) = pin.package_part_shape(query.index) else {
        return Ok((Control::Found { query, item: None }, None));
    };
    let encoded = proof_length(length, siblings)?;
    if encoded > allowance.buffer {
        return Err(Failure::StagingCapacity("part reply buffer"));
    }
    let reservation = reservations.reserve(encoded as u64)?;
    if allowance.hash < encoded as u128 {
        return Err(Failure::StagingCapacity("part transport hash bytes"));
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(
            encoded - length - ListProof::MIN_ENCODED_LEN - siblings * size_of::<Hash>(),
        )
        .map_err(|_| Failure::StagingCapacity("part reply allocation"))?;
    encode_part_prefix(header.block, length, &mut bytes);
    // Keep room for the transport digest while replay debits its reached work.
    let mut hash = allowance.hash - encoded as u128;
    let path = pin.write_package_part(
        query.index,
        &mut bytes,
        &mut allowance.read,
        &mut hash,
        allowance.scratch,
    );
    allowance.hash = hash + encoded as u128;
    path?.encode(&mut bytes);
    if bytes.len() != encoded {
        return Err(Failure::Invalid("part proof length"));
    }
    allowance.hash = hash;
    let mut digest = transport_hasher(KIND).expect("part proofs have transport IDs");
    digest.update(&bytes);
    let inv = Inv {
        net: route.net,
        kind: KIND,
        id: digest.finalize(),
        length: encoded as u64,
    };
    let found = Control::Found {
        query,
        item: Some(inv),
    };
    found.check(route)?;
    Ok((
        found,
        Some(Offer {
            at: pin.at(),
            branch: pin.snapshot(),
            route,
            inv,
            bytes,
            reservation,
        }),
    ))
}

pub(crate) struct Bulk<'a> {
    data: Data,
    _reservation: Lease<'a>,
}

impl Bulk<'_> {
    pub(crate) fn data(&self) -> &Data {
        &self.data
    }
}

impl<'a> Offer<'a> {
    /// An append keeps an offer usable. A replacement invalidates the offer
    /// even if the same block is selected again later.
    pub(crate) fn data<D>(
        &self,
        route: Route,
        pin: &ReadPin<'_, D>,
        get: Get,
        allowance: &mut Allowance,
    ) -> Result<Bulk<'a>, Failure> {
        let branch = pin.snapshot();
        if self.route != route
            || self.at != pin.at()
            || self.branch.revision != branch.revision
            || self.branch.split_id != branch.split_id
        {
            return Err(Failure::WrongBranch);
        }
        let expected = Get::from_inventory(get.request, self.inv, get.offset)?;
        if expected != get {
            return Err(Error::InvalidValue("part bulk request").into());
        }
        let length = get.length as usize;
        let next = allowance
            .transport
            .checked_sub(u64::from(get.length))
            .ok_or(Failure::StagingCapacity("part bulk transport bytes"))?;
        if length > allowance.buffer {
            return Err(Failure::StagingCapacity("part bulk buffer"));
        }
        // Data plus the peer bulk packet prefix, including the content length.
        let message = 3 + Data::MIN_ENCODED_LEN + length_prefix(length) + length;
        let message_limit = pin
            .parameters()
            .value(6, "MessageLimit")
            .ok_or(Failure::Invalid("missing MessageLimit"))?;
        if message as u128 > message_limit {
            return Err(Error::InvalidValue("part bulk message length").into());
        }
        let reservation = self
            .reservation
            .reservations
            .reserve(u64::from(get.length))?;
        let start = usize::try_from(get.offset).map_err(|_| Error::LengthOverflow)?;
        let mut content = Vec::new();
        content
            .try_reserve_exact(length)
            .map_err(|_| Error::AllocationFailed)?;
        content.extend_from_slice(&self.bytes[start..start + length]);
        let data = Data {
            get,
            total: self.inv.length,
            content: Some(Part::new(content)?),
        };
        data.check_for(get, Some(self.inv.length))?;
        allowance.transport = next;
        Ok(Bulk {
            data,
            _reservation: reservation,
        })
    }
}

/// The receiver supplies its checked block and the exact matched Found reply.
/// Success establishes membership of only the requested content.
pub(crate) fn verify<D>(
    route: Route,
    pin: &ReadPin<'_, D>,
    branch: BranchSnapshot,
    query: Find,
    found: &Control,
    bytes: Option<&[u8]>,
    allowance: &mut Allowance,
) -> Result<(), Failure> {
    let current = pin.snapshot();
    if current.revision != branch.revision || current.split_id != branch.split_id {
        return Err(Failure::WrongBranch);
    }
    let header = selected(route, pin, query)?;
    found.check(route)?;
    let Control::Found {
        query: echoed,
        item,
    } = found
    else {
        return Err(Error::InvalidValue("expected part Found").into());
    };
    if *echoed != query {
        return Err(Error::InvalidValue("part Found selector").into());
    }
    let inv = item.ok_or(Failure::MissingData)?;
    let bytes = bytes.ok_or(Failure::MissingData)?;
    let Some((length, siblings)) = pin.package_part_shape(query.index) else {
        return Err(Error::InvalidValue("part Find index").into());
    };
    if inv.length != bytes.len() as u64
        || inv.length > object_limit(KIND).expect("part proof limit")
    {
        return Err(Error::InvalidValue("part transport length").into());
    }
    let transport = allowance
        .transport
        .checked_sub(inv.length)
        .ok_or(Failure::StagingCapacity("part verify transport bytes"))?;
    let hash_charge = u128::from(inv.length) + length as u128 + (siblings * 64) as u128;
    let hash = allowance
        .hash
        .checked_sub(hash_charge)
        .ok_or(Failure::StagingCapacity("part verify hash bytes"))?;
    allowance.transport = transport;
    allowance.hash = hash;
    verify_part(&header, query, inv, bytes)?;
    Ok(())
}
