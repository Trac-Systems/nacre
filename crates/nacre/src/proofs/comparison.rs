//! Private Find/Found and bulk comparison membership.

use nacre_codec::{Decode, Error, Hash};
use nacre_exam::CatalogSource;
use nacre_order::BlockVersion;
use nacre_order::node::{At, BranchSnapshot, Comparison, Coordinator, Failure, ReadPin, Select};
use nacre_p2p::{
    Control, Data, Find, Get, Inv, Net, Part, Route,
    gossip::{object_limit, possible_length, transport_hasher},
    sample::{
        COMPARISON_PAGE_ROWS, COMPARISON_SAMPLE_BYTES, ComparisonContext, ComparisonPage,
        SampleHeader, verify_comparison, verify_safety_page,
    },
};

use nacre_scorer::allowance::{Amounts, Hold, Meter, Phase, Placement, ResourceKind};

pub(crate) const KIND: u8 = 72;

pub(crate) struct Allowance {
    pub(crate) work: u128,
    pub(crate) response_bytes: usize,
    pub(crate) scratch_bytes: u128,
    pub(crate) transport_bytes: u64,
}

fn reserve_response(meter: &Meter, bytes: usize) -> Result<Hold, Failure> {
    meter
        .reserve(
            Amounts::default().with(ResourceKind::HostBytes, bytes as u128),
            Phase::Completion,
            Placement::Cpu,
        )
        .map_err(|_| Failure::StagingCapacity("comparison response reservation"))
}

fn check_find(route: Route, query: Find) -> Result<(), Failure> {
    Control::Find(query).check(route)?;
    if query.kind != KIND {
        return Err(Error::InvalidValue("comparison Find kind").into());
    }
    Ok(())
}

fn check_prepared<D>(pin: &ReadPin<'_, D>, query: Find) -> Result<(), Failure> {
    if pin.block_version() != BlockVersion::Prepared || query.key != [0; 32] {
        return Err(Error::InvalidValue("historical comparison selector").into());
    }
    Ok(())
}

/// The locally checked comparison a requester binds a Find to. A prepared
/// Find names the comparison; a founding Find names its first leaf of a
/// ComparisonProof 3 page or, with the single-row key, one leaf of the
/// 1552-row comparison that contains it.
fn requested<'a, D>(
    pin: &'a ReadPin<'_, D>,
    query: Find,
    work: &mut u128,
) -> Result<Comparison<'a>, Failure> {
    if pin.block_version() == BlockVersion::Founding {
        ComparisonPage::single(query)?;
        let rows = nacre_codec::exam::SAFETY_ROWS as u64;
        return pin.comparison(query.index / rows, work);
    }
    check_prepared(pin, query)?;
    pin.comparison(query.index, work)
}

fn select<D>(route: Route, pin: &ReadPin<'_, D>, query: Find) -> Result<SampleHeader, Failure> {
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

pub(crate) struct Offer {
    branch: BranchSnapshot,
    at: At,
    route: Route,
    inventory: Inv,
    bytes: Vec<u8>,
    responses: Meter,
    _reservation: Hold,
}

/// One verified comparison of prefetched replies, shared across Finds on the
/// same publication revision. The response meter owns every cached buffer.
pub(crate) struct PageCache {
    at: At,
    revision: u64,
    first: u64,
    pages: Vec<Vec<u8>>,
    _reservation: Hold,
}

impl PageCache {
    fn get(&self, query: Find) -> Option<&Vec<u8>> {
        let distance = query.index.checked_sub(self.first)?;
        if query.key != [0; 32] || !distance.is_multiple_of(COMPARISON_PAGE_ROWS) {
            return None;
        }
        self.pages
            .get(usize::try_from(distance / COMPARISON_PAGE_ROWS).ok()?)
    }
}

pub(crate) struct Bulk {
    data: Data,
    _reservation: Hold,
}

impl Bulk {
    pub(crate) fn data(&self) -> &Data {
        &self.data
    }
}

#[cfg(test)]
pub(crate) fn serve<S: CatalogSource, D: Clone>(
    route: Route,
    node: &Coordinator<S, D>,
    query: Find,
    allowance: &mut Allowance,
    responses: &Meter,
) -> Result<(Control, Option<Offer>), Failure> {
    serve_cached(route, node, query, allowance, responses, &mut None)
}

pub(crate) fn serve_cached<S: CatalogSource, D: Clone>(
    route: Route,
    node: &Coordinator<S, D>,
    query: Find,
    allowance: &mut Allowance,
    responses: &Meter,
    cache: &mut Option<PageCache>,
) -> Result<(Control, Option<Offer>), Failure> {
    check_find(route, query)?;
    let genesis = node.read(Select::Height(0))?.at();
    if route.genesis != genesis.block_id || route.net.network != genesis.network {
        return Err(Failure::WrongBranch);
    }
    match node.read_comparison_block(query.anchor) {
        Ok(pin) if pin.header().is_some() => {
            find_cached(route, &pin, query, allowance, responses, cache)
        }
        Ok(_) | Err(Failure::NotFound | Failure::MissingData) => {
            Ok((Control::Found { query, item: None }, None))
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
pub(crate) fn find<D>(
    route: Route,
    pin: &ReadPin<'_, D>,
    query: Find,
    allowance: &mut Allowance,
    responses: &Meter,
) -> Result<(Control, Option<Offer>), Failure> {
    find_cached(route, pin, query, allowance, responses, &mut None)
}

/// A scoped reply owns its encoded bytes. Dropping it releases the buffer.
fn find_cached<D>(
    route: Route,
    pin: &ReadPin<'_, D>,
    query: Find,
    allowance: &mut Allowance,
    responses: &Meter,
    cache: &mut Option<PageCache>,
) -> Result<(Control, Option<Offer>), Failure> {
    select(route, pin, query)?;
    let (bytes, reservation) = match encode_reply(pin, query, allowance, responses, cache) {
        Err(Failure::MissingData | Failure::NotFound) => {
            return Ok((Control::Found { query, item: None }, None));
        }
        result => result?,
    };
    let mut digest = transport_hasher(KIND).expect("comparison transport ID");
    digest.update(&bytes);
    let inv = Inv {
        net: route.net,
        kind: KIND,
        id: digest.finalize(),
        length: bytes.len() as u64,
    };
    let found = Control::Found {
        query,
        item: Some(inv),
    };
    found.check(route)?;
    Ok((
        found,
        Some(Offer {
            branch: pin.snapshot(),
            at: pin.at(),
            route,
            inventory: inv,
            bytes,
            responses: responses.clone(),
            _reservation: reservation,
        }),
    ))
}

fn encode_reply<D>(
    pin: &ReadPin<'_, D>,
    query: Find,
    allowance: &mut Allowance,
    responses: &Meter,
    cache: &mut Option<PageCache>,
) -> Result<(Vec<u8>, Hold), Failure> {
    // Policy 1 and founding pins page their comparison under the version's
    // proof, row count and byte bound; a prepared pin has one proof.
    if let Some(wire_max) = pin.comparison_page_limit(query)? {
        let limit = allowance.response_bytes.min(wire_max as usize);
        let at = pin.at();
        let revision = pin.snapshot().revision;
        if cache
            .as_ref()
            .is_some_and(|cached| cached.at != at || cached.revision != revision)
        {
            *cache = None;
        }
        if let Some(wire) = cache.as_ref().and_then(|cached| cached.get(query)) {
            if wire.len() > limit {
                return Err(Failure::StagingCapacity("comparison response bytes"));
            }
            allowance.work = allowance
                .work
                .checked_sub(wire.len() as u128)
                .ok_or(Failure::StagingCapacity("comparison page work"))?;
            let hold = reserve_response(responses, wire.len())?;
            return Ok((wire.clone(), hold));
        }
        let batch = (!ComparisonPage::single(query)?)
            .then(|| reserve_response(responses, COMPARISON_SAMPLE_BYTES as usize + 128 * 1024))
            .and_then(Result::ok);
        let prefetch = batch.is_some();
        let mut reserved = match batch {
            Some(reserved) => reserved,
            None => reserve_response(responses, limit)?,
        };
        let mut replies = pin.exam_comparison_pages(
            query,
            &mut allowance.work,
            allowance.scratch_bytes,
            limit,
            prefetch,
        )?;
        let bytes = replies.remove(0);
        let hold = reserved
            .split_storage(
                Amounts::default().with(ResourceKind::HostBytes, bytes.capacity() as u128),
            )
            .map_err(|_| Failure::StagingCapacity("comparison response reservation"))?;
        if !replies.is_empty() {
            let size = replies.iter().map(Vec::capacity).sum::<usize>()
                + replies.capacity() * size_of::<Vec<u8>>();
            if let Ok(hold) = reserved
                .split_storage(Amounts::default().with(ResourceKind::HostBytes, size as u128))
            {
                *cache = Some(PageCache {
                    at,
                    revision,
                    first: query.index + COMPARISON_PAGE_ROWS,
                    pages: replies,
                    _reservation: hold,
                });
            }
        }
        return Ok((bytes, hold));
    }
    check_prepared(pin, query)?;
    let comparison = pin.comparison(query.index, &mut allowance.work)?;
    let proof = comparison.plan(&mut allowance.work, allowance.scratch_bytes)?;
    if proof.length() > allowance.response_bytes {
        return Err(Failure::StagingCapacity("comparison response bytes"));
    }
    let reservation = reserve_response(responses, proof.length())?;
    Ok((proof.encode(&mut allowance.work)?, reservation))
}

impl Offer {
    pub(crate) fn data<S: CatalogSource, D: Clone>(
        &self,
        node: &Coordinator<S, D>,
        route: Route,
        get: Get,
        allowance: &mut Allowance,
    ) -> Result<Bulk, Failure> {
        let pin = node.read_on(self.branch, Select::At(self.at))?;
        if route != self.route {
            return Err(Failure::WrongBranch);
        }
        if Get::from_inventory(get.request, self.inventory, get.offset)? != get {
            return Err(Error::InvalidValue("comparison bulk request").into());
        }
        let length = get.length as usize;
        let next = allowance
            .transport_bytes
            .checked_sub(u64::from(get.length))
            .ok_or(Failure::StagingCapacity("comparison transport bytes"))?;
        let live = self
            .bytes
            .len()
            .checked_add(length)
            .ok_or(Error::LengthOverflow)?;
        if live > allowance.response_bytes {
            return Err(Failure::StagingCapacity("comparison bulk response bytes"));
        }
        let message = 3 + Data::MIN_ENCODED_LEN + length.ilog2() as usize / 7 + 1 + length;
        let message_limit = pin
            .parameters()
            .value(6, "MessageLimit")
            .ok_or(Failure::Invalid("missing MessageLimit"))?;
        if message as u128 > message_limit {
            return Err(Error::InvalidValue("comparison bulk message length").into());
        }
        let offset = usize::try_from(get.offset).map_err(|_| Error::LengthOverflow)?;
        let reservation = reserve_response(&self.responses, length)?;
        let mut content = Vec::new();
        content
            .try_reserve_exact(length)
            .map_err(|_| Failure::StagingCapacity("comparison bulk allocation"))?;
        content.extend_from_slice(&self.bytes[offset..offset + length]);
        let reply = Data {
            get,
            total: self.inventory.length,
            content: Some(Part::new(content)?),
        };
        reply.check_for(get, Some(self.inventory.length))?;
        allowance.transport_bytes = next;
        Ok(Bulk {
            data: reply,
            _reservation: reservation,
        })
    }
}

/// Records which local publication and checked context the request depends on.
pub(crate) struct Request {
    at: At,
    branch: BranchSnapshot,
    route: Route,
    query: Find,
    binding: [Hash; 5],
}

impl Request {
    pub(crate) fn begin<D>(
        route: Route,
        pin: &ReadPin<'_, D>,
        query: Find,
        allowance: &mut Allowance,
    ) -> Result<Self, Failure> {
        select(route, pin, query)?;
        let comparison = requested(pin, query, &mut allowance.work)?;
        Ok(Self {
            at: pin.at(),
            branch: pin.snapshot(),
            route,
            query,
            binding: comparison.binding(),
        })
    }

    /// Check membership against local history once the full reply arrives.
    pub(crate) fn verify<S: CatalogSource, D: Clone>(
        &self,
        node: &Coordinator<S, D>,
        found: &Control,
        bytes: &[u8],
        allowance: &mut Allowance,
    ) -> Result<(), Failure> {
        let pin = node.read_on(self.branch, Select::At(self.at))?;
        let header = select(self.route, &pin, self.query)?;
        let founding = pin.block_version() == BlockVersion::Founding;
        if !founding {
            check_prepared(&pin, self.query)?;
        }
        found.check(self.route)?;
        let Control::Found { query, item } = found else {
            return Err(Error::InvalidValue("expected comparison Found").into());
        };
        if *query != self.query {
            return Err(Error::InvalidValue("comparison Found selector").into());
        }
        let inv = item.ok_or(Failure::MissingData)?;
        let limit = if founding {
            ComparisonPage::safety_byte_limit(*query)?
        } else {
            object_limit(KIND).expect("comparison proof limit")
        };
        if inv.length != bytes.len() as u64
            || inv.length > limit
            || !possible_length(KIND, inv.length)
        {
            return Err(Error::InvalidValue("comparison transport length").into());
        }
        let transport =
            allowance
                .transport_bytes
                .checked_sub(inv.length)
                .ok_or(Failure::StagingCapacity(
                    "comparison verify transport bytes",
                ))?;
        if bytes.len() > allowance.response_bytes {
            return Err(Failure::StagingCapacity("comparison verify response bytes"));
        }

        let comparison = requested(&pin, *query, &mut allowance.work)?;
        if comparison.binding() != self.binding {
            return Err(Failure::WrongBranch);
        }
        // ComparisonProof 3: each row's version 4 result ID under the
        // checked draw and endpoints, its stored kind and ordinal and its
        // path to the BlockHeader 8 item root.
        if let Some(context) = comparison.safety_context() {
            let rows = nacre_codec::exam::SAFETY_ROWS as u64;
            let page = ComparisonPage::for_find(*query, rows, header.item_count)?;
            let depth = u64::BITS - (header.item_count - 1).leading_zeros();
            let demand = 2 * u128::from(inv.length)
                + u128::from(page.count) * (98 + 32 + 64 * u128::from(depth));
            allowance.work = allowance
                .work
                .checked_sub(demand)
                .ok_or(Failure::StagingCapacity("comparison verify work"))?;
            allowance.transport_bytes = transport;
            verify_safety_page(&header, *query, inv, bytes, &context)?;
            return Ok(());
        }
        let [_, _, draw, before, after] = self.binding;
        let context = ComparisonContext {
            draw,
            before,
            after,
            migration: comparison.migration(),
            entries: comparison.entries(),
        };
        // Transport digest, row digests and their paths. Charge the worst
        // depth for this checked count even when an odd tail omits siblings.
        let depth = u64::BITS - (header.item_count - 1).leading_zeros();
        let demand = 2 * u128::from(inv.length)
            + context.entries.len() as u128 * (98 + 32 + 64 * u128::from(depth));
        allowance.work = allowance
            .work
            .checked_sub(demand)
            .ok_or(Failure::StagingCapacity("comparison verify work"))?;
        allowance.transport_bytes = transport;
        verify_comparison(&header, *query, inv, bytes, &context)?;
        Ok(())
    }
}
