//! Single work-chain discovery and untrusted fetch hints (11 §2).
//! The caller supplies one view of height -> ID, e.g. BlockHistory::id_at.
//! Nothing here verifies a header, assigns weight or chooses a branch.

use crate::gossip::{
    FOUNDING_PARAMETER_BYTES, Inv, Net, PREPARED_PARAMETER_BYTES, enabled, version,
};
use crate::message::VERSION;
use crate::transfer::PART_BYTES;
use nacre_codec::{Decode, Encode, Error, Hash, HashContext, List, Reader, hash_object};

pub const PROTOCOL: &str = "nacre-data/7";
pub const PAGE_ENTRIES: usize = 128;
const LOCATOR_VERSION: u16 = 2;
const MAX_CONTROL_PACKET: usize = 5177;
const ZERO: Hash = [0; 32];
pub const SINGLE_ROW_KEY: Hash = {
    let mut key = ZERO;
    key[0] = 1;
    key
};

// A standalone record retains its own version when nested in a packet.
// Found starts with exactly the same fields as Find, including that version.
macro_rules! record {
    ($name:ident, $version:expr, { $($field:ident : $ty:ty),+ }) => {
        impl Encode for $name {
            fn encode(&self, out: &mut Vec<u8>) {
                $version.encode(out);
                $(self.$field.encode(out);)+
            }
        }

        impl Decode for $name {
            const MIN_ENCODED_LEN: usize = 2 $(+ <$ty>::MIN_ENCODED_LEN)+;
            fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
                version(reader, $version)?;
                let record = Self { $($field: <$ty>::decode(reader)?),+ };
                record.check()?;
                Ok(record)
            }
        }
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Route {
    pub net: Net,
    pub genesis: Hash,
}
nacre_codec::impl_nbe_struct!(Route {
    net: Net,
    genesis: Hash
});

impl Route {
    pub fn topic(&self) -> Result<Hash, Error> {
        self.net.check()?;
        Ok(hash_object(HashContext::SwarmTopic, self))
    }
}

/// The direct data protocol of one checked domain. A founding network
/// negotiates only `nacre-data/8` with Hello 8 first. Earlier networks keep
/// `nacre-data/7` with Hello 7. The checked parameters select it, never a
/// peer.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum DataProtocol {
    Origin,
    Founding,
}

impl DataProtocol {
    /// The protocol of a network whose checked parameters are `table`. The
    /// founding schema can neither be introduced nor removed by a proposal,
    /// so every height of one network selects the same protocol.
    pub fn for_parameters(table: &nacre_rules::ParameterTable) -> Self {
        if table.is_founding() {
            Self::Founding
        } else {
            Self::Origin
        }
    }

    /// The Protomux protocol name of the data channel.
    pub fn name(self) -> &'static str {
        match self {
            Self::Origin => PROTOCOL,
            Self::Founding => crate::message::founding::PROTOCOL,
        }
    }

    pub fn hello_version(self) -> u16 {
        match self {
            Self::Origin => HELLO_VERSION,
            Self::Founding => crate::message::founding::HELLO_VERSION,
        }
    }

    fn for_hello_version(version: u16) -> Result<Self, Error> {
        match version {
            HELLO_VERSION => Ok(Self::Origin),
            crate::message::founding::HELLO_VERSION => Ok(Self::Founding),
            actual => Err(Error::UnsupportedVersion {
                expected: HELLO_VERSION,
                actual,
            }),
        }
    }

    /// Transport kinds this protocol may advertise, request or announce.
    pub fn enabled(self, kind: u8) -> bool {
        match self {
            Self::Origin => enabled(kind),
            Self::Founding => crate::message::founding::enabled(kind),
        }
    }

    fn parameter_bytes(self) -> u64 {
        match self {
            Self::Origin => PREPARED_PARAMETER_BYTES,
            Self::Founding => FOUNDING_PARAMETER_BYTES,
        }
    }

    /// Check the first part of a direct copy before any byte is used. On a
    /// founding domain an older or mixed selector is refused. A part that
    /// holds the whole object is checked exactly. Otherwise only its
    /// leading selector is available here. Owners still decode the object.
    pub fn check_first_part(self, kind: u8, total: u64, part: &[u8]) -> Result<(), Error> {
        match self {
            Self::Origin if kind == 32 => {
                if total != part.len() as u64 {
                    return Err(Error::InvalidValue("parameter table first part"));
                }
                self.check_object(kind, part)
            }
            Self::Origin => Ok(()),
            Self::Founding => crate::message::founding::check_part(kind, total, part),
        }
    }

    /// Check a whole object at a transport kind before use.
    pub fn check_object(self, kind: u8, bytes: &[u8]) -> Result<(), Error> {
        match self {
            Self::Origin if kind == 32 => {
                if bytes.len() as u64 != self.parameter_bytes() {
                    return Err(Error::InvalidValue("parameter table length"));
                }
                nacre_rules::ParameterTable::decode_exact(bytes).map(drop)
            }
            Self::Origin => Ok(()),
            Self::Founding => crate::message::founding::check_selector(kind, bytes),
        }
    }
}

/// `Hello(version:u16, Net, genesis:Hash, split:option<Hash>, kinds:list<u8,128>)`:
/// version 7 on `nacre-data/7` and version 8 on `nacre-data/8`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Hello {
    pub protocol: DataProtocol,
    pub route: Route,
    pub split: Option<Hash>,
    pub kinds: List<u8, 128>,
}
const HELLO_VERSION: u16 = 7;

impl Encode for Hello {
    fn encode(&self, out: &mut Vec<u8>) {
        self.protocol.hello_version().encode(out);
        self.route.encode(out);
        self.split.encode(out);
        self.kinds.encode(out);
    }
}

impl Decode for Hello {
    const MIN_ENCODED_LEN: usize = 2
        + Route::MIN_ENCODED_LEN
        + <Option<Hash>>::MIN_ENCODED_LEN
        + <List<u8, 128>>::MIN_ENCODED_LEN;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let protocol = DataProtocol::for_hello_version(u16::decode(reader)?)?;
        let hello = Self {
            protocol,
            route: Route::decode(reader)?,
            split: Option::decode(reader)?,
            kinds: List::decode(reader)?,
        };
        hello.check()?;
        Ok(hello)
    }
}

impl Hello {
    /// An earlier network's Hello 7 on `nacre-data/7`.
    pub fn origin(route: Route, split: Option<Hash>, kinds: List<u8, 128>) -> Self {
        Self {
            protocol: DataProtocol::Origin,
            route,
            split,
            kinds,
        }
    }

    pub fn check(&self) -> Result<(), Error> {
        self.route.net.check()?;
        let fork = self.route.net.fork;
        match self.split {
            None if fork == 0 => {}
            Some(hash) if fork != 0 && hash[..4] == fork.to_le_bytes() => {}
            _ => return Err(Error::InvalidValue("split")),
        }
        let kinds = self.kinds.as_slice();
        if kinds.iter().any(|&k| !self.protocol.enabled(k))
            || kinds.windows(2).any(|p| p[0] >= p[1])
        {
            return Err(Error::InvalidValue("hello kinds"));
        }
        Ok(())
    }

    /// A peer must use the same protocol, Hello version, route and split.
    pub fn check_peer(&self, peer: &Self) -> Result<(), Error> {
        self.check()?;
        peer.check()?;
        if self.protocol != peer.protocol {
            return Err(Error::InvalidValue("hello protocol"));
        }
        if self.route != peer.route || self.split != peer.split {
            return Err(Error::InvalidValue("hello domain"));
        }
        Ok(())
    }

    /// Accept a peer only on this domain's protocol, with its exact Hello
    /// record first. An older protocol or Hello version is refused before
    /// any other packet is read.
    pub fn negotiate(&self, protocol: &str, first: &[u8]) -> Result<Self, Error> {
        if protocol != self.protocol.name() {
            return Err(Error::InvalidValue("data protocol"));
        }
        let peer = Self::decode_exact(first)?;
        self.check_peer(&peer)?;
        Ok(peer)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Point {
    pub index: u64,
    pub id: Hash,
}
nacre_codec::impl_nbe_struct!(Point {
    index: u64,
    id: Hash
});
pub type Points = List<Point, PAGE_ENTRIES>;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Locate {
    pub request: u64,
    pub anchors: Points,
    pub limit: u16,
}
record!(Locate, LOCATOR_VERSION, {
    request: u64,
    anchors: Points,
    limit: u16
});

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Page {
    pub request: u64,
    pub common: Option<Point>,
    pub entries: Points,
    pub more: bool,
}
record!(Page, LOCATOR_VERSION, { request: u64, common: Option<Point>, entries: Points, more: bool });

impl Locate {
    /// Start at the supplied tip and fall back exponentially to genesis.
    pub fn from_history(
        request: u64,
        tip: u64,
        limit: u16,
        mut id_at: impl FnMut(u64) -> Option<Hash>,
    ) -> Result<Self, Error> {
        check_limit(limit)?;
        let mut anchors = Vec::new();
        let mut index = tip;
        let mut step = 1u64;
        loop {
            let id = id_at(index).ok_or(Error::InvalidValue("missing locator anchor"))?;
            anchors.push(Point { index, id });
            if index == 0 {
                break;
            }
            index = index.saturating_sub(step);
            step = step.saturating_mul(2);
        }
        Ok(Self {
            request,
            anchors: Points::new(anchors)?,
            limit,
        })
    }

    fn check(&self) -> Result<(), Error> {
        check_limit(self.limit)?;
        let anchors = self.anchors.as_slice();
        if anchors.is_empty() || anchors.windows(2).any(|p| p[0].index <= p[1].index) {
            return Err(Error::InvalidValue("locator anchors"));
        }
        Ok(())
    }

    fn check_route(&self, route: Route) -> Result<(), Error> {
        self.check()?;
        if self
            .anchors
            .as_slice()
            .last()
            .is_some_and(|p| p.index == 0 && p.id != route.genesis)
        {
            return Err(Error::InvalidValue("locator genesis"));
        }
        Ok(())
    }

    /// Reply with the first shared anchor and consecutive IDs, peeking
    /// one position ahead to tell the requester whether it can continue.
    pub fn reply(
        &self,
        route: Route,
        mut id_at: impl FnMut(u64) -> Option<Hash>,
    ) -> Result<Page, Error> {
        route.net.check()?;
        self.check_route(route)?;
        let common = self
            .anchors
            .as_slice()
            .iter()
            .copied()
            .find(|p| id_at(p.index) == Some(p.id));
        let mut entries = Vec::new();
        let mut more = false;
        if let Some(point) = common {
            let mut last = point.index;
            while let Some(index) = last.checked_add(1) {
                let Some(id) = id_at(index) else { break };
                if entries.len() == usize::from(self.limit) {
                    more = true;
                    break;
                }
                entries.push(Point { index, id });
                last = index;
            }
        }
        Ok(Page {
            request: self.request,
            common,
            entries: Points::new(entries)?,
            more,
        })
    }
}

fn check_limit(limit: u16) -> Result<(), Error> {
    if !(1..=PAGE_ENTRIES).contains(&usize::from(limit)) {
        return Err(Error::InvalidValue("locator limit"));
    }
    Ok(())
}

impl Page {
    fn check(&self) -> Result<(), Error> {
        let entries = self.entries.as_slice();
        if self.more && entries.is_empty() {
            return Err(Error::InvalidValue("page without progress"));
        }
        match self.common {
            None if entries.is_empty() => Ok(()),
            Some(point) => {
                let mut last = point.index;
                for entry in entries {
                    if last.checked_add(1) != Some(entry.index) {
                        return Err(Error::InvalidValue("page sequence"));
                    }
                    last = entry.index;
                }
                if self.more && last == u64::MAX {
                    return Err(Error::LengthOverflow);
                }
                Ok(())
            }
            _ => Err(Error::InvalidValue("page common")),
        }
    }

    fn check_route(&self, route: Route) -> Result<(), Error> {
        self.check()?;
        if self
            .common
            .is_some_and(|p| p.index == 0 && p.id != route.genesis)
        {
            return Err(Error::InvalidValue("page genesis"));
        }
        Ok(())
    }

    /// Validate the remote echo against a particular outstanding query.
    /// The returned resume point has no authority over the local history.
    pub fn check_for(&self, route: Route, query: &Locate) -> Result<Option<Point>, Error> {
        route.net.check()?;
        query.check_route(route)?;
        self.check_route(route)?;
        if self.request != query.request
            || self.entries.as_slice().len() > usize::from(query.limit)
            || self
                .common
                .is_some_and(|p| !query.anchors.as_slice().contains(&p))
        {
            return Err(Error::InvalidValue("page echo"));
        }
        Ok(self
            .entries
            .as_slice()
            .last()
            .copied()
            .filter(|_| self.more))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Find {
    pub request: u64,
    pub kind: u8,
    pub anchor: Hash,
    pub key: Hash,
    pub index: u64,
}
record!(Find, VERSION, {
    request: u64,
    kind: u8,
    anchor: Hash,
    key: Hash,
    index: u64
});

impl Find {
    fn check(&self) -> Result<(), Error> {
        let valid = match self.kind {
            7 | 50 => self.key == ZERO && self.index == 0,
            13 | 15 | 53..=55 | 57 | 58 | 64 | 65 | 67 => self.index == 0,
            51 | 69..=71 => self.key == ZERO,
            72 => matches!(self.key, ZERO | SINGLE_ROW_KEY),
            56 => (1..=128).contains(&self.index),
            _ => false,
        };
        if !valid {
            return Err(Error::InvalidValue("find selector"));
        }
        Ok(())
    }

    /// Once the target's history is known, check its comparison selector.
    /// Policy 0 uses a comparison offset. Policy 1 uses an absolute leaf.
    pub fn check_historical_selector(
        &self,
        policy: impl Into<crate::gossip::WireProfile>,
    ) -> Result<(), Error> {
        self.check()?;
        if self.kind == 72
            && self.key == SINGLE_ROW_KEY
            && policy.into() == crate::gossip::WireProfile::Prepared
        {
            return Err(Error::InvalidValue("historical comparison selector"));
        }
        Ok(())
    }

    /// Validate the complete Found echo before using its advertised locator.
    pub fn check_found(&self, route: Route, reply: &Control) -> Result<Option<Inv>, Error> {
        reply.check(route)?;
        match reply {
            Control::Found { query, item } if self == query => Ok(*item),
            _ => Err(Error::InvalidValue("found echo")),
        }
    }

    /// Check that the framed public proof answers this selector. Root and
    /// schedule verification still use the caller's authenticated history.
    pub fn check_proof_selector(
        &self,
        policy: impl Into<crate::gossip::WireProfile>,
        bytes: &[u8],
    ) -> Result<(), Error> {
        let policy = policy.into();
        self.check_historical_selector(policy)?;
        crate::inline::check_proof_selector(self, policy, bytes)
    }
}

/// §2 packets on the control path. Get and Data must never use these IPC tags.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Control {
    Hello(Hello),
    Locate(Locate),
    Page(Page),
    Inv(Inv),
    Feed {
        inv: Inv,
        key: Hash,
        first: u64,
        count: u64,
    },
    Find(Find),
    Found {
        query: Find,
        item: Option<Inv>,
    },
}

impl Control {
    pub(crate) fn reply_number(&self) -> Option<u64> {
        match self {
            Self::Page(page) => Some(page.request),
            Self::Found { query, .. } => Some(query.request),
            _ => None,
        }
    }

    pub fn check(&self, route: Route) -> Result<(), Error> {
        route.net.check()?;
        let inventory = |inv: &Inv| {
            inv.check()?;
            if inv.net != route.net {
                return Err(Error::InvalidValue("inventory domain"));
            }
            Ok(())
        };
        match self {
            Self::Hello(hello) => {
                hello.check()?;
                if hello.route != route {
                    return Err(Error::InvalidValue("hello route"));
                }
            }
            Self::Locate(query) => query.check_route(route)?,
            Self::Page(page) => page.check_route(route)?,
            Self::Inv(inv) => inventory(inv)?,
            Self::Feed {
                inv, first, count, ..
            } => {
                inventory(inv)?;
                if *count != inv.length.div_ceil(PART_BYTES as u64)
                    || first.checked_add(count - 1).is_none()
                {
                    return Err(Error::InvalidValue("feed range"));
                }
            }
            Self::Find(query) => query.check()?,
            Self::Found { query, item } => {
                query.check()?;
                if let Some(inv) = item {
                    inventory(inv)?;
                    if inv.kind != query.kind {
                        return Err(Error::InvalidValue("found kind"));
                    }
                }
            }
        }
        Ok(())
    }

    /// Check every transport kind this packet names against the domain's
    /// protocol and require the parameter table length selected by the domain.
    pub fn check_protocol(&self, protocol: DataProtocol) -> Result<(), Error> {
        let (kind, inventory) = match self {
            Self::Hello(hello) => {
                if hello.protocol != protocol {
                    return Err(Error::InvalidValue("hello protocol"));
                }
                return Ok(());
            }
            Self::Locate(_) | Self::Page(_) => return Ok(()),
            Self::Inv(inv) | Self::Feed { inv, .. } => (inv.kind, Some(inv)),
            Self::Find(query) => (query.kind, None),
            Self::Found { query, item } => (query.kind, item.as_ref()),
        };
        if !protocol.enabled(kind) {
            return Err(Error::InvalidValue("protocol kind"));
        }
        if inventory.is_some_and(|inv| inv.kind == 32 && inv.length != protocol.parameter_bytes()) {
            return Err(Error::InvalidValue("protocol parameter table length"));
        }
        Ok(())
    }

    pub fn encode_packet(&self, route: Route) -> Result<Vec<u8>, Error> {
        self.check(route)?;
        let mut out = VERSION.encode_to_vec();
        let tag: u8 = match self {
            Self::Hello(_) => 0,
            Self::Locate(_) => 1,
            Self::Page(_) => 2,
            Self::Inv(_) => 3,
            Self::Feed { .. } => 6,
            Self::Find(_) => 7,
            Self::Found { .. } => 8,
        };
        tag.encode(&mut out);
        match self {
            Self::Hello(hello) => hello.encode(&mut out),
            Self::Locate(locate) => locate.encode(&mut out),
            Self::Page(page) => page.encode(&mut out),
            Self::Inv(inv) => inv.encode(&mut out),
            Self::Feed {
                inv,
                key,
                first,
                count,
            } => {
                VERSION.encode(&mut out);
                inv.encode(&mut out);
                key.encode(&mut out);
                first.encode(&mut out);
                count.encode(&mut out);
            }
            Self::Find(query) => query.encode(&mut out),
            Self::Found { query, item } => {
                query.encode(&mut out);
                item.encode(&mut out);
            }
        }
        Ok(out)
    }

    pub fn decode_packet(route: Route, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_CONTROL_PACKET {
            return Err(Error::InvalidValue("control packet length"));
        }
        let reader = &mut Reader::new(bytes);
        version(reader, VERSION)?;
        let tag = u8::decode(reader)?;
        let packet = match tag {
            0 => Self::Hello(Hello::decode(reader)?),
            1 => Self::Locate(Locate::decode(reader)?),
            2 => Self::Page(Page::decode(reader)?),
            3 => Self::Inv(Inv::decode(reader)?),
            6 => {
                version(reader, VERSION)?;
                Self::Feed {
                    inv: Inv::decode(reader)?,
                    key: Hash::decode(reader)?,
                    first: u64::decode(reader)?,
                    count: u64::decode(reader)?,
                }
            }
            7 => Self::Find(Find::decode(reader)?),
            8 => Self::Found {
                query: Find::decode(reader)?,
                item: Option::decode(reader)?,
            },
            _ => return Err(Error::UnknownEnumTag(tag)),
        };
        if reader.remaining() != 0 {
            return Err(Error::TrailingBytes(reader.remaining()));
        }
        packet.check(route)?;
        Ok(packet)
    }
}
