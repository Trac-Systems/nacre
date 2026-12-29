//! Correlation for one authenticated peer on one selected route (11 §2).
//! Create a fresh exchange on reconnect. Request numbers belong to the
//! exchange direction, independent of the handles on the local IPC socket.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use nacre_codec::{Decode, Encode, Error, Reader};

use crate::gossip::version;
use crate::message::VERSION;
use crate::transfer::PART_BYTES;
use crate::{Control, Data, Find, Get, Hello, Locate, Route};

pub(crate) const PART_TIMEOUT: Duration = Duration::from_secs(20);
const OUTSTANDING: usize = 16;
const MAX_TRANSFER_PACKET: usize = PART_BYTES + 70;

/// A remote `nacre-data/7` packet. IPC SendControl and ReceiveControl use
/// [Control] directly because Get and Data have dedicated IPC messages.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Packet {
    Control(Control),
    Get(Get),
    Data(Data),
}

impl Packet {
    pub fn encode(&self, route: Route) -> Result<Vec<u8>, Error> {
        route.net.check()?;
        let mut bytes = VERSION.encode_to_vec();
        match self {
            Self::Control(packet) => return packet.encode_packet(route),
            Self::Get(get) => {
                get.check()?;
                4u8.encode(&mut bytes);
                get.encode(&mut bytes);
            }
            Self::Data(data) => {
                data.check()?;
                5u8.encode(&mut bytes);
                data.encode(&mut bytes);
            }
        }
        Ok(bytes)
    }

    pub fn decode(route: Route, bytes: &[u8]) -> Result<Self, Error> {
        route.net.check()?;
        if bytes.len() > MAX_TRANSFER_PACKET {
            return Err(Error::InvalidValue("transfer packet length"));
        }
        let mut reader = Reader::new(bytes);
        version(&mut reader, VERSION)?;
        let packet = match u8::decode(&mut reader)? {
            4 => Self::Get(Get::decode(&mut reader)?),
            5 => Self::Data(Data::decode(&mut reader)?),
            _ => return Control::decode_packet(route, bytes).map(Self::Control),
        };
        if reader.remaining() != 0 {
            return Err(Error::TrailingBytes(reader.remaining()));
        }
        Ok(packet)
    }
}

#[derive(Clone, Debug)]
enum Query {
    Locate(Locate),
    Find(Find),
    Get(Get),
}

const PROOF_SLOTS: usize = 2;

impl Query {
    fn is_proof(&self) -> bool {
        let kind = match self {
            Self::Find(query) => query.kind,
            Self::Get(query) => query.kind,
            Self::Locate(_) => return false,
        };
        matches!(kind, 64 | 70..=72)
    }
}

#[derive(Default)]
struct Requests(BTreeMap<u64, (Instant, Query)>);

impl Requests {
    fn insert(&mut self, number: u64, query: Query, now: Instant) -> Result<(), Error> {
        self.0.retain(|_, (deadline, _)| now < *deadline);
        let ordinary = self
            .0
            .values()
            .filter(|(_, pending)| !pending.is_proof())
            .count();
        if self.0.len() >= OUTSTANDING
            || self.0.contains_key(&number)
            || (!query.is_proof() && ordinary >= OUTSTANDING - PROOF_SLOTS)
        {
            return Err(Error::InvalidValue("duplicate or excess exchange request"));
        }
        self.0.insert(number, (now + PART_TIMEOUT, query));
        Ok(())
    }

    fn complete(
        &mut self,
        number: u64,
        now: Instant,
        consume: bool,
        check: impl FnOnce(&Query) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let (_, query) = self
            .0
            .get(&number)
            .filter(|(deadline, _)| now < *deadline && *deadline <= now + PART_TIMEOUT)
            .ok_or(Error::InvalidValue("stale exchange reply"))?;
        check(query)?;
        if consume {
            self.0.remove(&number);
        }
        Ok(())
    }
}

/// A single authenticated stream and route. The transport supplies the peer
/// identity and sends the pinned local Hello when opening the stream.
pub struct Exchange {
    local: Hello,
    remote: Option<Hello>,
    incoming: Requests,
    outgoing: Requests,
}

impl Exchange {
    pub fn new(local: Hello) -> Result<Self, Error> {
        local.check()?;
        Ok(Self {
            local,
            remote: None,
            incoming: Requests::default(),
            outgoing: Requests::default(),
        })
    }

    pub fn remote_supports(&self, kind: u8) -> bool {
        self.remote
            .as_ref()
            .is_some_and(|peer| peer.kinds.as_slice().binary_search(&kind).is_ok())
    }

    pub fn receive(&mut self, packet: &Control, now: Instant) -> Result<(), Error> {
        packet.check(self.local.route)?;
        packet.check_protocol(self.local.protocol)?;
        if let Control::Hello(peer) = packet {
            if self.remote.is_some() {
                return Err(Error::InvalidValue("duplicate hello"));
            }
            self.local.check_peer(peer)?;
            self.remote = Some(peer.clone());
            return Ok(());
        }
        self.control(packet, true, now, true)
    }

    pub fn send(&mut self, packet: &Control, now: Instant) -> Result<(), Error> {
        packet.check(self.local.route)?;
        packet.check_protocol(self.local.protocol)?;
        self.control(packet, false, now, true)
    }

    /// Reserve queries immediately. Leave remote queries outstanding until
    /// the child acknowledges that a response was queued.
    pub(crate) fn prepare_send(&mut self, packet: &Control, now: Instant) -> Result<(), Error> {
        packet.check(self.local.route)?;
        packet.check_protocol(self.local.protocol)?;
        self.control(packet, false, now, false)
    }

    fn control(
        &mut self,
        packet: &Control,
        inbound: bool,
        now: Instant,
        consume: bool,
    ) -> Result<(), Error> {
        if self.remote.is_none() {
            return Err(Error::InvalidValue("missing hello"));
        }
        let (requests, replies) = if inbound {
            (&mut self.incoming, &mut self.outgoing)
        } else {
            (&mut self.outgoing, &mut self.incoming)
        };
        match packet {
            Control::Locate(query) => {
                requests.insert(query.request, Query::Locate(query.clone()), now)
            }
            Control::Find(query) => requests.insert(query.request, Query::Find(*query), now),
            Control::Page(page) => {
                replies.complete(page.request, now, consume, |query| match query {
                    Query::Locate(locate) => page.check_for(self.local.route, locate).map(|_| ()),
                    _ => Err(Error::InvalidValue("page query")),
                })
            }
            Control::Found { query, .. } => {
                replies.complete(query.request, now, consume, |original| match original {
                    Query::Find(find) if find == query => Ok(()),
                    _ => Err(Error::InvalidValue("found echo")),
                })
            }
            Control::Inv(_) | Control::Feed { .. } => Ok(()),
            Control::Hello(_) => Err(Error::InvalidValue("duplicate hello")),
        }
    }

    pub(crate) fn cancel_control(&mut self, packet: &Control, sent_at: Instant) {
        let request = match packet {
            Control::Locate(query) => query.request,
            Control::Find(query) => query.request,
            _ => return,
        };
        if self
            .outgoing
            .0
            .get(&request)
            .is_some_and(|(deadline, _)| *deadline == sent_at + PART_TIMEOUT)
        {
            self.cancel(request);
        }
    }

    /// Cancel an outgoing wire request. Late replies to it are discarded.
    /// Use a fresh number when retrying within the same connection.
    pub fn cancel(&mut self, request: u64) {
        self.outgoing.0.remove(&request);
    }

    pub(crate) fn outgoing_contains(&self, number: u64, now: Instant) -> bool {
        self.outgoing
            .0
            .get(&number)
            .is_some_and(|(deadline, _)| now < *deadline)
    }

    pub fn send_get(&mut self, get: Get, now: Instant) -> Result<(), Error> {
        get.check()?;
        if !self.remote_supports(get.kind) {
            return Err(Error::InvalidValue("remote get capability"));
        }
        self.outgoing.insert(get.request, Query::Get(get), now)
    }

    pub fn receive_get(&mut self, get: Get, now: Instant) -> Result<(), Error> {
        get.check()?;
        if self.remote.is_none()
            || self
                .local
                .kinds
                .as_slice()
                .binary_search(&get.kind)
                .is_err()
        {
            return Err(Error::InvalidValue("local get capability"));
        }
        self.incoming.insert(get.request, Query::Get(get), now)
    }

    pub fn send_data(&mut self, data: &Data, now: Instant) -> Result<(), Error> {
        Self::data(&mut self.incoming, data, now)
    }

    /// Complete an outstanding Get. On a founding domain the first part of
    /// a copy must carry the founding selector. A refused part still
    /// consumes its request, so a late duplicate is never used.
    pub fn receive_data(&mut self, data: &Data, now: Instant) -> Result<(), Error> {
        Self::data(&mut self.outgoing, data, now)?;
        self.check_first_part(data)
    }

    /// The protocol check of a received or locally staged first part.
    pub fn check_first_part(&self, data: &Data) -> Result<(), Error> {
        match &data.content {
            Some(part) if data.get.offset == 0 => {
                self.local
                    .protocol
                    .check_first_part(data.get.kind, data.total, part.as_slice())
            }
            _ => Ok(()),
        }
    }

    pub fn protocol(&self) -> crate::locator::DataProtocol {
        self.local.protocol
    }

    fn data(requests: &mut Requests, data: &Data, now: Instant) -> Result<(), Error> {
        requests.complete(data.get.request, now, true, |query| match query {
            Query::Get(get) => data.check_for(*get, None),
            _ => Err(Error::InvalidValue("data query")),
        })
    }
}
