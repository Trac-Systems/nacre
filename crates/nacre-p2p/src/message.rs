//! Spec 11 §4 startup and direction-specific application messages.
//! Publish/Deliver embed the canonical Gossip record from §3.

use crate::locator::{Control, Route};
use crate::transfer::{Data, Get, PeerHints};
use nacre_codec::{BoundedString, Decode, Encode, Error, List, Reader, Versioned};
use zeroize::Zeroizing;

pub use crate::gossip::{Channel, Payload};

pub const VERSION: u16 = 1;
pub const HANDSHAKE_VERSION: u16 = 2;
/// Complete frame, including the four-byte length prefix.
pub const MAX_FRAME: usize = 8 * 1024 * 1024;
pub const MAX_BODY: usize = MAX_FRAME - 4;
pub const MAX_CHANNEL: usize = 128;
pub const MAX_LOG: usize = 4096;
pub const MAX_INLINE: usize = 4 * 1024 * 1024;
pub type LogText = BoundedString<MAX_LOG>;
pub type RelayKeys = List<[u8; 32], 128>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayMode {
    Direct,
    Client,
    Serve,
}

nacre_codec::impl_nbe_enum!(RelayMode { 0 => Direct, 1 => Client, 2 => Serve });

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AckStatus {
    Queued,
    Refused,
    Unavailable,
}

nacre_codec::impl_nbe_enum!(AckStatus { 0 => Queued, 1 => Refused, 2 => Unavailable });

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CoreMessage {
    Join {
        channel: Channel,
    },
    Leave {
        channel: Channel,
    },
    Publish {
        channel: Channel,
        payload: Payload,
    },
    Fetch {
        route: Route,
        get: Get,
        peers_hint: PeerHints,
    },
    Serve {
        route: Route,
        peer: [u8; 32],
        data: Data,
    },
    SetRelay {
        mode: RelayMode,
        list: RelayKeys,
    },
    AddPeer {
        key: [u8; 32],
    },
    Stats,
    Shutdown,
    SendControl {
        route: Route,
        peer: [u8; 32],
        packet: Control,
    },
}

/// Snapshot of transport counts and cumulative byte counters since launch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StatsReply {
    pub peers: u16,
    pub outbound: u16,
    pub relayed: u16,
    pub in_flight: u32,
    pub sent: u64,
    pub received: u64,
}

nacre_codec::impl_nbe_struct!(StatsReply {
    peers: u16,
    outbound: u16,
    relayed: u16,
    in_flight: u32,
    sent: u64,
    received: u64,
});

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

nacre_codec::impl_nbe_enum!(LogLevel { 0 => Info, 1 => Warn, 2 => Error });

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SidecarMessage {
    Deliver {
        channel: Channel,
        from_peer: [u8; 32],
        payload: Payload,
    },
    FetchResult {
        route: Route,
        peer: [u8; 32],
        data: Data,
    },
    ServeRequest {
        /// The child-local IPC header handle, distinct from get.request.
        handle: u64,
        route: Route,
        peer: [u8; 32],
        get: Get,
    },
    PeerEvent {
        peer: [u8; 32],
        up: bool,
        via_relay: bool,
    },
    StatsReply(StatsReply),
    Log {
        level: LogLevel,
        text: LogText,
    },
    ReceiveControl {
        route: Route,
        peer: [u8; 32],
        packet: Control,
    },
    Ack {
        status: AckStatus,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Message<T> {
    pub request: u64,
    pub message: T,
}

/// The one-use secret has no Debug implementation and is wiped on drop.
pub(crate) struct Start(pub Zeroizing<[u8; 32]>);

impl Decode for Start {
    const MIN_ENCODED_LEN: usize = 32;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let mut secret = Zeroizing::new([0; 32]);
        secret.copy_from_slice(reader.take(32)?);
        Ok(Self(secret))
    }
}

pub(crate) fn decode_start(bytes: &[u8]) -> Result<Start, Error> {
    Ok(Versioned::<Start, HANDSHAKE_VERSION>::decode_exact(bytes)?.0)
}

pub(crate) fn encode_ready(accepted: bool) -> Vec<u8> {
    Versioned::<_, HANDSHAKE_VERSION>(accepted).encode_to_vec()
}

fn header(direction: u8, tag: u8, request: u64) -> Vec<u8> {
    let mut out = Vec::new();
    VERSION.encode(&mut out);
    direction.encode(&mut out);
    tag.encode(&mut out);
    request.encode(&mut out);
    out
}

fn read_header(bytes: &[u8], direction: u8) -> Result<(Reader<'_>, u8, u64), Error> {
    check_body(bytes)?;
    let mut reader = Reader::new(bytes);
    crate::gossip::version(&mut reader, VERSION)?;
    if u8::decode(&mut reader)? != direction {
        return Err(Error::InvalidValue("direction"));
    }
    let tag = u8::decode(&mut reader)?;
    let request = u64::decode(&mut reader)?;
    Ok((reader, tag, request))
}

fn check_body(bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() > MAX_BODY {
        return Err(Error::LengthLimit {
            length: bytes.len() as u64,
            max: MAX_BODY,
        });
    }
    Ok(())
}

fn check_echo(request: u64, nested: u64) -> Result<(), Error> {
    if request != nested {
        return Err(Error::InvalidValue("request echo"));
    }
    Ok(())
}

fn check_request(request: u64, operation: bool) -> Result<(), Error> {
    if (request != 0) != operation {
        return Err(Error::InvalidValue("request"));
    }
    Ok(())
}

fn finish(reader: Reader<'_>) -> Result<(), Error> {
    if reader.remaining() != 0 {
        return Err(Error::TrailingBytes(reader.remaining()));
    }
    Ok(())
}

impl CoreMessage {
    /// Apply context-independent admission before putting anything in
    /// the supervisor queue. Bad local requests must not kill the session.
    pub(crate) fn check(&self) -> Result<(), Error> {
        match self {
            Self::Publish { channel, payload } => payload.admit(channel),
            Self::Fetch { route, get, .. } => {
                route.net.check()?;
                get.check()
            }
            Self::Serve { route, data, .. } => {
                route.net.check()?;
                data.check()
            }
            Self::SendControl { route, packet, .. } => packet.check(*route),
            _ => Ok(()),
        }
    }
}

fn read_control(reader: &mut Reader<'_>) -> Result<(Route, [u8; 32], Control), Error> {
    let route = Route::decode(reader)?;
    route.net.check()?;
    let peer = <[u8; 32]>::decode(reader)?;
    let packet = Control::decode_packet(route, reader.take(reader.remaining())?)?;
    Ok((route, peer, packet))
}

pub fn encode_core(request: u64, message: &CoreMessage) -> Result<Vec<u8>, Error> {
    check_request(request, true)?;
    message.check()?;
    let tag = match message {
        CoreMessage::Join { .. } => 0,
        CoreMessage::Leave { .. } => 1,
        CoreMessage::Publish { .. } => 2,
        CoreMessage::Fetch { .. } => 3,
        CoreMessage::Serve { .. } => 4,
        CoreMessage::SetRelay { .. } => 5,
        CoreMessage::AddPeer { .. } => 6,
        CoreMessage::Stats => 7,
        CoreMessage::Shutdown => 8,
        CoreMessage::SendControl { .. } => 9,
    };
    let mut out = header(0, tag, request);
    match message {
        CoreMessage::Join { channel } | CoreMessage::Leave { channel } => channel.encode(&mut out),
        CoreMessage::Publish { channel, payload } => {
            channel.encode(&mut out);
            payload.encode(&mut out);
        }
        CoreMessage::Fetch {
            route,
            get,
            peers_hint,
        } => {
            check_echo(request, get.request)?;
            route.encode(&mut out);
            get.encode(&mut out);
            peers_hint.encode(&mut out);
        }
        CoreMessage::Serve { route, peer, data } => {
            route.encode(&mut out);
            peer.encode(&mut out);
            data.encode(&mut out);
        }
        CoreMessage::SetRelay { mode, list } => {
            mode.encode(&mut out);
            list.encode(&mut out);
        }
        CoreMessage::AddPeer { key } => key.encode(&mut out),
        CoreMessage::Stats | CoreMessage::Shutdown => {}
        CoreMessage::SendControl {
            route,
            peer,
            packet,
        } => {
            route.encode(&mut out);
            peer.encode(&mut out);
            out.extend(packet.encode_packet(*route)?);
        }
    }
    check_body(&out)?;
    Ok(out)
}

pub fn decode_core(bytes: &[u8]) -> Result<Message<CoreMessage>, Error> {
    let (mut reader, tag, request) = read_header(bytes, 0)?;
    check_request(request, true)?;
    let message = match tag {
        0 => CoreMessage::Join {
            channel: Channel::decode(&mut reader)?,
        },
        1 => CoreMessage::Leave {
            channel: Channel::decode(&mut reader)?,
        },
        2 => {
            let channel = Channel::decode(&mut reader)?;
            let payload = Payload::read(&mut reader, Some(&channel))?;
            CoreMessage::Publish { channel, payload }
        }
        3 => {
            let route = Route::decode(&mut reader)?;
            let get = Get::decode(&mut reader)?;
            check_echo(request, get.request)?;
            CoreMessage::Fetch {
                route,
                get,
                peers_hint: PeerHints::decode(&mut reader)?,
            }
        }
        4 => CoreMessage::Serve {
            route: Route::decode(&mut reader)?,
            peer: <[u8; 32]>::decode(&mut reader)?,
            data: Data::decode(&mut reader)?,
        },
        5 => CoreMessage::SetRelay {
            mode: RelayMode::decode(&mut reader)?,
            list: RelayKeys::decode(&mut reader)?,
        },
        6 => CoreMessage::AddPeer {
            key: <[u8; 32]>::decode(&mut reader)?,
        },
        7 => CoreMessage::Stats,
        8 => CoreMessage::Shutdown,
        9 => {
            let (route, peer, packet) = read_control(&mut reader)?;
            CoreMessage::SendControl {
                route,
                peer,
                packet,
            }
        }
        _ => return Err(Error::UnknownEnumTag(tag)),
    };
    finish(reader)?;
    Ok(Message { request, message })
}

pub fn encode_sidecar(request: u64, message: &SidecarMessage) -> Result<Vec<u8>, Error> {
    let tag = match message {
        SidecarMessage::Deliver { .. } => 0,
        SidecarMessage::FetchResult { .. } => 1,
        SidecarMessage::ServeRequest { .. } => 2,
        SidecarMessage::PeerEvent { .. } => 3,
        SidecarMessage::StatsReply(_) => 4,
        SidecarMessage::Log { .. } => 5,
        SidecarMessage::ReceiveControl { .. } => 6,
        SidecarMessage::Ack { .. } => 7,
    };
    check_request(request, matches!(tag, 1 | 2 | 4 | 7))?;
    let mut out = header(1, tag, request);
    match message {
        SidecarMessage::Deliver {
            channel,
            from_peer,
            payload,
        } => {
            channel.encode(&mut out);
            payload.admit(channel)?;
            from_peer.encode(&mut out);
            payload.encode(&mut out);
        }
        SidecarMessage::FetchResult { route, peer, data } => {
            route.net.check()?;
            check_echo(request, data.get.request)?;
            data.check()?;
            route.encode(&mut out);
            peer.encode(&mut out);
            data.encode(&mut out);
        }
        SidecarMessage::ServeRequest {
            handle,
            route,
            peer,
            get,
        } => {
            route.net.check()?;
            check_echo(request, *handle)?;
            get.check()?;
            route.encode(&mut out);
            peer.encode(&mut out);
            get.encode(&mut out);
        }
        SidecarMessage::PeerEvent {
            peer,
            up,
            via_relay,
        } => {
            peer.encode(&mut out);
            up.encode(&mut out);
            via_relay.encode(&mut out);
        }
        SidecarMessage::StatsReply(reply) => reply.encode(&mut out),
        SidecarMessage::Log { level, text } => {
            level.encode(&mut out);
            text.encode(&mut out);
        }
        SidecarMessage::ReceiveControl {
            route,
            peer,
            packet,
        } => {
            route.encode(&mut out);
            peer.encode(&mut out);
            out.extend(packet.encode_packet(*route)?);
        }
        SidecarMessage::Ack { status } => status.encode(&mut out),
    }
    check_body(&out)?;
    Ok(out)
}

pub fn decode_sidecar(bytes: &[u8]) -> Result<Message<SidecarMessage>, Error> {
    let (mut reader, tag, request) = read_header(bytes, 1)?;
    check_request(request, matches!(tag, 1 | 2 | 4 | 7))?;
    let message = match tag {
        0 => {
            let channel = Channel::decode(&mut reader)?;
            let from_peer = <[u8; 32]>::decode(&mut reader)?;
            let payload = Payload::read(&mut reader, Some(&channel))?;
            SidecarMessage::Deliver {
                channel,
                from_peer,
                payload,
            }
        }
        1 => {
            let route = Route::decode(&mut reader)?;
            let peer = <[u8; 32]>::decode(&mut reader)?;
            let data = Data::decode(&mut reader)?;
            check_echo(request, data.get.request)?;
            SidecarMessage::FetchResult { route, peer, data }
        }
        2 => SidecarMessage::ServeRequest {
            handle: request,
            route: Route::decode(&mut reader)?,
            peer: <[u8; 32]>::decode(&mut reader)?,
            get: Get::decode(&mut reader)?,
        },
        3 => SidecarMessage::PeerEvent {
            peer: <[u8; 32]>::decode(&mut reader)?,
            up: bool::decode(&mut reader)?,
            via_relay: bool::decode(&mut reader)?,
        },
        4 => SidecarMessage::StatsReply(StatsReply::decode(&mut reader)?),
        5 => SidecarMessage::Log {
            level: LogLevel::decode(&mut reader)?,
            text: LogText::decode(&mut reader)?,
        },
        6 => {
            let (route, peer, packet) = read_control(&mut reader)?;
            SidecarMessage::ReceiveControl {
                route,
                peer,
                packet,
            }
        }
        7 => SidecarMessage::Ack {
            status: AckStatus::decode(&mut reader)?,
        },
        _ => return Err(Error::UnknownEnumTag(tag)),
    };
    finish(reader)?;
    Ok(Message { request, message })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framing::{read_frame, write_frame};
    use crate::{Hello, Inv, Locate, Net, Page, Point, Points};
    use serde_json::Value;

    #[test]
    fn python_spec_frames() {
        let fixtures: Vec<Value> = serde_json::from_str(include_str!(
            "../../../sidecar/test/fixtures/ipc-frames.json"
        ))
        .unwrap();
        let peer = [7; 32];
        let route = Route {
            net: Net {
                network: 4,
                fork: 0,
            },
            genesis: [0; 32],
        };
        let point = |index: u8| Point {
            index: index.into(),
            id: [index; 32],
        };
        let blocks = Channel::new("nacre/4/0/blocks".to_owned()).unwrap();
        let data = [6, 0, 0, 0, 0, 0, 0];
        let inv = Inv {
            net: route.net,
            kind: 6,
            id: nacre_codec::h(nacre_codec::HashContext::BlockBody, &data),
            length: 7,
        };
        let payload = Payload::announce(&blocks, inv, Some(&data), MAX_INLINE).unwrap();
        let get = Get::from_inventory(13, inv, 0).unwrap();
        let query = crate::Find {
            request: 21,
            kind: 70,
            anchor: peer,
            key: [0; 32],
            index: 24703,
        };
        let send = |packet| CoreMessage::SendControl {
            route,
            peer,
            packet,
        };
        let data = Data {
            get,
            total: 7,
            content: Some(crate::Part::new(data.to_vec()).unwrap()),
        };
        let mut count = 0;
        for fixture in fixtures {
            let name = fixture["name"].as_str().unwrap();
            let wire = hex::decode(fixture["frame"].as_str().unwrap()).unwrap();
            let body = read_frame(&mut wire.as_slice()).unwrap();
            let encoded = match fixture["kind"].as_str().unwrap() {
                "start" => {
                    let secret: [u8; 32] = std::array::from_fn(|i| i as u8);
                    assert_eq!(*decode_start(&body).unwrap().0, secret);
                    Versioned::<_, HANDSHAKE_VERSION>(secret).encode_to_vec()
                }
                "ready" => {
                    let accepted = name == "ready-true";
                    assert_eq!(
                        Versioned::<bool, HANDSHAKE_VERSION>::decode_exact(&body)
                            .unwrap()
                            .0,
                        accepted
                    );
                    encode_ready(accepted)
                }
                "core" => {
                    let (request, message) = match name {
                        "join" => (
                            0x0102030405060708,
                            CoreMessage::Join {
                                channel: Channel::new("nacre/3/0/txs".into()).unwrap(),
                            },
                        ),
                        "leave" => (
                            u64::MAX,
                            CoreMessage::Leave {
                                channel: Channel::new("nacre/4294967295/4294967295/headers".into())
                                    .unwrap(),
                            },
                        ),
                        "publish" => (
                            3,
                            CoreMessage::Publish {
                                channel: blocks.clone(),
                                payload: payload.clone(),
                            },
                        ),
                        "fetch" => (
                            13,
                            CoreMessage::Fetch {
                                route,
                                get,
                                peers_hint: PeerHints::new(vec![peer]).unwrap(),
                            },
                        ),
                        "serve" => (
                            25,
                            CoreMessage::Serve {
                                route,
                                peer,
                                data: data.clone(),
                            },
                        ),
                        "send-hello" => (
                            11,
                            CoreMessage::SendControl {
                                route,
                                peer,
                                packet: Control::Hello(Hello {
                                    protocol: crate::DataProtocol::Origin,
                                    route,
                                    split: None,
                                    kinds: List::new(vec![5, 6, 58, 59, 70, 73]).unwrap(),
                                }),
                            },
                        ),
                        "send-locate" => (
                            12,
                            CoreMessage::SendControl {
                                route,
                                peer,
                                packet: Control::Locate(Locate {
                                    request: 9,
                                    anchors: Points::new((0..=2).rev().map(point).collect())
                                        .unwrap(),
                                    limit: 2,
                                }),
                            },
                        ),
                        "send-inv" => (14, send(Control::Inv(inv))),
                        "send-feed" => (
                            15,
                            send(Control::Feed {
                                inv,
                                key: peer,
                                first: 3,
                                count: 1,
                            }),
                        ),
                        "send-find" => (16, send(Control::Find(query))),
                        "set-relay-direct" => (
                            5,
                            CoreMessage::SetRelay {
                                mode: RelayMode::Direct,
                                list: RelayKeys::new(vec![]).unwrap(),
                            },
                        ),
                        "set-relay-client" => (
                            6,
                            CoreMessage::SetRelay {
                                mode: RelayMode::Client,
                                list: RelayKeys::new(vec![peer]).unwrap(),
                            },
                        ),
                        "set-relay-serve" => (
                            7,
                            CoreMessage::SetRelay {
                                mode: RelayMode::Serve,
                                list: RelayKeys::new(vec![peer]).unwrap(),
                            },
                        ),
                        "add-peer" => (8, CoreMessage::AddPeer { key: peer }),
                        "stats" => (9, CoreMessage::Stats),
                        "shutdown" => (10, CoreMessage::Shutdown),
                        _ => panic!("unknown fixture {name}"),
                    };
                    assert_eq!(
                        decode_core(&body).unwrap(),
                        Message {
                            request,
                            message: message.clone()
                        },
                        "{name}"
                    );
                    assert!(decode_sidecar(&body).is_err());
                    encode_core(request, &message).unwrap()
                }
                "sidecar" => {
                    let (request, message) = match name {
                        "deliver" => (
                            0,
                            SidecarMessage::Deliver {
                                channel: blocks.clone(),
                                from_peer: peer,
                                payload: payload.clone(),
                            },
                        ),
                        "fetch-result" => (
                            13,
                            SidecarMessage::FetchResult {
                                route,
                                peer,
                                data: data.clone(),
                            },
                        ),
                        "serve-request" => (
                            25,
                            SidecarMessage::ServeRequest {
                                handle: 25,
                                route,
                                peer,
                                get,
                            },
                        ),
                        "receive-found" => (
                            0,
                            SidecarMessage::ReceiveControl {
                                route,
                                peer,
                                packet: Control::Found {
                                    query,
                                    item: Some(Inv {
                                        net: route.net,
                                        kind: 70,
                                        id: peer,
                                        length: 592,
                                    }),
                                },
                            },
                        ),
                        "receive-page" => (
                            0,
                            SidecarMessage::ReceiveControl {
                                route,
                                peer,
                                packet: Control::Page(Page {
                                    request: 9,
                                    common: Some(point(2)),
                                    entries: Points::new(vec![point(3), point(4)]).unwrap(),
                                    more: true,
                                }),
                            },
                        ),
                        "peer-up" => (
                            0,
                            SidecarMessage::PeerEvent {
                                peer,
                                up: true,
                                via_relay: false,
                            },
                        ),
                        "peer-down-relay" => (
                            0,
                            SidecarMessage::PeerEvent {
                                peer,
                                up: false,
                                via_relay: true,
                            },
                        ),
                        "stats-reply" => (
                            9,
                            SidecarMessage::StatsReply(StatsReply {
                                peers: 4,
                                outbound: 3,
                                relayed: 2,
                                in_flight: 0x04030201,
                                sent: 0xfedcba9876543210,
                                received: u64::MAX,
                            }),
                        ),
                        "log" => (
                            0,
                            SidecarMessage::Log {
                                level: LogLevel::Warn,
                                text: LogText::new("état".into()).unwrap(),
                            },
                        ),
                        "ack-queued" => (
                            5,
                            SidecarMessage::Ack {
                                status: AckStatus::Queued,
                            },
                        ),
                        "ack-refused" => (
                            8,
                            SidecarMessage::Ack {
                                status: AckStatus::Refused,
                            },
                        ),
                        "ack-unavailable" => (
                            6,
                            SidecarMessage::Ack {
                                status: AckStatus::Unavailable,
                            },
                        ),
                        _ => panic!("unknown fixture {name}"),
                    };
                    assert_eq!(
                        decode_sidecar(&body).unwrap(),
                        Message {
                            request,
                            message: message.clone()
                        },
                        "{name}"
                    );
                    assert!(decode_core(&body).is_err());
                    encode_sidecar(request, &message).unwrap()
                }
                _ => panic!("unknown direction {name}"),
            };
            let mut framed = Vec::new();
            write_frame(&mut framed, &encoded).unwrap();
            assert_eq!(framed, wire, "{name}");
            count += 1;
        }
        assert_eq!(count, 31);
    }

    #[test]
    fn canonical_channel_names() {
        for family in [
            "blocks",
            "commits",
            "reveals",
            "txs",
            "proposals",
            "disputes",
            "releases",
            "headers",
        ] {
            for domain in ["0", "4294967295"] {
                let name = format!("nacre/4294967295/{domain}/{family}");
                let channel = Channel::new(name.clone()).unwrap();
                assert_eq!(
                    Channel::decode_exact(&channel.encode_to_vec())
                        .unwrap()
                        .as_str(),
                    name
                );
            }
        }
        for family in ["ticks", "notices", "registrations", "headers"] {
            assert!(Channel::new(format!("nacre/1/order/{family}")).is_err());
        }
        for name in [
            "nacre/1/0/micro",
            "nacre/1/0/conflicts",
            "nacre/1/0/providers",
            "nacre/1/0/relays",
            "nacre/0/0/txs",
            "nacre/01/0/txs",
            "nacre/1/00/txs",
            "nacre/+1/0/txs",
            "nacre/1/-1/txs",
            "nacre/4294967296/0/txs",
            "nacre/1/4294967296/txs",
            "nacre/1/0/ticks",
            "nacre/1/order/blocks",
            "nacre/1/0/txs/",
            "nacre/1/0/txs\n",
            "nacre/1\n/0/txs",
            "nacre/1/0/é",
            "nacre/1/0/unknown",
            "nacre/1/0/nacre-infer/1",
        ] {
            assert!(Channel::new(name.into()).is_err(), "{name}");
            let mut body = header(0, 0, 1);
            BoundedString::<MAX_CHANNEL>::new(name.into())
                .unwrap()
                .encode(&mut body);
            assert!(decode_core(&body).is_err(), "{name}");
        }
        assert!(Channel::new("x".repeat(128)).is_err());
        assert!(Channel::new("x".repeat(129)).is_err());
    }

    #[test]
    fn rejects_invalid_application_records() {
        let valid = encode_core(23, &CoreMessage::Stats).unwrap();
        for (index, value) in [(0, 2), (2, 1), (3, 255), (3, 3)] {
            let mut malformed = valid.clone();
            malformed[index] = value;
            assert!(decode_core(&malformed).is_err());
        }
        let mut trailing = valid.clone();
        trailing.push(0);
        assert!(decode_core(&trailing).is_err());
        for length in 0..valid.len() {
            assert!(decode_core(&valid[..length]).is_err());
        }
        assert!(decode_core(&header(0, 7, 0)).is_err());
        assert!(encode_core(0, &CoreMessage::Stats).is_err());
        let mut ack = header(1, 7, 1);
        ack.push(3);
        assert!(decode_sidecar(&ack).is_err());
        ack[4] = 0;
        ack[12] = 0;
        assert!(decode_sidecar(&ack).is_err());
        let mut event = header(1, 3, 0);
        event.extend([7; 32]);
        event.extend([1, 2]);
        assert!(decode_sidecar(&event).is_err());
        event[45] = 0;
        event[44] = 2;
        assert!(decode_sidecar(&event).is_err());
        event[44] = 1;
        event[4] = 1;
        assert!(decode_sidecar(&event).is_err());
        let mut log = header(1, 5, 0);
        log.extend([3, 0]);
        assert!(decode_sidecar(&log).is_err());
        log[12] = 1;
        log[13] = 3;
        log.extend([b'e', 0xcc, 0x81]);
        assert!(decode_sidecar(&log).is_err());
        let mut join = header(0, 0, 1);
        join.extend([0x81, 0]); // non-minimal count
        assert!(decode_core(&join).is_err());
        join.truncate(12);
        join.extend([0x81, 1]); // 129-byte channel
        join.extend([b'x'; 129]);
        assert!(decode_core(&join).is_err());
        let direct = CoreMessage::SetRelay {
            mode: RelayMode::Direct,
            list: RelayKeys::new(vec![[0; 32]; 128]).unwrap(),
        };
        let mut bytes = encode_core(1, &direct).unwrap();
        assert_eq!(decode_core(&bytes).unwrap().message, direct);
        bytes[13] = 129;
        bytes.extend([0; 32]);
        assert!(decode_core(&bytes).is_err());
        assert!(RelayKeys::new(vec![[0; 32]; 129]).is_err());
        bytes[12] = 3;
        assert!(decode_core(&bytes).is_err());
        assert!(decode_start(&[1, 0, 0]).is_err());
        assert!(decode_start(&[2; 34]).is_err());
    }

    #[test]
    fn startup_records_are_rejected_as_application_frames() {
        // The fixture sends a second Start with a public dummy secret after Ready.
        let start = Versioned::<_, HANDSHAKE_VERSION>([0u8; 32]).encode_to_vec();
        assert!(decode_start(&start).is_ok());
        assert!(decode_start(&Versioned::<_, 1>([0u8; 32]).encode_to_vec()).is_err());
        assert_eq!(encode_ready(true), [2, 0, 1]);
        assert_eq!(encode_ready(false), [2, 0, 0]);
        assert!(decode_sidecar(&start).is_err());
        for accepted in [false, true] {
            let ready = encode_ready(accepted);
            assert!(decode_core(&ready).is_err());
        }
    }

    #[test]
    fn log_text_limit_counts_utf8_bytes() {
        let text = LogText::new("é".repeat(2048)).unwrap();
        let message = SidecarMessage::Log {
            level: LogLevel::Info,
            text,
        };
        assert_eq!(
            decode_sidecar(&encode_sidecar(0, &message).unwrap())
                .unwrap()
                .message,
            message
        );
        assert!(LogText::new(format!("{}a", "é".repeat(2048))).is_err());
        assert!(LogText::new("e\u{301}".into()).is_err());
    }

    #[test]
    fn rejects_oversized_application_body() {
        assert!(decode_core(&vec![0; MAX_BODY + 1]).is_err());
        assert!(decode_sidecar(&vec![0; MAX_BODY + 1]).is_err());
    }
}

/// The founding data protocol `nacre-data/8`: Hello 8 first in the existing
/// packet envelope, and exact founding selectors before any object is used.
/// Ancestry frames each embedded header under its own selector.
pub mod founding {
    use nacre_codec::{Decode, Error, Hash, List, Reader, VarU64, exam::SafetyDrawReceipt};

    use crate::gossip::{Net, WireProfile, enabled as origin_enabled, version};
    use crate::locator::Route;

    pub const PROTOCOL: &str = "nacre-data/8";
    pub const HELLO_VERSION: u16 = 8;
    /// Records whose founding version is 8: headers, bodies, training records
    /// and Ancestry pages.
    pub const RECORD_VERSION: u16 = 8;
    const ANCESTRY_HEADERS: u64 = 128;
    const HEADER_PREFIX: usize = 574;
    const MINING_PROOF: usize = 32 + 3374;

    /// Transport kinds of the founding profile. No instance transfer, answer
    /// registry, Plan or bridge: kind 73 stays disabled with the reserved
    /// kinds. Transport kinds are distinct from action tags.
    pub fn enabled(kind: u8) -> bool {
        origin_enabled(kind) && kind != 73
    }

    /// `Hello(8:u16, Net, genesis:Hash, split:option<Hash>, kinds:list<u8,128>)`
    /// is the Hello of [`DataProtocol::Founding`].
    pub use crate::locator::{DataProtocol, Hello};

    /// Accept a peer only on `nacre-data/8` with an exact Hello 8 first, in
    /// the same network, genesis and split. An origin protocol or Hello 7 is
    /// rejected before any other packet is read.
    pub fn negotiate(protocol: &str, first: &[u8], local: &Hello) -> Result<Hello, Error> {
        if local.protocol != DataProtocol::Founding {
            return Err(Error::InvalidValue("data protocol"));
        }
        local.negotiate(protocol, first)
    }

    fn leading(bytes: &[u8], expected: u16) -> Result<(), Error> {
        version(&mut Reader::new(bytes), expected)
    }

    /// Frame one header: 574 bytes through bond, an optional mining proof
    /// and the nonce. The caller checks the selector.
    fn header<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], Error> {
        let start = reader.remaining_bytes();
        reader.take(HEADER_PREFIX)?;
        match u8::decode(reader)? {
            0 => {}
            1 => {
                reader.take(MINING_PROOF)?;
            }
            tag => return Err(Error::InvalidOptionTag(tag)),
        }
        reader.take(16)?;
        Ok(&start[..start.len() - reader.remaining()])
    }

    /// `Ancestry(8:u16, ancestor:Hash, headers:list<BlockHeader,128>)` with
    /// 1..128 headers ending in a founding header. Each header is still
    /// checked by its owner.
    pub fn ancestry(bytes: &[u8]) -> Result<Vec<&[u8]>, Error> {
        let mut reader = Reader::new(bytes);
        version(&mut reader, RECORD_VERSION)?;
        Hash::decode(&mut reader)?;
        let count = VarU64::decode(&mut reader)?.0;
        if !(1..=ANCESTRY_HEADERS).contains(&count) {
            return Err(Error::InvalidValue("ancestry header count"));
        }
        let mut headers = Vec::with_capacity(count as usize);
        for index in 0..count {
            let profile = WireProfile::for_training(reader.remaining_bytes())?;
            if index + 1 == count && profile != WireProfile::Safety {
                return Err(Error::InvalidValue("ancestry final header version"));
            }
            headers.push(header(&mut reader)?);
        }
        if reader.remaining() != 0 {
            return Err(Error::TrailingBytes(reader.remaining()));
        }
        Ok(headers)
    }

    /// The exact founding selector of an object at a transport kind, checked
    /// before use. Owners still decode and authenticate the whole object.
    pub fn check_selector(kind: u8, bytes: &[u8]) -> Result<(), Error> {
        if !enabled(kind) {
            return Err(Error::InvalidValue("disabled kind"));
        }
        match kind {
            // BlockHeader 8, BlockBody 8, Commitment 8 and Reveal 8.
            5 => {
                leading(bytes, RECORD_VERSION)?;
                let mut reader = Reader::new(bytes);
                header(&mut reader)?;
                if reader.remaining() != 0 {
                    return Err(Error::TrailingBytes(reader.remaining()));
                }
                Ok(())
            }
            6 | 8 | 9 => leading(bytes, RECORD_VERSION),
            // A page supplement's owners: a complete Chunk 1 record and the
            // leading Manifest selector (2 on production, 1 on tiny).
            16 => crate::gossip::chunk_id(bytes).map(drop),
            17 => {
                let mut reader = Reader::new(bytes);
                let format = u16::decode(&mut reader)?;
                if !matches!(format, 1 | 2) {
                    return Err(Error::InvalidValue("founding Manifest version"));
                }
                crate::gossip::check_manifest_profile(&mut reader, format)
            }
            // SignedTx 3, Tx 3, WitnessBundle 1.
            13 | 14 => leading(bytes, 3),
            15 => leading(bytes, 1),
            // Pool 4 with tokenizer 0 and policy 2, and Draw 3.
            30 => {
                let mut reader = Reader::new(bytes);
                version(&mut reader, 4)?;
                if u8::decode(&mut reader)? != 0 || u16::decode(&mut reader)? != 2 {
                    return Err(Error::InvalidValue("founding Pool policy"));
                }
                Ok(())
            }
            31 => SafetyDrawReceipt::decode_exact(bytes).map(drop),
            // The exact founding ParameterTable.
            32 => nacre_rules::ParameterTable::decode_founding(bytes).map(|_| ()),
            // ReceiptProof 4, Receipt 2, TxProof 4.
            55 | 67 => leading(bytes, 4),
            57 => leading(bytes, 2),
            56 => ancestry(bytes).map(|_| ()),
            // ItemDispute 4 and ComparisonProof 3.
            70 => leading(bytes, 4),
            72 => leading(bytes, 3),
            _ => Ok(()),
        }
    }

    /// Kinds whose whole founding object always fits in the first part, so
    /// its exact selector is checked there.
    fn whole_in_first_part(kind: u8) -> bool {
        matches!(kind, 5 | 16 | 31 | 32 | 56)
    }

    /// Check the first part of a direct copy at a founding transport kind.
    /// Headers, Chunk records, Draws, the ParameterTable and Ancestry pages
    /// arrive whole in the first part and are checked exactly. Every other selector is a
    /// leading prefix, so the first bytes of a larger object decide it.
    pub fn check_part(kind: u8, total: u64, part: &[u8]) -> Result<(), Error> {
        if whole_in_first_part(kind) && total != part.len() as u64 {
            return Err(Error::InvalidValue("founding first part"));
        }
        check_selector(kind, part)
    }

    /// The founding Hello for a route without a split.
    pub fn hello(net: Net, genesis: Hash, kinds: Vec<u8>) -> Result<Hello, Error> {
        let hello = Hello {
            protocol: DataProtocol::Founding,
            route: Route { net, genesis },
            split: None,
            kinds: List::new(kinds)?,
        };
        hello.check()?;
        Ok(hello)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use nacre_codec::Encode;

        fn net() -> Net {
            Net {
                network: u32::from_le_bytes(*b"NT1\0"),
                fork: 0,
            }
        }

        fn header_bytes(version: u16, proof: bool) -> Vec<u8> {
            let mut out = vec![0u8; HEADER_PREFIX];
            out[..2].copy_from_slice(&version.to_le_bytes());
            out.push(u8::from(proof));
            if proof {
                out.extend(vec![0; MINING_PROOF]);
            }
            out.extend([0; 16]);
            out
        }

        #[test]
        fn origin_hello_and_mixed_selectors_are_rejected_before_use() {
            let local = hello(net(), [1; 32], vec![0, 5, 6, 58, 59]).unwrap();
            let wire = local.encode_to_vec();
            assert_eq!(&wire[..2], &[8, 0]);
            assert_eq!(negotiate(PROTOCOL, &wire, &local).unwrap(), local);
            // Origin data/7 and Hello 7 are refused on the founding network.
            assert!(negotiate(crate::locator::PROTOCOL, &wire, &local).is_err());
            let origin = crate::locator::Hello::origin(local.route, None, local.kinds.clone());
            assert_eq!(&origin.encode_to_vec()[..2], &[7, 0]);
            assert!(negotiate(PROTOCOL, &origin.encode_to_vec(), &local).is_err());
            assert!(negotiate(crate::locator::PROTOCOL, &origin.encode_to_vec(), &local).is_err());
            assert!(local.check_peer(&origin).is_err());
            assert!(origin.check_peer(&local).is_err());
            // An origin domain never accepts Hello 8 either.
            assert!(origin.negotiate(crate::locator::PROTOCOL, &wire).is_err());
            assert!(negotiate(crate::locator::PROTOCOL, &wire, &origin).is_err());
            // Another genesis, the bridge kind or a reserved kind.
            let other = hello(net(), [2; 32], vec![0]).unwrap();
            assert!(negotiate(PROTOCOL, &other.encode_to_vec(), &local).is_err());
            assert!(hello(net(), [1; 32], vec![73]).is_err());
            assert!(hello(net(), [1; 32], vec![2, 58, 59]).is_err());
            assert!(hello(net(), [1; 32], vec![59, 58]).is_err());
            let mut trailing = wire.clone();
            trailing.push(0);
            assert!(negotiate(PROTOCOL, &trailing, &local).is_err());

            // Mixed SignedTx 2 or Ancestry 7.
            assert!(check_selector(13, &[3, 0, 1]).is_ok());
            assert!(check_selector(13, &[2, 0, 1]).is_err());
            let mut page = RECORD_VERSION.encode_to_vec();
            [9u8; 32].encode(&mut page);
            VarU64(2).encode(&mut page);
            page.extend(header_bytes(8, false));
            page.extend(header_bytes(8, true));
            assert_eq!(ancestry(&page).unwrap().len(), 2);
            assert!(check_selector(56, &page).is_ok());
            let mut seven = page.clone();
            seven[0] = 7;
            assert!(check_selector(56, &seven).is_err());
            let mut origin_header = RECORD_VERSION.encode_to_vec();
            [9u8; 32].encode(&mut origin_header);
            VarU64(1).encode(&mut origin_header);
            origin_header.extend(header_bytes(6, false));
            assert!(check_selector(56, &origin_header).is_err());
            let mut empty = RECORD_VERSION.encode_to_vec();
            [9u8; 32].encode(&mut empty);
            VarU64(0).encode(&mut empty);
            assert!(check_selector(56, &empty).is_err());
            assert!(check_selector(5, &header_bytes(8, false)).is_ok());
            assert!(check_selector(5, &header_bytes(7, false)).is_err());
            // Pool 4 policy 2, Draw 3 and the founding table at 30..32.
            assert!(check_selector(30, &[4, 0, 0, 2, 0]).is_ok());
            assert!(check_selector(30, &[4, 0, 0, 1, 0]).is_err());
            assert!(check_selector(30, &[3, 0, 0, 1, 0]).is_err());
            assert!(check_selector(31, &[3, 0]).is_err());
            assert!(check_selector(31, &[2, 0]).is_err());
            let founding =
                nacre_rules::ParameterTable::founding(nacre_rules::SafetyMoney::default()).unwrap();
            assert!(check_selector(32, &founding.encode_to_vec()).is_ok());
            assert!(
                check_selector(32, &nacre_rules::ParameterTable::default().encode_to_vec())
                    .is_err()
            );
            assert!(check_selector(73, &[1, 0]).is_err());
            assert!(check_selector(57, &[1, 0]).is_err());
        }

        /// A coverage page supplement crosses as its owner copies: a
        /// complete Chunk 1 record, checked whole in its first part, and a
        /// Manifest 1 or 2 with its profile and mapping.
        #[test]
        fn page_supplement_owner_selectors() {
            let field: Vec<u8> = 1f32.to_bits().to_le_bytes().repeat(8);
            let mut record = 1u16.encode_to_vec();
            VarU64(field.len() as u64).encode(&mut record);
            record.extend(&field);
            assert_eq!(
                crate::gossip::chunk_id(&record).unwrap(),
                nacre_codec::h(nacre_codec::HashContext::Chunk, &field)
            );
            assert_eq!(
                crate::gossip::gossip_id(net(), 16, &record).unwrap(),
                crate::gossip::chunk_id(&record).unwrap()
            );
            assert!(check_selector(16, &record).is_ok());
            assert!(check_part(16, record.len() as u64, &record).is_ok());
            // The whole record arrives in its first part.
            assert!(check_part(16, record.len() as u64 + 4, &record).is_err());
            let mut two = record.clone();
            two[0] = 2;
            assert!(check_selector(16, &two).is_err());
            let mut zero = record.clone();
            let end = zero.len();
            zero[end - field.len()..].fill(0);
            assert!(check_selector(16, &zero).is_err());
            assert!(check_selector(16, &record[..record.len() - 1]).is_err());
            // Manifest 1 on tiny (profile 1) and 2 on production (profile 0).
            assert!(check_selector(17, &[1, 0, 1, 0, 9]).is_ok());
            assert!(check_selector(17, &[2, 0, 0, 0, 9]).is_ok());
            assert!(check_part(17, 3 << 20, &[2, 0, 0, 0, 9]).is_ok());
            assert!(check_selector(17, &[1, 0, 0, 0]).is_err());
            assert!(check_selector(17, &[3, 0, 0, 0]).is_err());
            assert!(check_selector(17, &[2, 0, 0, 1]).is_err());
        }
    }
}
