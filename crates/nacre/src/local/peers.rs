//! Direct peer control on the foreground daemon (13 §2 node/peers,
//! node/peer-add, node/relay-status and node/relay-set; 11 §§4 and 7) and
//! the local transport identity (node/transport).
//!
//! Every read is local and read-only. An operator compares the public swarm
//! key from node/transport on each host with the key, domain, protocol and
//! usable flag the other hosts list for it.

use nacre_codec::Hash;
use nacre_order::node::{At, BranchSnapshot};

use super::{
    codec::{OperationCodec, Value},
    daemon::{Node, object},
    head::Intent,
    manifest::schema::Code,
    network::{self, Domain, LocalView, PeerView},
    registry::Start,
};

/// An 11 transport key in the request.
pub(super) fn key(input: &Value) -> Result<Hash, Code> {
    let key = input
        .get("key")
        .and_then(Value::as_str)
        .and_then(network::parse_key)
        .ok_or(Code::InvalidArgument)?;
    if key == [0; 32] {
        return Err(Code::InvalidArgument);
    }
    Ok(key)
}

/// Direct mode 0 with its key list. A defined SetRelay mode 1 or 2 is
/// unsupported until the 11 §7 vendor gate passes.
pub(super) fn relay(input: &Value) -> Result<Vec<Hash>, Code> {
    match input.get("mode").and_then(Value::as_u32) {
        Some(0) => {}
        Some(1 | 2) => return Err(Code::Unsupported),
        _ => return Err(Code::InvalidArgument),
    }
    input
        .get("keys")
        .and_then(Value::as_array)
        .ok_or(Code::InvalidArgument)?
        .iter()
        .map(|key| {
            key.as_str()
                .and_then(network::parse_key)
                .ok_or(Code::InvalidArgument)
        })
        .collect()
}

pub(super) fn peer_add(call: Start<'_>) -> Result<Value, Code> {
    let (node, Intent::PeerAdd(key), _) = call.into_parts::<Node>()? else {
        return Err(Code::Internal);
    };
    let accepted = node.16.add_peer(*key)?;
    Ok(object([("accepted", Value::Bool(accepted))]))
}

pub(super) fn relay_set(call: Start<'_>) -> Result<Value, Code> {
    let (node, Intent::RelaySet(keys), _) = call.into_parts::<Node>()? else {
        return Err(Code::Internal);
    };
    let accepted = node.16.set_relay(0, keys.clone())?;
    Ok(object([("accepted", Value::Bool(accepted))]))
}

/// Every key this daemon added or observed, including lost connections.
pub(super) fn peers(call: Start<'_>) -> Result<Value, Code> {
    list(call, "node/peers", false)
}

/// Live direct or relayed connections.
pub(super) fn relay_status(call: Start<'_>) -> Result<Value, Code> {
    list(call, "node/relay-status", true)
}

/// The public swarm key of this node's transport and the domain it offers.
pub(super) fn transport(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, _) = call.into_parts::<Node>()?;
    intent.read()?;
    Ok(local_value(node.16.local_view()))
}

fn local_value(view: LocalView) -> Value {
    object([
        ("running", Value::Bool(view.running)),
        (
            "key",
            view.key
                .map_or(Value::Null, |key| Value::String(network::hex(&key))),
        ),
        (
            "protocol",
            view.domain.map_or(Value::Null, |domain| {
                Value::String(domain.protocol.name().into())
            }),
        ),
        ("domain", domain_value(view.domain)),
    ])
}

/// `TransportDomain`, or null before a Hello pinned one.
fn domain_value(domain: Option<Domain>) -> Value {
    domain.map_or(Value::Null, |domain| {
        object([
            ("network", Value::Integer(domain.route.net.network.into())),
            ("fork", Value::Integer(domain.route.net.fork.into())),
            (
                "genesis",
                Value::String(network::hex(&domain.route.genesis)),
            ),
            (
                "split",
                domain
                    .split
                    .map_or(Value::Null, |split| Value::String(network::hex(&split))),
            ),
        ])
    })
}

fn list(call: Start<'_>, operation: &str, live: bool) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let (revision, peers) = if live {
        node.16.connections()
    } else {
        node.16.peers()
    };
    let codec = OperationCodec::new(operation)?;
    let admitted: (BranchSnapshot, At) = (intent.branch, intent.at);
    node.1
        .page_keyed(
            &intent.principal,
            &codec,
            &input,
            admitted,
            |limit, after| page(&peers, revision, limit as usize, after),
        )
        .map(super::page::Page::into_value)
}

/// A page cursor position: the next offset and the table revision.
type Position = Option<(u64, u64)>;

/// One page in key order. The cursor carries the next offset and the table
/// revision. Any visible change to the table makes an old cursor stale.
fn page(
    peers: &[PeerView],
    revision: u64,
    limit: usize,
    after: Position,
) -> Result<(Vec<Value>, Position), Code> {
    let offset = match after {
        Some((offset, seen)) if seen == revision => {
            usize::try_from(offset).map_err(|_| Code::StaleCursor)?
        }
        Some(_) => return Err(Code::StaleCursor),
        None => 0,
    };
    if offset > peers.len() {
        return Err(Code::StaleCursor);
    }
    let end = peers.len().min(offset + limit);
    let items = peers[offset..end]
        .iter()
        .map(|peer| {
            object([
                ("key", Value::String(network::hex(&peer.key))),
                ("up", Value::Bool(peer.up)),
                ("via_relay", Value::Bool(peer.via_relay)),
                ("usable", Value::Bool(peer.usable)),
                (
                    "protocol",
                    peer.domain.map_or(Value::Null, |domain| {
                        Value::String(domain.protocol.name().into())
                    }),
                ),
                ("domain", domain_value(peer.domain)),
            ])
        })
        .collect();
    let next = (end < peers.len()).then_some((end as u64, revision));
    Ok((items, next))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(byte: u8, up: bool) -> PeerView {
        PeerView {
            key: [byte; 32],
            up,
            via_relay: false,
            domain: None,
            usable: false,
        }
    }

    #[test]
    fn direct_peers_inputs_and_pages() {
        let hex = network::hex(&[7; 32]);
        let add = OperationCodec::new("node/peer-add").unwrap();
        let input = |text: &str| add.decode_request(text.as_bytes()).unwrap();
        assert_eq!(key(&input(&format!(r#"{{"key":"{hex}"}}"#))), Ok([7; 32]));
        let zero = network::hex(&[0; 32]);
        assert_eq!(
            key(&input(&format!(r#"{{"key":"{zero}"}}"#))),
            Err(Code::InvalidArgument)
        );
        assert!(add.decode_request(br#"{"key":"07"}"#).is_err());
        assert_eq!(key(&object([])), Err(Code::InvalidArgument));
        let set = OperationCodec::new("node/relay-set").unwrap();
        let relay_input = |mode: i64, keys: &str| {
            set.decode_request(format!(r#"{{"mode":{mode},"keys":{keys}}}"#).as_bytes())
                .unwrap()
        };
        assert_eq!(relay(&relay_input(0, "[]")), Ok(vec![]));
        assert_eq!(
            relay(&relay_input(0, &format!(r#"["{hex}"]"#))),
            Ok(vec![[7; 32]])
        );
        for mode in [1, 2] {
            assert_eq!(relay(&relay_input(mode, "[]")), Err(Code::Unsupported));
        }
        // The manifest schema stops undefined modes before the owner.
        assert!(set.decode_request(br#"{"mode":3,"keys":[]}"#).is_err());
        let undefined = object([
            ("mode", Value::Integer(3)),
            ("keys", Value::Array(Vec::new())),
        ]);
        assert_eq!(relay(&undefined), Err(Code::InvalidArgument));

        let table: Vec<_> = (1..=5).map(|byte| view(byte, byte % 2 == 0)).collect();
        let (first, next) = page(&table, 9, 2, None).unwrap();
        assert_eq!(first.len(), 2);
        assert_eq!(next, Some((2, 9)));
        let (second, next) = page(&table, 9, 2, next).unwrap();
        assert_eq!(second.len(), 2);
        let (last, next) = page(&table, 9, 2, next).unwrap();
        assert_eq!(last.len(), 1);
        assert_eq!(next, None);
        assert_eq!(page(&table, 10, 2, Some((2, 9))), Err(Code::StaleCursor));
        assert_eq!(page(&table, 9, 2, Some((6, 9))), Err(Code::StaleCursor));
        let (empty, next) = page(&[], 0, 20, None).unwrap();
        assert!(empty.is_empty() && next.is_none());
    }

    #[test]
    fn transport_identity_and_peer_domains_match_their_schemas() {
        use nacre_p2p::{DataProtocol, Net, Route};

        let domain = Domain {
            protocol: DataProtocol::Founding,
            route: Route {
                net: Net {
                    network: 1,
                    fork: 0,
                },
                genesis: [3; 32],
            },
            split: None,
        };
        let pinned = json(&domain_value(Some(domain)));
        assert_eq!(
            pinned,
            serde_json::json!({
                "network": 1, "fork": 0, "genesis": network::hex(&[3; 32]), "split": null
            })
        );
        let split = Domain {
            split: Some([4; 32]),
            ..domain
        };
        assert_eq!(
            json(&domain_value(Some(split)))["split"],
            network::hex(&[4; 32])
        );

        let local = OperationCodec::new("node/transport").unwrap();
        let running = local_value(LocalView {
            running: true,
            key: Some([9; 32]),
            domain: Some(domain),
        });
        assert_eq!(
            encoded(&local, &running),
            serde_json::json!({
                "running": true, "key": network::hex(&[9; 32]),
                "protocol": "nacre-data/8", "domain": pinned
            })
        );
        let stopped = local_value(LocalView {
            running: false,
            key: None,
            domain: None,
        });
        assert_eq!(
            encoded(&local, &stopped),
            serde_json::json!({"running": false, "key": null, "protocol": null, "domain": null})
        );

        // A usable source lists the domain its Hello pinned and the protocol.
        let source = PeerView {
            usable: true,
            domain: Some(domain),
            ..view(9, true)
        };
        let listed = OperationCodec::new("node/peers").unwrap();
        let (items, _) = page(&[source, view(10, true), view(11, false)], 1, 20, None).unwrap();
        let reply = encoded(
            &listed,
            &object([("items", Value::Array(items)), ("next_cursor", Value::Null)]),
        );
        assert_eq!(
            reply["items"],
            serde_json::json!([
                {"key": network::hex(&[9; 32]), "up": true, "via_relay": false,
                 "usable": true, "protocol": "nacre-data/8", "domain": pinned},
                {"key": network::hex(&[10; 32]), "up": true, "via_relay": false,
                 "usable": false, "protocol": null, "domain": null},
                {"key": network::hex(&[11; 32]), "up": false, "via_relay": false,
                 "usable": false, "protocol": null, "domain": null},
            ])
        );
    }

    fn json(value: &Value) -> serde_json::Value {
        let mut out = Vec::new();
        crate::local::codec::write_value(&mut out, value, 1).unwrap();
        serde_json::from_slice(&out).unwrap()
    }

    /// The `data` of the checked success envelope.
    fn encoded(codec: &OperationCodec, value: &Value) -> serde_json::Value {
        let envelope: serde_json::Value =
            serde_json::from_slice(&codec.encode_result(value).unwrap()).unwrap();
        assert_eq!(envelope["ok"], true);
        envelope["data"].clone()
    }
}
