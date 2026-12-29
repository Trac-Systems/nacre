//! Bounded staged copies for a node recovering a disputed sibling.
//! The node still owns ancestry, work, replay and the dispute verdict.

use std::collections::BTreeMap;

use nacre_codec::{Decode, Error, Hash, HashContext, Reader, exam::SAFETY_DISPUTE_VERSION, h};

use crate::gossip::{
    object_limit, possible_length, recovery_version, transport_id, transport_only,
};
use crate::transfer::PART_BYTES;
use crate::{Data, Get, Inv, Part, Route, SidecarMessage};

#[cfg(any(unix, windows))]
mod staging;
#[cfg(any(unix, windows))]
pub use staging::{StagedDownload, StagingQuota};

/// One copy from one authenticated source. Keep it across reconnects to
/// that source, or start a fresh copy at a different peer. The caller
/// reserves the staging budget independently of the connection lifetime.
pub struct Download {
    route: Route,
    peer: Hash,
    kind: u8,
    id: Hash,
    budget: u64,
    total: Option<u64>,
    received: u64,
    next_missing: u64,
    parts: BTreeMap<u64, Part>,
}

impl Download {
    pub fn new(
        route: Route,
        peer: Hash,
        kind: u8,
        id: Hash,
        length: Option<u64>,
        budget: u64,
    ) -> Result<Self, Error> {
        route.net.check()?;
        let limit = object_limit(kind).ok_or(Error::InvalidValue("download kind"))?;
        let budget = budget.min(limit);
        if budget == 0
            || length.is_none() && transport_only(kind)
            || length.is_some_and(|n| !possible_length(kind, n) || n > budget)
        {
            return Err(Error::InvalidValue("download length"));
        }
        Ok(Self {
            route,
            peer,
            kind,
            id,
            budget,
            total: length,
            received: 0,
            next_missing: 0,
            parts: BTreeMap::new(),
        })
    }

    pub fn get(&self, request: u64, offset: u64) -> Result<Get, Error> {
        if let Some(length) = self.total {
            return Get::from_inventory(
                request,
                Inv {
                    net: self.route.net,
                    kind: self.kind,
                    id: self.id,
                    length,
                },
                offset,
            );
        }
        if offset != 0 {
            return Err(Error::InvalidValue("unknown download length"));
        }
        Ok(Get {
            request,
            kind: self.kind,
            id: self.id,
            offset,
            length: PART_BYTES as u32,
        })
    }

    /// The caller passes the Get that its live session matched, including
    /// the actual request number assigned by that session.
    pub fn accept(&mut self, get: Get, reply: SidecarMessage) -> Result<(), Error> {
        let data = self.check_reply(get, reply)?;
        let Some(part) = data.content else {
            return Ok(());
        };
        if let Some(previous) = self.parts.get(&get.offset) {
            return if *previous == part {
                Ok(())
            } else {
                Err(Error::InvalidValue("conflicting download part"))
            };
        }
        self.received = self
            .received
            .checked_add(part.as_slice().len() as u64)
            .filter(|&received| received <= data.total)
            .ok_or(Error::InvalidValue("download length"))?;
        self.total = Some(data.total);
        self.parts.insert(get.offset, part);
        if get.offset == self.next_missing {
            self.next_missing = advance_missing(
                self.next_missing,
                self.parts
                    .range(self.next_missing..)
                    .map(|(&offset, part)| (offset, part.as_slice().len() as u64)),
            );
        }
        Ok(())
    }

    fn check_reply(&self, get: Get, reply: SidecarMessage) -> Result<Data, Error> {
        let SidecarMessage::FetchResult { route, peer, data } = reply else {
            return Err(Error::InvalidValue("expected fetch result"));
        };
        if (route, peer, get.kind, get.id) != (self.route, self.peer, self.kind, self.id) {
            return Err(Error::InvalidValue("download scope"));
        }
        if self.total.is_none() && get != self.get(get.request, 0)? {
            return Err(Error::InvalidValue("unknown download range"));
        }
        data.check_for(get, self.total)?;
        if data.total > self.budget {
            return Err(Error::InvalidValue("download budget"));
        }
        Ok(data)
    }

    /// The next gap to request, or None once the copy is complete.
    pub fn missing(&self) -> Option<u64> {
        (self.total != Some(self.next_missing)).then_some(self.next_missing)
    }

    /// Return the complete bytes for verification by the owner. None means
    /// pending. A complete copy alone has no authority.
    pub fn finish(self) -> Result<Option<Vec<u8>>, Error> {
        if self.missing().is_some() {
            return Ok(None);
        }
        let length = usize::try_from(self.received).map_err(|_| Error::LengthOverflow)?;
        let mut bytes = Vec::new();
        // The output overlaps all pending parts at allocation time. Under
        // the owner's allocation scope, charge the new buffer independently.
        #[cfg(any(unix, windows))]
        let reserved = nacre_host::alloc::try_reserve_exact(&mut bytes, length);
        #[cfg(not(any(unix, windows)))]
        let reserved = bytes.try_reserve_exact(length);
        reserved.map_err(|_| Error::AllocationFailed)?;
        for part in self.parts.into_values() {
            bytes.extend_from_slice(part.as_slice());
        }
        Ok(Some(bytes))
    }
}

fn advance_missing(mut next: u64, parts: impl Iterator<Item = (u64, u64)>) -> u64 {
    for (offset, length) in parts {
        #[cfg(test)]
        CURSOR_VISITS.set(CURSOR_VISITS.get() + 1);
        if offset != next {
            break;
        }
        next = next.checked_add(length).expect("validated part end");
    }
    next
}

#[cfg(test)]
thread_local! {
    static CURSOR_VISITS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// A scoped recovery for a mined sibling independent of its selection
/// status. The header can be staged before its body ID is known.
pub struct DisputedHistory {
    route: Route,
    target: Hash,
    body_id: Option<Hash>,
    evidence_inv: Option<Inv>,
    header: Option<Vec<u8>>,
    body: Option<Vec<u8>>,
    evidence: Option<Vec<u8>>,
}

impl DisputedHistory {
    pub fn new(route: Route, target: Hash) -> Result<Self, Error> {
        route.net.check()?;
        Ok(Self {
            route,
            target,
            body_id: None,
            evidence_inv: None,
            header: None,
            body: None,
            evidence: None,
        })
    }

    /// Once the header passes its ID check, the owner decodes it to read
    /// the body commitment and discover historical dependencies.
    pub fn header(&self) -> Option<&[u8]> {
        self.header.as_deref()
    }

    pub fn expect_body(&mut self, id: Hash) -> Result<(), Error> {
        if self.body_id.is_some_and(|previous| previous != id) {
            return Err(Error::InvalidValue("conflicting body commitment"));
        }
        self.body_id = Some(id);
        Ok(())
    }

    /// A Find reply only locates a candidate. If the owner rejects it,
    /// another reply can replace the evidence without losing header/body.
    pub fn expect_evidence(&mut self, evidence: Inv) -> Result<(), Error> {
        evidence.check()?;
        if evidence.net != self.route.net
            || !matches!(evidence.kind, 64 | 70)
            || self
                .evidence_inv
                .is_some_and(|old| old.kind != evidence.kind)
        {
            return Err(Error::InvalidValue("dispute inventory"));
        }
        if self.evidence_inv != Some(evidence) {
            self.evidence_inv = Some(evidence);
            self.evidence = None;
        }
        Ok(())
    }

    pub fn stage(&mut self, copy: Download) -> Result<bool, Error> {
        let kind = copy.kind;
        let (id, context, slot) = match kind {
            5 => (self.target, HashContext::BlockHeader, &mut self.header),
            6 => (
                self.body_id
                    .ok_or(Error::InvalidValue("missing body commitment"))?,
                HashContext::BlockBody,
                &mut self.body,
            ),
            64 | 70 => {
                let inv = self
                    .evidence_inv
                    .filter(|inv| inv.kind == kind)
                    .ok_or(Error::InvalidValue("missing dispute inventory"))?;
                if copy.total.is_some_and(|n| n != inv.length) {
                    return Err(Error::InvalidValue("dispute length"));
                }
                (inv.id, HashContext::TransportObject, &mut self.evidence)
            }
            _ => return Err(Error::InvalidValue("disputed history kind")),
        };
        if copy.route != self.route || copy.id != id {
            return Err(Error::InvalidValue("disputed history scope"));
        }
        let Some(bytes) = copy.finish()? else {
            return Ok(false);
        };
        let expected = recovery_version(kind).expect("checked disputed history kind");
        let actual = u16::decode(&mut Reader::new(&bytes))?;
        if actual != expected
            && !matches!(
                (kind, actual),
                (5 | 6, 7 | nacre_rules::PLEDGED_VERSION) | (70, 3 | SAFETY_DISPUTE_VERSION)
            )
        {
            return Err(Error::UnsupportedVersion { expected, actual });
        }
        let digest = if matches!(kind, 5 | 6) {
            h(context, &bytes)
        } else {
            transport_id(kind, &bytes)
        };
        if digest != id {
            return Err(Error::InvalidValue("disputed history digest"));
        }
        match kind {
            5 | 6 => {
                // Frame the embedded version. The historical owner selects
                // the version from the target's ancestry and rule transition.
                crate::inline::check(kind, &bytes)?;
                if kind == 5
                    && (bytes.get(2..6) != Some(self.route.net.network.to_le_bytes().as_slice())
                        || bytes.get(10..42) != Some(self.route.genesis.as_slice()))
                {
                    return Err(Error::InvalidValue("historical header domain"));
                }
            }
            70 => {
                crate::inline::check_recovered_dispute(&bytes)?;
                if bytes.get(2..34) != Some(self.target.as_slice()) {
                    return Err(Error::InvalidValue("dispute target"));
                }
            }
            64 => {}
            _ => unreachable!("checked disputed history kind"),
        }
        // Installation follows complete validation of this copy. A failed
        // alternative never erases a previously collected object.
        *slot = Some(bytes);
        Ok(true)
    }

    /// Pass complete bytes to the node's historical validator. Its pending
    /// result (e.g. missing ancestors or score inputs) propagates unchanged.
    pub fn resolve<T, E>(
        &self,
        check: impl FnOnce(&[u8], &[u8], &[u8]) -> Result<Option<T>, E>,
    ) -> Result<Option<T>, E> {
        match (&self.header, &self.body, &self.evidence) {
            (Some(header), Some(body), Some(evidence)) => check(header, body, evidence),
            _ => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contiguous_and_sparse_cursor_visits() {
        let route = Route {
            net: crate::Net {
                network: 1,
                fork: 0,
            },
            genesis: [1; 32],
        };
        let peer = [2; 32];
        let part = Part::new(vec![3; PART_BYTES]).unwrap();
        let part_bytes = PART_BYTES as u64;
        for count in [1024, 2048] {
            let total = count * part_bytes;
            let mut download = Download::new(route, peer, 6, [0; 32], Some(total), total).unwrap();
            CURSOR_VISITS.set(0);
            for index in 0..count {
                let offset = index * part_bytes;
                assert_eq!(download.missing(), Some(offset));
                let get = download.get(index, offset).unwrap();
                let reply = SidecarMessage::FetchResult {
                    route,
                    peer,
                    data: Data {
                        get,
                        total,
                        content: Some(part.clone()),
                    },
                };
                download.accept(get, reply.clone()).unwrap();
                download.accept(get, reply).unwrap();
            }
            assert_eq!(download.missing(), None);
            assert_eq!(CURSOR_VISITS.get(), count);
            println!(
                "{count} sequential parts, {} cursor visits",
                CURSOR_VISITS.get()
            );
        }

        let total = 2 * part_bytes + 1;
        let mut download = Download::new(route, peer, 6, [0; 32], Some(total), total).unwrap();
        CURSOR_VISITS.set(0);
        for (offset, missing, visits) in [
            (2 * part_bytes, Some(0), 0),
            (0, Some(part_bytes), 2),
            (part_bytes, None, 4),
        ] {
            let get = download.get(offset, offset).unwrap();
            let reply = SidecarMessage::FetchResult {
                route,
                peer,
                data: Data {
                    get,
                    total,
                    content: Some(if get.length == 1 {
                        Part::new(vec![7]).unwrap()
                    } else {
                        part.clone()
                    }),
                },
            };
            download.accept(get, reply.clone()).unwrap();
            download.accept(get, reply).unwrap();
            assert_eq!(download.missing(), missing);
            assert_eq!(CURSOR_VISITS.get(), visits);
        }
        println!(
            "3 sparse parts, {} cursor visits with the gap lookahead",
            CURSOR_VISITS.get()
        );
    }
}
