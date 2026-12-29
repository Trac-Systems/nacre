//! Revocable archive-only credentials issued on the private launcher binding.

use nacre_crypto::Net;
use serde::{Deserialize, Serialize};

use super::{Client, Code, GrantId, Grants, Issued, Root, Scope, Subject, grants, private};
use crate::local::{codec::Value, retention::CHECK};

const FILE: &str = "archive-read-grants.json";
const MAX_GRANTS: usize = 64;
const MAX_BYTES: u64 = 64 * 1024;
pub(super) const ACTIVE_UNTIL_REVOKED: u64 = u64::MAX;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    id: String,
    fingerprint: String,
    principal: String,
    network: u32,
    fork: u32,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(transparent)]
pub(super) struct ArchiveReads(Vec<Record>);

impl ArchiveReads {
    pub(super) fn load(
        data: &Root,
        grants: &mut Grants,
        bootstrap: blake3::Hash,
    ) -> Result<Self, Code> {
        let bytes = match private::read(data, FILE, MAX_BYTES) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => return Err(storage(error)),
        };
        let saved: Self = serde_json::from_slice(&bytes).map_err(|_| Code::Unverified)?;
        if saved.0.len() > MAX_GRANTS {
            return Err(Code::LimitExceeded);
        }
        let scope = Scope::decode(&super::super::daemon::object([(
            "operations",
            Value::Array(vec![Value::String(CHECK.into())]),
        )]))?;
        for entry in &saved.0 {
            let id = blake3::Hash::from_hex(&entry.id).map_err(|_| Code::Unverified)?;
            let fingerprint =
                blake3::Hash::from_hex(&entry.fingerprint).map_err(|_| Code::Unverified)?;
            if entry.principal.is_empty()
                || fingerprint == bootstrap
                || id.to_hex().as_str() != entry.id
            {
                return Err(Code::Unverified);
            }
            let subject = Subject {
                principal: entry.principal.clone(),
                client: Client::Cli,
                net: Net::new(entry.network, entry.fork).map_err(|_| Code::Unverified)?,
            };
            grants.restore_archive(
                GrantId::from_wire(&entry.id),
                fingerprint,
                subject,
                scope.clone(),
                ACTIVE_UNTIL_REVOKED,
            )?;
        }
        Ok(saved)
    }

    pub(super) fn contains(&self, id: &GrantId) -> bool {
        self.0.iter().any(|entry| entry.id == id.as_str())
    }

    pub(super) fn issue(
        &mut self,
        data: &Root,
        issued: &Issued,
        subject: &Subject,
    ) -> Result<(), Code> {
        if self.0.len() >= MAX_GRANTS {
            return Err(Code::LimitExceeded);
        }
        let mut next = Self(self.0.clone());
        next.0.push(Record {
            id: issued.id.as_str().into(),
            fingerprint: grants::fingerprint(&issued.secret)?.to_hex().to_string(),
            principal: subject.principal.clone(),
            network: subject.net.network_id(),
            fork: subject.net.fork_id(),
        });
        self.commit(data, next)
    }

    pub(super) fn revoke(&mut self, data: &Root, id: &GrantId) -> Result<(), Code> {
        if self.contains(id) {
            let mut next = Self(self.0.clone());
            next.0.retain(|entry| entry.id != id.as_str());
            self.commit(data, next)?;
        }
        Ok(())
    }

    fn commit(&mut self, data: &Root, next: Self) -> Result<(), Code> {
        let bytes = serde_json::to_vec(&next).map_err(|_| Code::Internal)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(Code::LimitExceeded);
        }
        private::replace_durable(data, FILE, &bytes).map_err(storage)?;
        *self = next;
        Ok(())
    }
}

fn storage(error: std::io::Error) -> Code {
    grants::host_io(error, Code::Unavailable).request_code()
}
