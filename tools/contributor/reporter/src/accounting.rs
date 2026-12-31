//! Reservations against the reporting allocation and the common allowance.
//!
//! One durable lock, shared with the training service, serializes every
//! change to the common allowance. A reservation counts the pair's two
//! requests, both maximum fees, all checking work and the gross principal.
//! The reporting sublimits apply for the lifetime of the allowance ID, even
//! when the common allowance is periodic. Principal returns and refunds
//! never restore authorization. Usage and holds persist across restart,
//! rollback and period changes.

use std::{collections::BTreeMap, path::Path};

use serde::{Deserialize, Serialize};

use crate::{
    Error, Hash, Result,
    settings::{Authority, Settings},
    store::{self, Lock},
};

pub const USAGE_FILE: &str = "usage.json";
const ALLOWANCE_BYTES: u64 = 64 * 1024;
const USAGE_BYTES: u64 = 4 * 1024 * 1024;

/// The amounts one pair reserves.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Amounts {
    pub requests: u32,
    pub fees: u128,
    pub principal: u128,
    pub work: u128,
}

impl Amounts {
    fn checked_add(self, other: Self) -> Option<Self> {
        Some(Self {
            requests: self.requests.checked_add(other.requests)?,
            fees: self.fees.checked_add(other.fees)?,
            principal: self.principal.checked_add(other.principal)?,
            work: self.work.checked_add(other.work)?,
        })
    }
}

/// The training service's common allowance. Both writers hold the shared
/// lock. `reporter_last` names the last reporter hold applied here, so a
/// crash between the two writes resolves exactly once.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Common {
    pub version: u16,
    pub requests: u32,
    pub fees: u128,
    pub work: u128,
    #[serde(default)]
    pub reporter_last: Option<Hash>,
    /// Fields the training service owns, kept unchanged.
    #[serde(flatten)]
    pub other: BTreeMap<String, serde_json::Value>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum HoldState {
    /// Written before the common debit. Resolved on the next lock.
    Reserving,
    /// Debited from both allowances.
    Reserved,
    /// Actual charges reconciled. The record stays for the lifetime.
    Settled,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Hold {
    pub pair: Hash,
    pub state: HoldState,
    pub reserved: Amounts,
    /// Actual fees once both receipts or the final expiry are checked.
    pub actual_fees: Option<u128>,
}

/// Lifetime usage of one reporting allowance ID.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Usage {
    pub version: u16,
    pub id: Hash,
    pub holds: Vec<Hold>,
}

impl Usage {
    /// Charged amounts: reserved maxima, or actual fees once settled.
    pub fn charged(&self) -> Result<Amounts> {
        self.holds
            .iter()
            .try_fold(Amounts::default(), |total, hold| {
                let mut charge = hold.reserved;
                if let Some(actual) = hold.actual_fees {
                    charge.fees = actual;
                }
                total
                    .checked_add(charge)
                    .ok_or(Error::Invalid("usage counter"))
            })
    }

    pub fn hold(&self, pair: &Hash) -> Option<&Hold> {
        self.holds.iter().find(|hold| hold.pair == *pair)
    }
}

/// The reporter's accounting under its protected state directory.
pub struct Accounts<'a> {
    pub state: &'a Path,
    pub settings: &'a Settings,
}

fn read_common(path: &Path) -> Result<Common> {
    let bytes = store::read_private(path, ALLOWANCE_BYTES)?
        .ok_or(Error::Limit("common allowance unavailable"))?;
    let common: Common =
        serde_json::from_slice(&bytes).map_err(|_| Error::Limit("common allowance unavailable"))?;
    if common.version != 1 {
        return Err(Error::Limit("common allowance version"));
    }
    Ok(common)
}

fn write_common(path: &Path, common: &Common) -> Result<()> {
    let (dir, name) = split(path)?;
    let bytes = serde_json::to_vec(common).map_err(|_| Error::Invalid("common allowance"))?;
    store::replace_durable(dir, name, &bytes)
}

fn split(path: &Path) -> Result<(&Path, &str)> {
    let dir = path.parent().ok_or(Error::Invalid("allowance path"))?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(Error::Invalid("allowance path"))?;
    Ok((dir, name))
}

impl Accounts<'_> {
    fn authority(&self) -> &Authority {
        &self.settings.authority
    }

    pub fn stopped(&self) -> bool {
        std::fs::symlink_metadata(&self.settings.stop).is_ok()
    }

    /// Read usage. An absent file starts this allowance ID at zero; a
    /// different ID or an unreadable counter disables new work.
    pub fn usage(&self) -> Result<Usage> {
        match store::read_private(&self.state.join(USAGE_FILE), USAGE_BYTES)? {
            None => Ok(Usage {
                version: 1,
                id: self.authority().id,
                holds: Vec::new(),
            }),
            Some(bytes) => {
                let usage: Usage = serde_json::from_slice(&bytes)
                    .map_err(|_| Error::Limit("usage counter unavailable"))?;
                if usage.version != 1 || usage.id != self.authority().id {
                    return Err(Error::Limit("usage counter belongs to another allowance"));
                }
                usage.charged()?;
                Ok(usage)
            }
        }
    }

    fn save(&self, usage: &Usage) -> Result<()> {
        let bytes = serde_json::to_vec(usage).map_err(|_| Error::Invalid("usage"))?;
        store::replace_durable(self.state, USAGE_FILE, &bytes)
    }

    fn lock(&self) -> Result<Lock> {
        Lock::exclusive(&self.settings.budget_lock)
    }

    /// Resolve a reservation interrupted between its two writes. The caller
    /// holds the shared lock.
    fn recover(&self, usage: &mut Usage, common: &Common) -> Result<()> {
        let mut changed = false;
        for hold in usage
            .holds
            .iter_mut()
            .filter(|hold| hold.state == HoldState::Reserving)
        {
            changed = true;
            if common.reporter_last == Some(hold.pair) {
                hold.state = HoldState::Reserved;
            } else {
                hold.state = HoldState::Settled;
                hold.reserved = Amounts::default();
                hold.actual_fees = None;
            }
        }
        usage
            .holds
            .retain(|hold| hold.state != HoldState::Settled || hold.reserved != Amounts::default());
        if changed {
            self.save(usage)?;
        }
        Ok(())
    }

    /// Atomically reserve `amounts` for `pair` against both the lifetime
    /// reporting limits and the common allowance. Reserving the same pair
    /// again returns the existing hold unchanged.
    pub fn reserve(&self, pair: Hash, amounts: Amounts) -> Result<Hold> {
        if self.stopped() {
            return Err(Error::Stopped);
        }
        let _lock = self.lock()?;
        let mut usage = self.usage()?;
        let mut common = read_common(&self.settings.common_allowance)?;
        self.recover(&mut usage, &common)?;
        if let Some(hold) = usage.hold(&pair) {
            if hold.reserved != amounts {
                return Err(Error::Refused("changed reservation for a pair"));
            }
            return Ok(hold.clone());
        }
        let total = usage
            .charged()?
            .checked_add(amounts)
            .ok_or(Error::Limit("reporting counter overflow"))?;
        let authority = self.authority();
        if total.requests > authority.requests {
            return Err(Error::Limit("reporting requests"));
        }
        if total.fees > authority.fees {
            return Err(Error::Limit("reporting fees"));
        }
        if total.principal > authority.principal_limit {
            return Err(Error::Limit("reporting principal"));
        }
        if total.work > self.settings.resources.work {
            return Err(Error::Limit("reporting work"));
        }
        if common.requests < amounts.requests
            || common.fees < amounts.fees
            || common.work < amounts.work
        {
            return Err(Error::Limit("common allowance"));
        }
        usage.holds.push(Hold {
            pair,
            state: HoldState::Reserving,
            reserved: amounts,
            actual_fees: None,
        });
        self.save(&usage)?;
        common.requests -= amounts.requests;
        common.fees -= amounts.fees;
        common.work -= amounts.work;
        common.reporter_last = Some(pair);
        write_common(&self.settings.common_allowance, &common)?;
        let hold = usage.holds.last_mut().ok_or(Error::Invalid("usage hold"))?;
        hold.state = HoldState::Reserved;
        let hold = hold.clone();
        self.save(&usage)?;
        Ok(hold)
    }

    /// Record actual fees once checked. Unused fee maxima return to the
    /// common allowance once. Requests, work and gross principal stay
    /// charged: refunds and returns never restore authorization.
    pub fn settle(&self, pair: Hash, actual_fees: u128) -> Result<()> {
        let _lock = self.lock()?;
        let mut usage = self.usage()?;
        let mut common = read_common(&self.settings.common_allowance)?;
        self.recover(&mut usage, &common)?;
        let hold = usage
            .holds
            .iter_mut()
            .find(|hold| hold.pair == pair)
            .ok_or(Error::Invalid("no hold for pair"))?;
        match hold.state {
            HoldState::Settled => {
                return if hold.actual_fees == Some(actual_fees) {
                    Ok(())
                } else {
                    Err(Error::Uncertain("conflicting actual fees"))
                };
            }
            HoldState::Reserving => return Err(Error::Invalid("unresolved hold")),
            HoldState::Reserved => {}
        }
        if actual_fees > hold.reserved.fees {
            return Err(Error::Uncertain("actual fees above the reserved maximum"));
        }
        let unused = hold.reserved.fees - actual_fees;
        hold.state = HoldState::Settled;
        hold.actual_fees = Some(actual_fees);
        // Save the settled hold before returning the unused fees, so a crash
        // between the writes can only under-return, never double count.
        self.save(&usage)?;
        common.fees = common
            .fees
            .checked_add(unused)
            .ok_or(Error::Invalid("common fees"))?;
        write_common(&self.settings.common_allowance, &common)
    }
}
