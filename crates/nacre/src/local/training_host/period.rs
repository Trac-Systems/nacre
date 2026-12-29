//! Rolling per-period allowances for training grants (spec 13 §2).
//!
//! A grant in `training/policy.json` may name `period`, a number of blocks.
//! Its requests, fees and device time are then an allowance for each period
//! instead of a lifetime total: the node records each grant's usage when a
//! period begins, and the live ceiling is that usage plus one allowance.
//! Usage stays on the same grant ID, so a filing's commitment, opening hold
//! and reveal keep their binding across a period change.
//!
//! The record lives in `training/periods.json` so a restart inside a period
//! keeps its start. It holds one entry per periodic grant ID the policy
//! names and drops the others when it is written, so it never outgrows the
//! policy file.

use std::{collections::BTreeMap, sync::Mutex};

use nacre_codec::Hash;
use serde::{Deserialize, Serialize};

use super::{
    super::{
        journal::{Budget, GrantId, Journal},
        private,
        roots::Root,
    },
    Code, Resource, storage,
};

const FILE: &str = "periods.json";
const MAX_BYTES: u64 = 256 * 1024;

/// One grant's usage when its current period began.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct Start {
    pub(super) window: u64,
    pub(super) requests: u32,
    pub(super) fees: u128,
    pub(super) device_millis: u64,
}

impl Start {
    /// The cumulative ceiling for this period: usage at its start plus one
    /// allowance. Saturation only happens past every representable total.
    pub(super) fn ceiling(self, requests: u32, fees: u128, device_millis: u64) -> (u32, u128, u64) {
        (
            self.requests.saturating_add(requests),
            self.fees.saturating_add(fees),
            self.device_millis.saturating_add(device_millis),
        )
    }
}

#[derive(Default, Deserialize, Serialize)]
struct File {
    version: u8,
    starts: Vec<(Hash, Start)>,
}

/// The recorded period starts, by grant ID.
#[derive(Default)]
pub(super) struct Periods(Mutex<BTreeMap<Hash, Start>>);

/// The period a request at the child of `head` falls in.
pub(super) fn window(head: u64, period: u64) -> u64 {
    head.saturating_add(1) / period
}

impl Periods {
    pub(super) fn open(root: Option<&Root>) -> Result<Self, Code> {
        let Some(root) = root else {
            return Ok(Self::default());
        };
        let starts = match private::read(root, FILE, MAX_BYTES) {
            Ok(bytes) => {
                let file: File = serde_json::from_slice(&bytes).map_err(|_| Code::Unverified)?;
                if file.version != 1 {
                    return Err(Code::Unverified);
                }
                file.starts.into_iter().collect()
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => return Err(storage(error)),
        };
        Ok(Self(Mutex::new(starts)))
    }

    /// The recorded start for `id`, or zero usage before its first period.
    pub(super) fn start(&self, id: Hash) -> Start {
        self.0
            .lock()
            .map(|starts| starts.get(&id).copied().unwrap_or_default())
            .unwrap_or_default()
    }

    /// Begin each listed grant's period at the child of `head` if it has not
    /// begun, from the journal's usage now. `periodic` names every periodic
    /// grant ID of the policy with its period; others are forgotten.
    pub(super) fn advance(
        &self,
        root: Option<&Root>,
        journal: &Journal,
        head: u64,
        periodic: &[(Hash, u64)],
    ) -> Result<(), Code> {
        let mut starts = self.0.lock().map_err(|_| Code::Unavailable)?;
        let mut changed = starts.len() != periodic.len()
            || starts
                .keys()
                .any(|id| !periodic.iter().any(|(listed, _)| listed == id));
        starts.retain(|id, _| periodic.iter().any(|(listed, _)| listed == id));
        let store = journal.metered().map_err(super::journal_error)?;
        for &(id, period) in periodic {
            let window = window(head, period);
            if starts.get(&id).is_some_and(|start| start.window == window) {
                continue;
            }
            let used = store.resources(GrantId(id)).ok();
            let get = |resource| used.map_or(0, |cost| cost.get(resource));
            starts.insert(
                id,
                Start {
                    window,
                    requests: u32::try_from(get(Resource::Requests)).unwrap_or(u32::MAX),
                    fees: get(Resource::Fees),
                    device_millis: u64::try_from(get(Resource::DeviceMillis)).unwrap_or(u64::MAX),
                },
            );
            changed = true;
        }
        if changed && let Some(root) = root {
            let file = File {
                version: 1,
                starts: starts.iter().map(|(id, start)| (*id, *start)).collect(),
            };
            let bytes = serde_json::to_vec(&file).map_err(|_| Code::Internal)?;
            private::replace_durable(root, FILE, &bytes).map_err(storage)?;
        }
        Ok(())
    }
}

/// The lifetime ceiling a periodic grant is provisioned with. The person's
/// allowance per period and expiry bound it; the node adds no total.
pub(super) fn unbounded() -> Budget {
    Budget {
        requests: u32::MAX,
        amounts: {
            let mut amounts = super::Debit::default();
            amounts.fees = super::BaseAmount::new(u128::MAX);
            amounts
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(period: Option<u64>) -> super::super::Grant {
        let (account, work, filing) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let mut value = serde_json::json!({
            "principal": "trainer", "network": 1, "fork": 0, "account": account, "work": work,
            "filing": filing, "requests": 20, "expiry": 1000, "fees": 100, "device_millis": 5000,
            "build_payload": null, "bounty": null
        });
        if let Some(period) = period {
            value["period"] = period.into();
        }
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn a_periodic_grant_allows_one_allowance_above_its_period_start() {
        let lifetime = grant(None);
        assert_eq!(lifetime.limits(false).caps.requests, 20);
        assert!(lifetime.original(true) == lifetime.ceiling(true));
        let mut periodic = grant(Some(144));
        periodic.starts = [
            Start {
                window: 4,
                requests: 60,
                fees: 0,
                device_millis: 9_000,
            },
            Start {
                window: 4,
                requests: 30,
                fees: 250,
                device_millis: 1_000,
            },
        ];
        let work = periodic.limits(false);
        assert_eq!((work.caps.requests, work.caps.amounts.fees.get()), (80, 0));
        assert_eq!(
            periodic.ceiling(false).cost.get(Resource::DeviceMillis),
            14_000
        );
        let filing = periodic.limits(true);
        assert_eq!(
            (filing.caps.requests, filing.caps.amounts.fees.get()),
            (50, 350)
        );
        // The journal holds no lifetime total for a periodic grant.
        let original = periodic.original(true);
        assert_eq!(original.cost.get(Resource::Requests), u128::from(u32::MAX));
        assert_eq!(original.cost.get(Resource::Fees), u128::MAX);
        assert_eq!(periodic.original(false).cost.get(Resource::Fees), 0);
        assert_eq!(original.expiry, 1000);
    }

    #[test]
    fn a_period_start_adds_one_allowance_and_restarts_keep_it() {
        assert_eq!(window(142, 144), 0);
        assert_eq!(window(143, 144), 1);
        let start = Start {
            window: 3,
            requests: 20,
            fees: 7,
            device_millis: 1_000,
        };
        assert_eq!(start.ceiling(20, 5, 500), (40, 12, 1_500));
        assert_eq!(
            Start {
                requests: u32::MAX,
                ..start
            }
            .ceiling(1, 0, 0)
            .0,
            u32::MAX
        );

        let tree = crate::local::roots::tests::TestTree::new();
        let root = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
        let journal = Journal::open(&root).unwrap();
        let periods = Periods::open(Some(&root)).unwrap();
        let (a, b) = ([1; 32], [2; 32]);
        periods
            .advance(Some(&root), &journal, 10, &[(a, 144), (b, 5)])
            .unwrap();
        assert_eq!(periods.start(a).window, 0);
        assert_eq!(periods.start(b).window, 2);
        // A restart reads the same starts back.
        let reopened = Periods::open(Some(&root)).unwrap();
        assert_eq!(reopened.start(b), periods.start(b));
        // A new period begins once; a grant the policy no longer names is dropped.
        reopened
            .advance(Some(&root), &journal, 14, &[(b, 5)])
            .unwrap();
        assert_eq!(reopened.start(b).window, 3);
        assert_eq!(reopened.start(a), Start::default());
        assert_eq!(
            Periods::open(Some(&root)).unwrap().start(a),
            Start::default()
        );
    }
}
