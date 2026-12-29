//! The training-host policy that wallet transaction owners read (node field 13).
//!
//! A relay previews its block with the producer payout, and a bounty filing
//! spends under the principal's bounty grant. Both live in the training
//! host's policy. The owners depend on this narrow trait rather than on the
//! training host, so each platform supplies it with its node field 13.

use nacre_codec::Hash;
use nacre_crypto::Net;

use crate::local::{admit::budget::Ceiling, daemon, manifest::schema::Code, spend::Limits};

pub(in crate::local) trait TrainingPolicy {
    /// Whether this field hosts the policy. An owner that needs it is
    /// registered only where it is hosted.
    const HOSTED: bool;

    /// The configured producer payout; `Unavailable` when there is none.
    fn payout(&self) -> Result<Hash, Code>;

    /// The principal's bounty grant for exactly this account and session key.
    fn bounty(
        &self,
        principal: &str,
        net: Net,
        account: Hash,
        key_id: u32,
    ) -> Result<(Limits, Ceiling), Code>;
}

/// Whether node field 13 hosts the training policy on this platform.
pub(in crate::local) const HOSTED: bool = <daemon::TrainingField as TrainingPolicy>::HOSTED;

impl TrainingPolicy for crate::local::training_host::TrainingHost {
    const HOSTED: bool = true;

    fn payout(&self) -> Result<Hash, Code> {
        Self::payout(self)
    }

    fn bounty(
        &self,
        principal: &str,
        net: Net,
        account: Hash,
        key_id: u32,
    ) -> Result<(Limits, Ceiling), Code> {
        Self::bounty(self, principal, net, account, key_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local::registry::has_owner;

    const NEEDS_POLICY: [&str; 11] = [
        "wallet/send",
        "wallet/batch-send",
        "wallet/actions",
        "wallet/relay-signed",
        "wallet/stream-open",
        "wallet/stream-withdraw",
        "wallet/schedule-open",
        "wallet/schedule-claim",
        "bounty/open",
        "bounty/reveal",
        "bounty/settle",
    ];
    const WALLET_HOSTS: [&str; 7] = [
        "wallet/recovery",
        "wallet/session-keys",
        "wallet/review-ownership",
        "bounty/list",
        "bounty/show",
        "chain/dispute-review",
        "exam/post-status",
    ];

    #[test]
    fn policy_owners_register_where_node_field_13_hosts_the_policy() {
        for name in NEEDS_POLICY {
            assert_eq!(has_owner(name), HOSTED, "{name}");
        }
        for name in WALLET_HOSTS {
            assert!(has_owner(name), "{name}");
        }
    }
}
