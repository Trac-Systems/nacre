//! A synthetic balance for disposable test networks: the fixture account
//! of the test-only key (seeds 1 and 2) is credited at height one on this
//! thread's staging and replay. Never part of a network's rules.

use std::cell::Cell;

use nacre_codec::Hash;
use nacre_crypto::HybridSecretKey;
use nacre_ledger::{Account, AuthRule, LedgerKey, LedgerLeaf, SettledLedger};

use super::{Failure, Result};

/// The fixture account: the test-only key of seeds 1 and 2 under a
/// single-key rule.
pub(crate) const FIXTURE_ACCOUNT: Hash =
    *include_bytes!("../../../nacre-ledger/tests/fixtures/authority/a-account.bin");

thread_local! {
    static FIXTURE_FUNDS: Cell<u128> = const { Cell::new(0) };
}

/// Credit `amount` to the fixture account at height one on this thread
/// until the returned guard drops. Every staging and replay of that height
/// must run on this thread.
pub fn fixture_funds(amount: u128) -> impl Drop {
    struct Reset(u128);
    impl Drop for Reset {
        fn drop(&mut self) {
            FIXTURE_FUNDS.set(self.0);
        }
    }
    Reset(FIXTURE_FUNDS.replace(amount))
}

/// Seed the height-one fixture checkpoint on both staging and cold replay.
/// Descendants are then checked and recovered from their real journal records.
pub(super) fn apply(parent: &mut SettledLedger) -> Result<()> {
    let amount = FIXTURE_FUNDS.get();
    if parent.height() == 1 && amount != 0 {
        let key = HybridSecretKey::from_seeds(&[1; 32], &[2; 32])
            .map_err(|_| Failure::Invalid("fixture key"))?;
        let mut state = parent.state().clone();
        let mut ledger = parent.ledger().clone();
        let mut account = Account::with_balance(amount);
        let public = key
            .public_key()
            .map_err(|_| Failure::Invalid("fixture key"))?;
        account.auth = Some(AuthRule::Single(Box::new(public)));
        ledger.insert(
            LedgerKey::Account(FIXTURE_ACCOUNT),
            LedgerLeaf::Account(Box::new(account)),
        )?;
        state.ledger = ledger.root();
        state.supply += amount;
        *parent = SettledLedger::from_state(1, parent.improvements(), state, ledger)?;
    }
    Ok(())
}
