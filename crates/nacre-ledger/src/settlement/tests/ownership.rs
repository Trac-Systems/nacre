use nacre_codec::{BoundedString, Encode, HashContext, Reader, h};
use nacre_crypto::{HybridSecretKey, SigningPurpose};

use crate::{AssetKind, AuthRule, NAME_GRACE, NAME_YEAR, Proof, SignedTx, SigningContext};

use super::*;

struct TestChain {
    head: SettledLedger,
    params: SettlementParameters,
    owner: HybridSecretKey,
    recipient: HybridSecretKey,
    tags: BTreeSet<u8>,
}

impl TestChain {
    fn new() -> Self {
        let owner = HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap();
        let recipient = HybridSecretKey::from_seeds(&[3; 32], &[4; 32]).unwrap();
        let balance = 20_000_000;
        let mut ledger = Ledger::new();
        for key in [&owner, &recipient] {
            let rule = AuthRule::Single(Box::new(key.public_key().unwrap()));
            let id = h(HashContext::Account, &rule.encode_to_vec());
            let mut account = Account::with_balance(balance);
            account.auth = Some(rule);
            ledger
                .insert(
                    LedgerKey::Account(id),
                    LedgerLeaf::Account(Box::new(account)),
                )
                .unwrap();
        }
        ledger
            .insert(
                LedgerKey::Account(AUTHOR),
                LedgerLeaf::Account(Box::new(Account::with_balance(balance))),
            )
            .unwrap();
        Self {
            head: snapshot(1, ledger, 3 * balance, 0, false, 1),
            params: parameters(&[]),
            owner,
            recipient,
            tags: BTreeSet::new(),
        }
    }

    fn step(&mut self, height: u64, tag: u8, fields: Vec<u8>, land: bool) -> OwnershipReview {
        self.tags.insert(tag);
        // Skip empty blocks while still applying maturity at each due height.
        let mut ledger = self.head.ledger().clone();
        let mut state = self.head.state().clone();
        for skipped in self.head.height() + 1..height {
            state.supply -= ledger.process_due(skipped).unwrap();
        }
        state.ledger = ledger.root();
        let parent =
            SettledLedger::from_state(height - 1, self.head.improvements(), state, ledger).unwrap();
        let root = parent.ledger().root();
        let block = context(height, false);
        let account = account_id(&self.owner);
        let nonce = parent.ledger().account(account).unwrap().unwrap().lanes[0];
        let mut core = vec![1, 0];
        1u32.encode(&mut core);
        0u32.encode(&mut core);
        account.encode(&mut core);
        0u16.encode(&mut core);
        nonce.encode(&mut core);
        core.extend([0, 0]); // Master with installed rule.
        1000u128.encode(&mut core);
        0u128.encode(&mut core);
        800_000u64.encode(&mut core);
        height.encode(&mut core);
        core.extend([0, 1, tag]);
        core.extend(fields);
        core.push(0); // Empty memo.
        let purpose = SigningPurpose::Tx;
        let signer =
            SigningContext::from_core(block.net, purpose, purpose.signer_role(), &core).unwrap();
        let proof = Proof::new(vec![self.owner.sign(signer.message()).unwrap()]).unwrap();
        let mut wire = vec![1, 0];
        wire.extend(core);
        proof.encode(&mut wire);
        wire.push(0); // No payer proof.
        let tx = SignedTx::read(&mut Reader::new(&wire), self.params.authority_policy()).unwrap();
        let journal = parent.begin_height(&self.params, block).unwrap();
        let review = journal.clone().review_ownership(&tx).unwrap();
        assert_eq!(parent.ledger().root(), root);
        if land {
            assert_eq!(review.receipt.outcome, Outcome::Success, "action {tag}");
            let mut journal = journal;
            journal
                .include_transaction(&tx.request(block.net, parent.state().base_rate))
                .unwrap();
            journal.execute_actions().unwrap();
            assert_eq!(review.receipt, journal.receipts()[0]);
            self.head = journal
                .close_fixture(closing(&[], PRODUCER))
                .unwrap()
                .settled;
        }
        review
    }
}

fn account_id(key: &HybridSecretKey) -> Hash {
    let rule = AuthRule::Single(Box::new(key.public_key().unwrap()));
    h(HashContext::Account, &rule.encode_to_vec())
}

#[test]
fn owner_actions() {
    let mut chain = TestChain::new();
    let mut stake = false.encode_to_vec();
    400_000u128.encode(&mut stake);
    2u64.encode(&mut stake);
    let opened = chain.step(18, 25, stake, true);
    let LedgerKey::Stake(stake) = opened.changes[0].key else {
        panic!("stake key")
    };
    chain.step(19, 26, stake.encode_to_vec(), true);
    let early = chain.step(20, 27, stake.encode_to_vec(), false);
    assert_eq!(early.receipt.outcome, Outcome::Reverted(0));
    assert_eq!(early.changes[0].before, early.changes[0].after);
    let due = chain.step(21, 27, stake.encode_to_vec(), true);
    assert!(due.changes[0].after.is_none());

    let recipient = account_id(&chain.recipient);
    let name = BoundedString::<63>::new("abcdef".into()).unwrap();
    let mut term = name.encode_to_vec();
    1u8.encode(&mut term);
    let registered = chain.step(22, 28, term.clone(), true);
    assert_eq!(registered.burn, 1_000_000);
    let mut retarget = name.encode_to_vec();
    AUTHOR.encode(&mut retarget);
    chain.step(23, 31, retarget, true);
    let expiry = 22 + NAME_YEAR;
    let renewed = chain.step(expiry + NAME_GRACE - 1, 29, term, true);
    assert_eq!(renewed.burn, 1_000_000);
    let Some(LedgerLeaf::Name(renewed)) = &renewed.changes[0].after else {
        panic!("renewed name")
    };
    assert_eq!(renewed.body.expiry, expiry + NAME_GRACE - 1 + NAME_YEAR);
    let mut transfer = name.encode_to_vec();
    recipient.encode(&mut transfer);
    let moved = chain.step(expiry + NAME_GRACE, 30, transfer, true);
    let Some(LedgerLeaf::Name(moved)) = &moved.changes[0].after else {
        panic!("transferred name")
    };
    assert_eq!(moved.body.owner, recipient);
    assert_eq!(moved.body.target, renewed.body.target);
    assert_eq!(moved.body.target, AUTHOR);
    assert_eq!(moved.depositor, account_id(&chain.owner));

    let mut create = AssetKind::Fungible {
        decimals: 2,
        cap: Some(100),
    }
    .encode_to_vec();
    Some(account_id(&chain.owner)).encode(&mut create);
    ZERO.encode(&mut create);
    let height = expiry + NAME_GRACE + 1;
    let created = chain.step(height, 32, create, true);
    let LedgerKey::Asset(asset) = created.changes[0].key else {
        panic!("asset key")
    };
    let mut mint = asset.encode_to_vec();
    account_id(&chain.owner).encode(&mut mint);
    10u128.encode(&mut mint);
    None::<Hash>.encode(&mut mint);
    let minted = chain.step(height + 1, 33, mint.clone(), true);
    assert_eq!(minted.changes.len(), 2);
    let mut burn = asset.encode_to_vec();
    10u128.encode(&mut burn);
    let burned = chain.step(height + 2, 34, burn, true);
    assert!(burned.changes[1].after.is_none());
    let mut clear = asset.encode_to_vec();
    None::<Hash>.encode(&mut clear);
    let cleared = chain.step(height + 3, 35, clear, true);
    let Some(LedgerLeaf::Asset(cleared)) = &cleared.changes[0].after else {
        panic!("asset")
    };
    assert_eq!(cleared.body.authority, None);
    assert_eq!(cleared.body.outstanding, 0);
    let denied = chain.step(height + 4, 33, mint, false);
    assert_eq!(denied.receipt.outcome, Outcome::Reverted(0));
    assert_eq!(denied.changes[0].before, denied.changes[0].after);
    assert_eq!(chain.tags, (25..=35).collect());
}
