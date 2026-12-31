//! Unsigned estimates use the same storage and transfer effects as settlement.
use nacre_codec::{Error, Hash, HashContext, h};
use nacre_crypto::{Net, SigningPurpose};

use crate::{
    AccountSigningContext, AuthorityAction, AuthorityPolicy, FilingTerms, Ledger, LedgerKey,
    MinedSibling, Proof, SignedTx, Signer, TxParticipant, UnsignedTx,
    auth::{apply_action, fee_reserve, install_initial, next_nonce},
};

use super::{
    HeightJournal, SettledLedger, SettlementError, SettlementParameters,
    dispatch::{authority_keys, writes},
    objects::Step,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransactionQuote {
    pub payer: Hash,
    pub base_rate: u128,
    pub units: u64,
    pub tip: u128,
    pub reserve: u128,
    pub deposits: u128,
    pub burn: u128,
}

impl SettledLedger {
    /// Opening balances for callers with no scheduled upgrade effects.
    pub fn transaction_opening(&self) -> Result<(Ledger, u64), Error> {
        self.transaction_opening_with_upgrades(None, &[])
    }

    /// Apply the checked parent's due events and upgrade releases on a private copy.
    pub fn transaction_opening_with_upgrades(
        &self,
        activation: Option<Hash>,
        retiring: &[Hash],
    ) -> Result<(Ledger, u64), Error> {
        let height = self.height.checked_add(1).ok_or(Error::LengthOverflow)?;
        let (ledger, _) = self.opening_ledger(height, activation, retiring, |_| {})?;
        Ok((ledger, height))
    }
}

/// Check and temporarily install each participant's declared first-use rule.
/// Use the maximum size for the selected role's proof, including all slots.
fn participant(
    ledger: &mut Ledger,
    party: &TxParticipant,
    signer: &Signer,
    policy: AuthorityPolicy,
) -> Result<(usize, u128), Error> {
    let mut account = next_nonce(ledger, party)?;
    let previous = account.locked_deposit;
    install_initial(&mut account, party.account, party.initial.as_ref(), policy)?;
    let rule = account.auth.as_ref().expect("checked installed rule");
    let proof_len = rule.maximum_proof_len(signer)?;
    let deposit = account.locked_deposit - previous;
    ledger.update_account(party.account, account)?;
    Ok((proof_len, deposit))
}

impl HeightJournal<'_> {
    /// Review both filing charges on the private opening journal before signing.
    /// Authenticate a supplied sponsor proof against the exact transaction core.
    pub fn quote_filing(
        &self,
        tx: &UnsignedTx<'_>,
        payer_proof: Option<&Proof>,
        target: &MinedSibling,
        origin: SettlementParameters,
    ) -> Result<(TransactionQuote, FilingTerms, usize), SettlementError> {
        let net = self.block.net;
        let base_rate = self.parent.state().base_rate;
        let policy = self.terms.authority_policy();
        let proof = tx
            .dispute_proof()
            .ok_or(Error::InvalidValue("filing action"))?;
        let sender = tx.sender().participant.account;
        if tx.frame.net != (net.network_id(), net.fork_id()) {
            return Err(Error::InvalidValue("transaction domain").into());
        }
        if !tx
            .core
            .starts_with(&policy.transaction_version().to_le_bytes())
        {
            return Err(Error::InvalidValue("transaction version").into());
        }
        if tx.tip() != 0
            || tx.valid_until() != self.height
            || tx.tags() != [55]
            || tx.sender().signer != Signer::Master
            || base_rate == 0
            || tx.max_base_fee() < base_rate
            || tx.unit_limit() > crate::TX_UNITS
            || !self.receipts.is_empty()
        {
            return Err(Error::InvalidValue("filing transaction").into());
        }
        let mut ledger = self.ledger.clone();
        let (sender_len, mut deposits) = participant(
            &mut ledger,
            &tx.sender().participant,
            &Signer::Master,
            policy,
        )?;
        let (payer, payer_len) = match tx.sponsor() {
            Some(sponsor) if sponsor.account != sender => {
                if let Some(proof) = payer_proof {
                    let purpose = SigningPurpose::TxSponsor;
                    AccountSigningContext::from_transaction_core(
                        net,
                        purpose,
                        purpose.signer_role(),
                        sponsor.account,
                        tx.core,
                        policy,
                    )?
                    .verify_rule_slots(
                        &self.ledger,
                        &Signer::Master,
                        sponsor.initial.as_ref(),
                        proof,
                    )
                    .map_err(|_| Error::InvalidValue("unverified signed transaction"))?;
                }
                let (len, deposit) = participant(&mut ledger, sponsor, &Signer::Master, policy)?;
                deposits = deposits.checked_add(deposit).ok_or(Error::LengthOverflow)?;
                (sponsor.account, payer_proof.map_or(len, Proof::encoded_len))
            }
            None if payer_proof.is_none() => (sender, 0),
            _ => return Err(Error::InvalidValue("transaction sponsor").into()),
        };
        let signed_len = 2 + tx.core.len() + sender_len + 1 + payer_len;
        if signed_len > policy.large_tx_bytes {
            return Err(Error::InvalidValue("transaction length").into());
        }
        let reserve = fee_reserve(base_rate, tx.unit_limit(), 0)?;
        ledger.debit(payer, reserve)?;
        if ledger.spendable(sender)? < self.terms.score_deposit {
            return Err(Error::InvalidValue("insufficient spendable balance").into());
        }
        let dispatch = 2000 + 16 * signed_len as u64;
        let filing = self
            .filing_preflight(&ledger, sender, dispatch, target, proof, origin)?
            .ok_or(Error::InvalidValue("unbacked filing"))?
            .terms;
        let units = filing.equal_units.max(filing.mismatch_units);
        if units > tx.unit_limit() || units > self.terms.fees.limit {
            return Err(Error::InvalidValue("filing fee or work").into());
        }
        Ok((
            TransactionQuote {
                payer,
                base_rate,
                units,
                tip: 0,
                reserve,
                deposits,
                burn: filing.deposit,
            },
            filing,
            signed_len,
        ))
    }
}

impl SignedTx<'_> {
    /// Verify the supplied sender and payer proofs and quote the exact signed length.
    pub fn quote(
        &self,
        opening: &Ledger,
        net: Net,
        height: u64,
        base_rate: u128,
        policy: AuthorityPolicy,
    ) -> Result<TransactionQuote, Error> {
        if self.framed_domain()? != (net.network_id(), net.fork_id()) {
            return Err(Error::InvalidValue("transaction domain"));
        }
        let unsigned = UnsignedTx::read(self.core, policy)?;
        let quote = unsigned.quote_with_len(
            opening,
            net,
            height,
            base_rate,
            policy,
            Some(self.wire.len()),
        )?;
        self.request(net, base_rate)
            .prepare_inclusion(opening, height, policy)
            .map_err(|_| Error::InvalidValue("unverified signed transaction"))?;
        Ok(quote)
    }
}

impl UnsignedTx<'_> {
    /// Size a local single-session change before fixing the fee reserve.
    /// The work bound counts the maximum proof and actual changed leaves.
    /// No state from this estimate is installed or used for validation.
    pub fn session_change_units(
        &self,
        opening: &Ledger,
        height: u64,
        rate: u128,
        policy: AuthorityPolicy,
    ) -> Result<u64, Error> {
        let action = self.session_change()?;
        let policy = policy
            .at_base_rate(rate)
            .map_err(|_| Error::InvalidValue("deposit rate"))?;
        let mut scratch = opening.clone();
        let party = &self.sender().participant;
        let (proof, _) = participant(&mut scratch, party, &Signer::Master, policy)?;
        let keys = authority_keys(&scratch, party.account, action)?;
        let before = scratch.clone();
        apply_action(
            &mut scratch,
            action,
            party.account,
            &Signer::Master,
            height,
            policy,
        )?;
        let signed_len = 2 + self.core.len() + proof + 1;
        Ok(2000 + 16 * signed_len as u64 + writes(&before, &scratch, &keys, false)?)
    }

    fn session_change(&self) -> Result<&AuthorityAction, Error> {
        if self.sponsor().is_some()
            || self.sender().signer != Signer::Master
            || self.tip() != 0
            || !matches!(self.tags(), [3 | 4])
        {
            return Err(Error::InvalidValue("expected a direct session change"));
        }
        self.authority_action()
            .ok_or(Error::InvalidValue("missing session change"))
    }

    /// The private review copy after a successful, fully reserved change.
    /// This deliberately has no connection to a settlement journal.
    pub fn preview_session_change(
        &self,
        opening: &Ledger,
        net: Net,
        height: u64,
        rate: u128,
        policy: AuthorityPolicy,
    ) -> Result<(TransactionQuote, Ledger), Error> {
        let action = self.session_change()?;
        let quote = self.quote(opening, net, height, rate, policy)?;
        let policy = policy
            .at_base_rate(rate)
            .map_err(|_| Error::InvalidValue("deposit rate"))?;
        let mut scratch = opening.clone();
        let party = &self.sender().participant;
        participant(&mut scratch, party, &Signer::Master, policy)?;
        scratch.debit(party.account, quote.reserve)?;
        apply_action(
            &mut scratch,
            action,
            party.account,
            &Signer::Master,
            height,
            policy,
        )?;
        Ok((quote, scratch))
    }

    pub fn quote(
        &self,
        opening: &Ledger,
        net: Net,
        height: u64,
        base_rate: u128,
        policy: AuthorityPolicy,
    ) -> Result<TransactionQuote, Error> {
        self.quote_with_len(opening, net, height, base_rate, policy, None)
    }

    fn quote_with_len(
        &self,
        opening: &Ledger,
        net: Net,
        height: u64,
        base_rate: u128,
        policy: AuthorityPolicy,
        known_signed_len: Option<usize>,
    ) -> Result<TransactionQuote, Error> {
        let tx = &self.frame;
        if tx.net != (net.network_id(), net.fork_id()) {
            return Err(Error::InvalidValue("transaction domain"));
        }
        if height > tx.valid_until {
            return Err(Error::InvalidValue("transaction expired"));
        }
        // Recovery signs only the sole tag 5, which framing already binds.
        let role = match tx.actions.authority.as_ref() {
            Some(action) => action.role(),
            None => Signer::Master,
        };
        if tx.sender.signer != role
            || tx
                .actions
                .tags
                .iter()
                .any(|tag| !matches!(tag, 0..=21 | 25..=39 | 51..=52 | 56..=57))
        {
            return Err(Error::InvalidValue("unsupported quote action or signer"));
        }
        if base_rate == 0 || tx.max_base_fee < base_rate || tx.unit_limit > crate::TX_UNITS {
            return Err(Error::InvalidValue("transaction fee or work"));
        }
        let policy = policy
            .at_base_rate(base_rate)
            .map_err(|_| Error::InvalidValue("deposit rate"))?;
        let mut ledger = opening.clone();
        let sender = tx.sender.participant.account;
        let (sender_len, mut deposits) =
            participant(&mut ledger, &tx.sender.participant, &role, policy)?;
        let (payer, payer_len) = if let Some(sponsor) = &tx.sponsor {
            let (len, deposit) = participant(&mut ledger, sponsor, &Signer::Master, policy)?;
            deposits = deposits.checked_add(deposit).ok_or(Error::LengthOverflow)?;
            (sponsor.account, len)
        } else {
            (sender, 0)
        };
        let signed_len =
            known_signed_len.unwrap_or(2 + self.core.len() + sender_len + 1 + payer_len);
        if signed_len > policy.signed_tx_bytes || signed_len > policy.large_tx_bytes {
            return Err(Error::InvalidValue("transaction length"));
        }
        let mut units = 1000 + 16 * signed_len as u64;
        let reserve = fee_reserve(base_rate, tx.unit_limit, tx.tip)?;
        ledger.debit(payer, reserve)?;
        let id = h(HashContext::Tx, self.core);
        let mut burn = 0u128;
        let mut transfers = tx.actions.transfers.iter();
        let mut ordinary = tx.actions.ordinary.iter();
        for (index, &tag) in tx.actions.tags.iter().enumerate() {
            units += 1000;
            if tag <= 1 {
                let transfer = transfers.next().expect("framed transfer");
                if tag == 1 {
                    let step = Step::new(&mut ledger, sender, net, policy.deposit_rate)?;
                    if transfer.outputs.is_empty() || !step.fungible(transfer.asset)? {
                        return Err(Error::InvalidValue("batch requires fungible outputs"));
                    }
                }
                for &(to, amount) in &transfer.outputs {
                    let before = ledger.clone();
                    let mut step = Step::new(&mut ledger, sender, net, policy.deposit_rate)?;
                    step.transfer(transfer.asset, to, amount, false)?;
                    step.check_gross()?;
                    deposits = deposits
                        .checked_add(step.deposits)
                        .ok_or(Error::LengthOverflow)?;
                    units += step.creation_work();
                    units += writes(&before, step.ledger, &step.keys, false)?;
                    if tag == 1 {
                        units += 1000;
                    }
                }
            } else if let Some(seal) = self.exam_seal() {
                ledger.debit(sender, seal.deposit)?;
                deposits = deposits
                    .checked_add(seal.deposit)
                    .ok_or(Error::LengthOverflow)?;
                units += super::native::account_cost(&ledger, sender)?;
            } else if self.exam_open().is_some() {
                units += super::native::CREDIT_COST;
            } else if let Some(action) = tx.actions.authority.as_ref() {
                // The sole authority action runs the inclusion transition on
                // this copy. Refunds are returns, so only increments count.
                let before = ledger.clone();
                let keys = authority_keys(&before, sender, action)?;
                apply_action(&mut ledger, action, sender, &role, height, policy)?;
                for key in &keys {
                    if let LedgerKey::Account(id) = key
                        && let (Some(old), Some(new)) = (before.account(*id)?, ledger.account(*id)?)
                    {
                        deposits = deposits
                            .checked_add(new.locked_deposit.saturating_sub(old.locked_deposit))
                            .ok_or(Error::LengthOverflow)?;
                    }
                }
                let close = matches!(action, AuthorityAction::CloseAccount { .. });
                units += writes(&before, &ledger, &keys, close)?;
            } else {
                let before = ledger.clone();
                let mut step = Step::new(&mut ledger, sender, net, policy.deposit_rate)?;
                let fields = ordinary.next().expect("framed action");
                let action_burn = step.apply(tag, fields, height, id, index as u16)?;
                step.check_gross()?;
                deposits = deposits
                    .checked_add(step.deposits)
                    .ok_or(Error::LengthOverflow)?;
                burn = burn.checked_add(action_burn).ok_or(Error::LengthOverflow)?;
                units += step.creation_work();
                units += writes(&before, step.ledger, &step.keys, false)?;
            }
        }
        if units > tx.unit_limit {
            return Err(Error::InvalidValue("transaction work limit too low"));
        }
        Ok(TransactionQuote {
            payer,
            base_rate,
            units,
            tip: tx.tip,
            reserve,
            deposits,
            burn,
        })
    }
}

#[cfg(test)]
mod tests {
    use nacre_codec::{BoundedString, Encode};
    use nacre_crypto::HybridSecretKey;

    use super::*;
    use crate::{Account, AuthRule, LedgerKey, LedgerLeaf, TxSender};

    fn fund(ledger: &mut Ledger, rule: &AuthRule, amount: u128) -> TxParticipant {
        let id = h(HashContext::Account, &rule.encode_to_vec());
        ledger
            .insert(
                LedgerKey::Account(id),
                LedgerLeaf::Account(Box::new(Account::with_balance(amount))),
            )
            .unwrap();
        TxParticipant {
            account: id,
            lane: 0,
            nonce: 0,
            initial: Some(rule.clone()),
        }
    }

    fn key(seed: u8) -> AuthRule {
        let key = HybridSecretKey::from_seeds(&[seed; 32], &[2; 32]).unwrap();
        AuthRule::Single(Box::new(key.public_key().unwrap()))
    }

    /// A sole tag-0 native transfer, signed by Master, with no sponsor.
    fn transfer(
        sender: &TxParticipant,
        to: Hash,
        amount: u128,
        unit_limit: u64,
        policy: AuthorityPolicy,
    ) -> Vec<u8> {
        let mut tx = 1u16.encode_to_vec();
        4u32.encode(&mut tx);
        0u32.encode(&mut tx);
        TxSender {
            participant: sender.clone(),
            signer: Signer::Master,
        }
        .encode_with_caps(policy.caps, &mut tx)
        .unwrap();
        1_000_000u128.encode(&mut tx);
        0u128.encode(&mut tx);
        unit_limit.encode(&mut tx);
        1u64.encode(&mut tx);
        None::<TxParticipant>.encode(&mut tx);
        tx.extend([1, 0]);
        to.encode(&mut tx);
        [0u8; 32].encode(&mut tx);
        amount.encode(&mut tx);
        tx.push(0); // empty memo
        tx
    }

    #[test]
    fn first_voluntary_credit_bills_account_creation_once() {
        let net = Net::new(4, 0).unwrap();
        let policy = AuthorityPolicy::default();
        let mut ledger = Ledger::new();
        let sender = fund(&mut ledger, &key(1), 2_000_000);
        let existing = fund(&mut ledger, &key(3), 5).account;
        let absent = h(HashContext::Account, &key(4).encode_to_vec());
        let quote = |to, amount, unit_limit| {
            let tx = transfer(&sender, to, amount, unit_limit, policy);
            UnsignedTx::read(&tx, policy)
                .unwrap()
                .quote(&ledger, net, 1, 1, policy)
        };
        // One unit below the minimum cannot create the recipient.
        assert!(quote(absent, crate::MIN_ACCOUNT_BALANCE - 1, 1_600_000).is_err());
        assert_eq!(
            quote(absent, 200_000, 600_000),
            Err(Error::InvalidValue("transaction work limit too low"))
        );
        let created = quote(absent, 200_000, 1_600_000).unwrap();
        let credited = quote(existing, 200_000, 1_600_000).unwrap();
        // Same signed length; the new account bills its record writes and
        // the fixed creation work on top of the existing-account credit.
        assert!(created.units >= credited.units + crate::NEW_ACCOUNT_WORK);
        assert!(created.units < credited.units + crate::NEW_ACCOUNT_WORK + 64 * 512);
        assert_eq!(quote(existing, 1, 1_600_000).unwrap().units, credited.units);
        assert_eq!(created.reserve, 2);
    }

    #[test]
    fn first_use_deposits_follow_the_parent_rate() {
        let net = Net::new(4, 0).unwrap();
        let policy = AuthorityPolicy::default();
        let mut ledger = Ledger::new();
        let sender = fund(&mut ledger, &key(1), 2_000_000_000_000);
        let mut tx = 1u16.encode_to_vec();
        4u32.encode(&mut tx);
        0u32.encode(&mut tx);
        TxSender {
            participant: sender.clone(),
            signer: Signer::Master,
        }
        .encode_with_caps(policy.caps, &mut tx)
        .unwrap();
        1_000_000u128.encode(&mut tx);
        0u128.encode(&mut tx);
        1_000_000u64.encode(&mut tx);
        1u64.encode(&mut tx);
        None::<TxParticipant>.encode(&mut tx);
        tx.extend([1, 28]);
        BoundedString::<63>::new("example".into())
            .unwrap()
            .encode(&mut tx);
        tx.extend([1, 0]); // one year, empty memo
        let parsed = UnsignedTx::read(&tx, policy).unwrap();
        // d = max(1, ceil(64 x B / 1000000)): 1 up to B = 15625, then 2.
        let floor = parsed.quote(&ledger, net, 1, 1, policy).unwrap();
        let edge = parsed.quote(&ledger, net, 1, 15_625, policy).unwrap();
        let above = parsed.quote(&ledger, net, 1, 15_626, policy).unwrap();
        assert!(floor.deposits > 0);
        assert_eq!(edge.deposits, floor.deposits);
        assert_eq!(above.deposits, 2 * floor.deposits);
        assert_eq!(above.units, floor.units);
    }

    #[test]
    fn estimate_gross() {
        let net = Net::new(4, 0).unwrap();
        let policy = AuthorityPolicy::default();
        let mut ledger = Ledger::new();
        let sender = fund(&mut ledger, &key(1), 2_000_000_000);
        let payer = fund(&mut ledger, &key(3), 9);
        let mut tx = 1u16.encode_to_vec();
        4u32.encode(&mut tx);
        0u32.encode(&mut tx);
        TxSender {
            participant: sender.clone(),
            signer: Signer::Master,
        }
        .encode_with_caps(policy.caps, &mut tx)
        .unwrap();
        2u128.encode(&mut tx);
        7u128.encode(&mut tx);
        1_000_000u64.encode(&mut tx);
        1u64.encode(&mut tx);
        Some(payer.clone()).encode(&mut tx);
        tx.extend([1, 28]);
        BoundedString::<63>::new("example".into())
            .unwrap()
            .encode(&mut tx);
        tx.extend([1, 0]); // one year, empty memo
        let parsed = UnsignedTx::read(&tx, policy).unwrap();
        let root = ledger.root();
        let quote = parsed.quote(&ledger, net, 1, 2, policy).unwrap();
        assert_eq!(quote.payer, payer.account);
        // ceil(2 x 1000000 / 1000000) + 7.
        assert_eq!(quote.reserve, 9);
        assert_eq!(quote.tip, 7);
        assert_eq!(quote.burn, 1_000_000);
        assert!(quote.deposits > 0);
        assert_eq!(quote.deposits % policy.deposit_rate, 0);
        assert!(quote.units < 1_000_000);
        assert_eq!(ledger.root(), root);
        assert!(
            ledger
                .account(sender.account)
                .unwrap()
                .unwrap()
                .auth
                .is_none()
        );
        assert!(
            ledger
                .account(payer.account)
                .unwrap()
                .unwrap()
                .auth
                .is_none()
        );
        let exact_sender = quote.burn + quote.deposits;
        for (short, account) in [(0, sender.account), (1, sender.account), (1, payer.account)] {
            let mut opening = ledger.clone();
            opening
                .update_account(sender.account, Account::with_balance(exact_sender))
                .unwrap();
            let mut balance = opening.account(account).unwrap().unwrap();
            balance.balance -= short;
            opening.update_account(account, balance).unwrap();
            let root = opening.root();
            assert_eq!(
                parsed.quote(&opening, net, 1, 2, policy).is_ok(),
                short == 0
            );
            assert_eq!(opening.root(), root);
        }
    }
}
