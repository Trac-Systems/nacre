use super::*;
use crate::{AuthRule, PublicKey};
use ed25519_dalek::VerifyingKey;
use nacre_crypto::{SigningMessage, SigningPurpose, Witness};
use std::collections::BTreeSet;
use std::sync::Arc;
use x25519_dalek::{PublicKey as X25519Key, StaticSecret};

fn validate_edwards(bytes: &Hash) -> Result<(), Error> {
    let point =
        VerifyingKey::from_bytes(bytes).map_err(|_| Error::InvalidValue("Ed25519 public key"))?;
    require(
        point.to_edwards().compress().to_bytes() == *bytes && !point.is_weak(),
        "Ed25519 public key",
    )
}

fn validate_kem(kem: &[u8; 1216]) -> Result<(), Error> {
    let x_bytes: Hash = kem[..32].try_into().expect("X25519 public width");
    let mut modulus = [255; 32];
    modulus[0] = 237;
    modulus[31] = 127;
    require(
        x_bytes.iter().rev().cmp(modulus.iter().rev()).is_lt(),
        "X25519 canonical public key",
    )?;
    let fixed = StaticSecret::from([0; 32]);
    require(
        fixed
            .diffie_hellman(&X25519Key::from(x_bytes))
            .was_contributory(),
        "X25519 low-order public key",
    )?;
    for chunk in kem[32..1184].as_chunks::<3>().0 {
        let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], 0]);
        require(
            word & 4095 < 3329 && word >> 12 < 3329,
            "ML-KEM canonical public key",
        )?;
    }
    Ok(())
}

fn components(provider: &Provider) -> [&[u8]; 5] {
    let signing = provider.signing.as_slice();
    let boundary = signing.len() - 32;
    [
        &provider.peer,
        &provider.kem[..32],
        &provider.kem[32..],
        &signing[1..boundary],
        &signing[boundary..],
    ]
}

fn account_components(key: &PublicKey, out: &mut BTreeSet<Vec<u8>>) {
    let wire = key.to_nbe();
    if wire[0] == 2 {
        out.insert(wire[1..].to_vec());
    } else {
        let boundary = wire.len() - 32;
        out.insert(wire[1..boundary].to_vec());
        out.insert(wire[boundary..].to_vec());
    }
}

fn rule_components(rule: &AuthRule, out: &mut BTreeSet<Vec<u8>>) {
    match rule {
        AuthRule::Single(key) => account_components(key, out),
        AuthRule::Threshold { keys, .. } => keys
            .as_slice()
            .iter()
            .for_each(|entry| account_components(&entry.key, out)),
        AuthRule::Recovery {
            primary, recovery, ..
        } => {
            rule_components(primary, out);
            rule_components(recovery, out);
        }
    }
}

fn hybrid_key(bytes: &[u8]) -> Result<PublicKey, Error> {
    require(hybrid_shape(bytes), "hybrid key shape")?;
    validate_edwards(bytes[bytes.len() - 32..].try_into().expect("Ed25519 width"))?;
    PublicKey::from_nbe(bytes).map_err(|_| Error::InvalidValue("hybrid key"))
}

impl Step<'_> {
    pub(super) fn disable_provider(
        &mut self,
        owner: Hash,
        stake: Key,
        height: u64,
    ) -> Result<(), Error> {
        if let Some(mut entry) = self.ledger.provider(owner)?
            && stake == Key::Stake(entry.body.stake)
            && height >= entry.body.frozen
        {
            entry.body.status = 2;
            self.write(Key::Provider(owner), Leaf::Provider(Box::new(entry)), true)?;
        }
        Ok(())
    }

    pub(super) fn enroll_provider(
        &mut self,
        tag: u8,
        r: &mut Reader<'_>,
        height: u64,
    ) -> Result<(), Error> {
        let owner = self.sender;
        let key = Key::Provider(owner);
        let old = self.ledger.provider(owner)?;
        require(
            height < STAKE_EXIT
                && (tag == 52) == old.is_some()
                && old.as_ref().is_none_or(|old| height >= old.body.frozen),
            "provider phase",
        )?;
        let epoch = match &old {
            Some(old) => old
                .body
                .epoch
                .checked_add(1)
                .ok_or(Error::InvalidValue("provider epoch overflow"))?,
            None => 0,
        };
        let body = Provider {
            owner,
            peer: Hash::decode(r)?,
            kem: <[u8; 1216]>::decode(r)?,
            signing: BoundedBytes::decode(r)?,
            epoch,
            stake: Hash::decode(r)?,
            status: 0,
            frozen: 0,
        };
        require(
            self.ledger.provider_stake(owner, body.stake)?.is_some(),
            "provider stake",
        )?;
        validate_edwards(&body.peer)?;
        validate_kem(&body.kem)?;
        hybrid_key(body.signing.as_slice())?;
        let advertised = components(&body);
        require(
            advertised.into_iter().collect::<BTreeSet<_>>().len() == advertised.len(),
            "provider component overlap",
        )?;
        let account = self
            .ledger
            .account(owner)?
            .ok_or(Error::InvalidValue("unknown provider account"))?;
        let mut prohibited = BTreeSet::new();
        if let Some(rule) = &account.auth {
            rule_components(rule, &mut prohibited);
        }
        if let Some(pending) = &account.pending_recovery {
            rule_components(&pending.new_auth, &mut prohibited);
        }
        for grant in self
            .ledger
            .provider_sessions(owner, account.auth_epoch, height)
        {
            let grant = grant?;
            account_components(&grant.grant.key, &mut prohibited);
            if let Some(key) = &grant.grant.co_key {
                account_components(key, &mut prohibited);
            }
        }
        require(
            advertised.iter().all(|&part| !prohibited.contains(part)),
            "provider account component overlap",
        )?;
        if let Some(mut entry) = old {
            let prior = components(&entry.body);
            require(
                prior != advertised || body.stake != entry.body.stake || entry.body.status != 0,
                "unchanged provider",
            )?;
            require(
                entry.body.status == 0 || body.stake != entry.body.stake,
                "provider reactivation requires fresh stake",
            )?;
            if self.ledger.active_provider(owner, height)?.is_some()
                && body.stake != entry.body.stake
            {
                let key = Key::Stake(entry.body.stake);
                let Some(Leaf::Stake(mut stake)) = self.ledger.get(&key)? else {
                    return Err(Error::InvalidValue("missing old provider stake"));
                };
                stake.body.release = Some(height + stake.body.delay.max(DISPUTE_WINDOW));
                self.write(key, Leaf::Stake(stake), true)?;
            }
            let mut retired = Vec::new();
            for (old, new) in prior.into_iter().zip(advertised) {
                if old != new {
                    require(
                        !prior.contains(&new)
                            && !self
                                .ledger
                                .provider_retired
                                .get(&owner)
                                .is_some_and(|set| set.contains(new)),
                        "retired provider component",
                    )?;
                    retired.push(old.to_vec());
                }
            }
            if !retired.is_empty() {
                let entry = Arc::make_mut(&mut self.ledger.provider_retired)
                    .entry(owner)
                    .or_default();
                Arc::make_mut(entry).extend(retired);
            }
            entry.body = body;
            self.write(key, Leaf::Provider(Box::new(entry)), true)
        } else {
            // Reserve enough for the largest counted hybrid key, even for SLH enrollments.
            let reserved = 1987 - body.signing.encode_to_vec().len();
            let entry = Stored::new(owner, body, reserved, self.deposit_rate)?;
            self.create(key, Leaf::Provider(Box::new(entry)))
        }
    }

    pub(super) fn tab(
        &mut self,
        tag: u8,
        r: &mut Reader<'_>,
        height: u64,
        id: impl FnOnce(u8) -> Hash,
    ) -> Result<(), Error> {
        if tag == 36 {
            let body = Tab {
                client: self.sender,
                provider: Hash::decode(r)?,
                deposit: u128::decode(r)?,
                expiry: u64::decode(r)?,
                total_key: BoundedBytes::decode(r)?,
            };
            require(height < body.expiry, "tab funding deadline")?;
            require(
                body.expiry.checked_add(TAB_GRACE).is_some(),
                "tab expiry overflow",
            )?;
            require(
                self.ledger
                    .active_provider(body.provider, height)?
                    .is_some(),
                "inactive tab provider",
            )?;
            hybrid_key(body.total_key.as_slice())?;
            self.recipient(body.provider, false)?;
            self.debit(body.deposit)?;
            self.payment_funding = Some((WalletKind::TabOpen, NACRE, body.deposit));
            let entry = Stored::new(self.sender, body, 0, self.deposit_rate)?;
            return self.create(Key::Tab(id(12)), Leaf::Tab(Box::new(entry)));
        }
        let bytes = r.remaining_bytes();
        if tag == 38 {
            require(
                u16::decode(r)? == 1
                    && u32::decode(r)? == self.net.network_id()
                    && u32::decode(r)? == self.net.fork_id(),
                "tab total domain",
            )?;
        }
        let key = Key::Tab(Hash::decode(r)?);
        let Some(Leaf::Tab(mut entry)) = self.ledger.get(&key)? else {
            return Err(Error::InvalidValue("unknown tab"));
        };
        let body = &mut entry.body;
        if tag == 37 {
            require(self.sender == body.client, "tab top-up authority")?;
            require(height < body.expiry, "tab funding deadline")?;
            let amount = u128::decode(r)?;
            self.recipient(body.provider, false)?;
            self.debit(amount)?;
            self.payment_funding = Some((WalletKind::TabTopUp, NACRE, amount));
            body.deposit = body
                .deposit
                .checked_add(amount)
                .ok_or(Error::InvalidValue("tab funding overflow"))?;
            return self.write(key, Leaf::Tab(entry), true);
        }
        // A redemption pays only the provider, the sender. The client's
        // remainder is the return of its own deposit fixed by the rule, so
        // only a close checks the client against recipient scope.
        if tag == 39 {
            self.recipients.push(body.client);
        }
        let deadline = body.expiry + TAB_GRACE;
        let total = if tag == 38 {
            require(
                self.sender == body.provider && height < deadline && u64::decode(r)? > 0,
                "tab redeem authority, expiry or sequence",
            )?;
            let total = u128::decode(r)?;
            require(total > 0 && total <= body.deposit, "tab redeem amount")?;
            let core = &bytes[..bytes.len() - r.remaining()];
            let message = SigningMessage::from_core(self.net, SigningPurpose::TabTotal, core)
                .map_err(|_| Error::InvalidValue("tab total core"))?;
            let witness = BoundedBytes::<8192>::decode(r)?;
            let witness = Witness::from_nbe(witness.as_slice())
                .map_err(|_| Error::InvalidValue("tab witness"))?;
            hybrid_key(body.total_key.as_slice())?
                .verify(&message, &witness)
                .map_err(|_| Error::InvalidValue("tab total signature"))?;
            total
        } else {
            require(height >= deadline, "tab close deadline")?;
            0
        };
        self.credit(body.provider, total)?;
        self.credit(body.client, body.deposit - total)?;
        self.remove_stored(key, &entry)
    }
}
