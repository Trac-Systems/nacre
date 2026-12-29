use super::*;
use sha2::{Digest, Sha256};

impl Step<'_> {
    pub(super) fn deferred(
        &mut self,
        tag: u8,
        r: &mut Reader<'_>,
        height: u64,
        id: impl FnOnce(u8) -> Hash,
    ) -> Result<(), Error> {
        match tag {
            9 | 10 | 13 | 16 | 19 => self.open_deferred(tag, r, height, id),
            11 | 12 => self.claim_lock(tag, r, height),
            14 | 15 => self.claim_escrow(tag, r, height),
            17 | 18 => self.claim_stream(tag, r, height),
            20 | 21 => self.claim_schedule(tag, r, height),
            _ => unreachable!("deferred transaction tag"),
        }
    }

    fn open_deferred(
        &mut self,
        tag: u8,
        r: &mut Reader<'_>,
        height: u64,
        id: impl FnOnce(u8) -> Hash,
    ) -> Result<(), Error> {
        let creator = self.sender;
        let principal = Principal::decode(r)?;
        self.recipient(principal.to, false)?;
        let mut total = principal.amount;
        let (key, leaf) = match tag {
            9 | 10 => {
                let kind = if tag == 9 {
                    let unlock = u64::decode(r)?;
                    require(height < unlock, "time lock deadline")?;
                    LockKind::Time {
                        principal,
                        height: unlock,
                    }
                } else {
                    let domain_hash = bool::decode(r)?;
                    let digest = Hash::decode(r)?;
                    let refund = u64::decode(r)?;
                    require(height < refund, "hash lock deadline")?;
                    LockKind::Hash {
                        principal,
                        domain_hash,
                        digest,
                        height: refund,
                    }
                };
                let body = Lock { creator, kind };
                (
                    Key::Lock(id(4)),
                    Leaf::Lock(Box::new(Stored::new(creator, body, 0, self.deposit_rate)?)),
                )
            }
            13 => {
                let arbiter = Hash::decode(r)?;
                let deadline = u64::decode(r)?;
                self.recipient(arbiter, false)?;
                require(height < deadline, "escrow deadline")?;
                let body = Escrow {
                    creator,
                    principal,
                    arbiter,
                    deadline,
                };
                (
                    Key::Escrow(id(5)),
                    Leaf::Escrow(Box::new(Stored::new(creator, body, 0, self.deposit_rate)?)),
                )
            }
            16 => {
                let start = u64::decode(r)?;
                let end = u64::decode(r)?;
                let cliff = u64::decode(r)?;
                require(
                    start <= cliff && cliff <= end && start < end,
                    "stream schedule",
                )?;
                let body = Stream {
                    creator,
                    principal,
                    start,
                    end,
                    cliff,
                    paid: 0,
                };
                (
                    Key::Stream(id(6)),
                    Leaf::Stream(Box::new(Stored::new(creator, body, 0, self.deposit_rate)?)),
                )
            }
            19 => {
                let first = u64::decode(r)?;
                let every = u64::decode(r)?;
                let count = u64::decode(r)?;
                require(
                    every > 0
                        && count
                            .checked_sub(1)
                            .and_then(|n| n.checked_mul(every))
                            .and_then(|last| first.checked_add(last))
                            .is_some(),
                    "payment schedule",
                )?;
                total = total
                    .checked_mul(u128::from(count))
                    .ok_or(Error::InvalidValue("schedule principal overflow"))?;
                let body = Schedule {
                    creator,
                    principal,
                    first,
                    every,
                    count,
                    paid: 0,
                };
                (
                    Key::Schedule(id(18)),
                    Leaf::Schedule(Box::new(Stored::new(creator, body, 0, self.deposit_rate)?)),
                )
            }
            _ => unreachable!("deferred open tag"),
        };
        self.pay(principal.asset, total, None, true, false)?;
        if matches!(tag, 16 | 19) {
            let kind = if tag == 16 {
                WalletKind::StreamOpen
            } else {
                WalletKind::ScheduleOpen
            };
            self.payment_funding = Some((kind, principal.asset, total));
        }
        self.create(key, leaf)
    }

    fn claim_lock(&mut self, tag: u8, r: &mut Reader<'_>, height: u64) -> Result<(), Error> {
        let key = Key::Lock(Hash::decode(r)?);
        let Some(Leaf::Lock(entry)) = self.ledger.get(&key)? else {
            return Err(Error::InvalidValue("unknown lock"));
        };
        let principal = match entry.body.kind {
            LockKind::Time {
                principal,
                height: unlock,
            } => {
                require(tag == 11, "time lock claim")?;
                require(height >= unlock, "time lock not due")?;
                require(
                    Option::<BoundedBytes<64>>::decode(r)?.is_none(),
                    "unexpected preimage",
                )?;
                principal
            }
            LockKind::Hash {
                principal,
                domain_hash,
                digest,
                height: deadline,
            } => {
                if tag == 12 {
                    require(height >= deadline, "hash lock refund deadline")?;
                    Principal {
                        to: entry.body.creator,
                        ..principal
                    }
                } else {
                    require(height < deadline, "hash lock claim deadline")?;
                    let raw = Option::<BoundedBytes<64>>::decode(r)?
                        .ok_or(Error::InvalidValue("missing preimage"))?;
                    let actual: Hash = if domain_hash {
                        h(HashContext::Htlc, raw.as_slice())
                    } else {
                        Sha256::digest(raw.as_slice()).into()
                    };
                    require(actual == digest, "hash lock preimage")?;
                    principal
                }
            }
        };
        self.pay(
            principal.asset,
            principal.amount,
            Some(principal.to),
            false,
            false,
        )?;
        self.remove_stored(key, &entry)
    }

    fn claim_escrow(&mut self, tag: u8, r: &mut Reader<'_>, height: u64) -> Result<(), Error> {
        let key = Key::Escrow(Hash::decode(r)?);
        let Some(Leaf::Escrow(entry)) = self.ledger.get(&key)? else {
            return Err(Error::InvalidValue("unknown escrow"));
        };
        let body = &entry.body;
        let to = if tag == 14 {
            require(
                height < body.deadline && [body.creator, body.arbiter].contains(&self.sender),
                "escrow release",
            )?;
            body.principal.to
        } else {
            // A session refunds only an expired escrow. The payee and arbiter
            // keep their early refund under Master.
            require(
                height >= body.deadline
                    || (!self.session && [body.principal.to, body.arbiter].contains(&self.sender)),
                "escrow refund",
            )?;
            body.creator
        };
        self.pay(
            body.principal.asset,
            body.principal.amount,
            Some(to),
            false,
            false,
        )?;
        self.remove_stored(key, &entry)
    }

    fn claim_stream(&mut self, tag: u8, r: &mut Reader<'_>, height: u64) -> Result<(), Error> {
        let key = Key::Stream(Hash::decode(r)?);
        let Some(Leaf::Stream(mut entry)) = self.ledger.get(&key)? else {
            return Err(Error::InvalidValue("unknown stream"));
        };
        let body = &mut entry.body;
        let total = body.principal.amount;
        let accrued = body.accrued(height);
        if self.distribute(
            body.creator,
            body.principal.to,
            body.principal.asset,
            Accrual {
                total,
                accrued,
                paid: body.paid,
            },
            tag == 18,
        )? {
            self.remove_stored(key, &entry)
        } else {
            body.paid = accrued;
            self.write(key, Leaf::Stream(entry), true)
        }
    }

    fn claim_schedule(&mut self, tag: u8, r: &mut Reader<'_>, height: u64) -> Result<(), Error> {
        let key = Key::Schedule(Hash::decode(r)?);
        let Some(Leaf::Schedule(mut entry)) = self.ledger.get(&key)? else {
            return Err(Error::InvalidValue("unknown schedule"));
        };
        let body = &mut entry.body;
        let total = body.principal.amount * u128::from(body.count);
        let accrued = body.accrued(height);
        if self.distribute(
            body.creator,
            body.principal.to,
            body.principal.asset,
            Accrual {
                total,
                accrued,
                paid: body.paid,
            },
            tag == 21,
        )? {
            self.remove_stored(key, &entry)
        } else {
            body.paid = accrued;
            self.write(key, Leaf::Schedule(entry), true)
        }
    }

    fn distribute(
        &mut self,
        creator: Hash,
        to: Hash,
        asset: Hash,
        value: Accrual,
        cancel: bool,
    ) -> Result<bool, Error> {
        let due = value
            .accrued
            .checked_sub(value.paid)
            .ok_or(Error::InvalidValue("payment accrual"))?;
        if cancel {
            require(self.sender == creator, "payment creator")?;
        } else {
            require(self.sender == to && due > 0, "beneficiary payment due")?;
        }
        if due > 0 {
            self.pay(asset, due, Some(to), false, false)?;
        }
        if cancel && value.total > value.accrued {
            self.pay(
                asset,
                value.total - value.accrued,
                Some(creator),
                false,
                false,
            )?;
        }
        Ok(cancel || value.accrued == value.total)
    }
}

struct Accrual {
    total: u128,
    accrued: u128,
    paid: u128,
}
