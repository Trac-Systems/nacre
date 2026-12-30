//! Historical filing eligibility for preserving layout changes and upgrades.
use super::{capacity::maxima::Source, *};
use nacre_crypto::{KemPublicKey, SigningPurpose};
use nacre_ledger::{AccountSigningContext, AuthorityContent, LedgerKey, LedgerLeaf, Signer, Stake};
use nacre_model::Profile;
use nacre_rules::capacity::PanelPrice;

type KemScope = (u32, u32, Hash, u64);

#[derive(Default)]
pub(super) struct KemAnnouncements(BTreeMap<KemScope, BTreeSet<Vec<u8>>>);

struct KemAnnouncement<'a> {
    core: &'a [u8],
    authority: &'a [u8],
    net: Net,
    account: Hash,
    epoch: u64,
    key: [u8; 1216],
    valid_until: u64,
}

impl<'a> KemAnnouncement<'a> {
    fn read(raw: &'a [u8]) -> Result<Self> {
        let mut r = Reader::new(raw);
        let core = r.take(1274)?;
        let authority = r.remaining_bytes();
        let mut r = Reader::new(core);
        crate::require_version(&mut r, 1)?;
        let network = u32::decode(&mut r)?;
        let fork = u32::decode(&mut r)?;
        let net =
            Net::new(network, fork).map_err(|_| Failure::Invalid("KEM announcement domain"))?;
        Ok(Self {
            core,
            authority,
            net,
            account: Hash::decode(&mut r)?,
            epoch: u64::decode(&mut r)?,
            key: <[u8; 1216]>::decode(&mut r)?,
            valid_until: u64::decode(&mut r)?,
        })
    }

    /// Verify the announcement at the tip. Return its key and whether a
    /// session renewal signed it rather than Master.
    fn verify<D>(&self, tip: &Snapshot<D>) -> Result<(KemPublicKey, bool)> {
        let ledger = tip.ledger.ledger();
        require(
            self.net.network_id() == tip.release.network.id()
                && self.net.fork_id() == tip.release.fork
                && ledger
                    .account(self.account)?
                    .is_some_and(|owner| owner.auth.is_some() && owner.auth_epoch == self.epoch),
            "KEM account epoch",
        )?;
        let key =
            KemPublicKey::from_bytes(&self.key).map_err(|_| Failure::Invalid("KEM public key"))?;
        let policy = tip.rules.terms.authority_policy();
        let authority = AuthorityContent::from_nbe(self.authority, policy.caps)?;
        let purpose = SigningPurpose::KemAnnounce;
        let context = AccountSigningContext::from_core(
            self.net,
            purpose,
            purpose.signer_role(),
            self.account,
            self.core,
        )?;
        // A founding-profile session holding the renewal permission may
        // renew; the caller requires the same key under Master first.
        let renewal = matches!(authority.signer, Signer::Session { .. });
        if renewal {
            context.verify_session_renewal(ledger, &authority, tip.ledger.height(), policy)?;
        } else {
            context.verify_master_authority(ledger, &authority, policy.caps)?;
        }
        Ok((key, renewal))
    }
}

impl KemAnnouncements {
    pub fn accept<D>(&mut self, raw: &[u8], tip: &Snapshot<D>) -> Result<()> {
        let item = KemAnnouncement::read(raw)?;
        require(
            tip.ledger.height() <= item.valid_until,
            "expired KEM announcement",
        )?;
        let (_, renewal) = item.verify(tip)?;
        let scope = (
            item.net.network_id(),
            item.net.fork_id(),
            item.account,
            item.epoch,
        );
        // A renewal only extends a binding already made under Master in
        // this epoch: identical key bytes, never a new key.
        if renewal
            && !self.0.get(&scope).is_some_and(|held| {
                held.iter().any(|raw| {
                    KemAnnouncement::read(raw).is_ok_and(|prior| {
                        prior.key == item.key && matches!(prior.verify(tip), Ok((_, false)))
                    })
                })
            })
        {
            return Err(Failure::Invalid("KEM renewal without a Master binding"));
        }
        self.0.entry(scope).or_default().insert(raw.to_vec());
        Ok(())
    }

    pub fn key_at<D>(&self, tip: &Snapshot<D>, account: Hash) -> Result<Option<KemPublicKey>> {
        let Some(owner) = tip.ledger.ledger().account(account)? else {
            return Ok(None);
        };
        let scope = (
            tip.release.network.id(),
            tip.release.fork,
            account,
            owner.auth_epoch,
        );
        let Some(announcements) = self.0.get(&scope) else {
            return Ok(None);
        };
        let mut selected = None;
        let mut until = 0;
        let mut renewals = Vec::new();
        for raw in announcements {
            let item = KemAnnouncement::read(raw)?;
            let Ok((key, renewal)) = item.verify(tip) else {
                continue;
            };
            if renewal {
                renewals.push((key, item.valid_until));
                continue;
            }
            if selected.as_ref().is_some_and(|prior| prior != &key) {
                return Ok(None);
            }
            selected = Some(key);
            until = until.max(item.valid_until);
        }
        // A session renewal extends only the key verified under Master in
        // this epoch. Without one, or for another key, it adds nothing.
        if let Some(key) = &selected {
            for (renewed, valid_until) in renewals {
                if &renewed == key {
                    until = until.max(valid_until);
                }
            }
        }
        Ok(selected.filter(|_| tip.ledger.height() <= until))
    }
}

struct ProofBounds {
    retain: u64,
    transactions: u64,
    large_tx: u128,
    ledger_proof: u128,
    filing_units: u128,
}

impl ProofBounds {
    fn new(rules: &Rules) -> Self {
        Self {
            retain: rules.order.get("Retain"),
            transactions: rules.order.get("BlockTx"),
            large_tx: rules.order.value(8, "LargeTxBytes"),
            ledger_proof: rules.order.value(8, "LedgerProofBytes"),
            filing_units: rules
                .order
                .value(8, "TxUnits")
                .min(rules.order.value(7, "FeeLimit")),
        }
    }

    fn allows_filing(&self) -> bool {
        self.retain >= 16
            && self.transactions >= 1
            && self.large_tx >= 196_608
            && self.ledger_proof >= 2_097_152
    }
}

pub(super) struct Point {
    pub profile: Profile,
    work: u128,
    /// p(S) and A(S) of the anchor layout.
    price: PanelPrice,
    budget: u128,
    stakes: BTreeMap<Hash, Stake>,
    proof: ProofBounds,
    /// Largest release job of this profile installed on the branch through
    /// this height. It bounds every stable choice at a protected anchor.
    history_work: Source,
    /// Whether this anchor also protects stable releases.
    stable: bool,
}

impl Point {
    pub(super) fn capacity_bytes(&self) -> u128 {
        size_of::<Self>() as u128
            + self.stakes.len() as u128 * (size_of::<(Hash, Stake)>() + 24) as u128
    }

    pub fn new(
        profile: Profile,
        installed: Source,
        price: PanelPrice,
        budget: u128,
        rules: &Rules,
        ledger: &SettledLedger,
    ) -> Result<Self> {
        Ok(Self {
            profile,
            work: installed.value,
            price,
            budget,
            stakes: ledger.ledger().eligible_service_stakes(ledger.height())?,
            proof: ProofBounds::new(rules),
            history_work: installed,
            stable: false,
        })
    }

    pub(super) fn budget_price(
        &self,
        height: u64,
        newest_first: &[u128],
        protected: bool,
    ) -> Result<u128> {
        if protected {
            Ok(self.history_work.value)
        } else {
            price(height, newest_first)
        }
    }

    /// Carry the branch maximum from the parent anchor and record whether
    /// this anchor's origin profile protects stable service.
    pub fn on_branch(mut self, parent: Option<&Self>, stable: bool) -> Self {
        if let Some(parent) = parent.filter(|parent| {
            parent.profile == self.profile && parent.history_work.value >= self.history_work.value
        }) {
            self.history_work = parent.history_work;
        }
        self.stable = stable;
        self
    }
}

const PRICE_HEIGHTS: usize = 16;

/// 06 service(P) uses every checked height, even with no eligible stake.
/// The separate 10 protection check below still uses historical stakes.
pub(super) fn price(height: u64, newest_first: &[u128]) -> Result<u128> {
    let count = height.min(PRICE_HEIGHTS as u64 - 1) as usize + 1;
    let prices = newest_first.get(..count).ok_or(Failure::Pending)?;
    Ok(nacre_rules::capacity::historical_service(height, prices)?)
}

pub(super) fn append(child: u128, newest_first: &[u128]) -> Vec<u128> {
    std::iter::once(child)
        .chain(newest_first.iter().copied())
        .take(PRICE_HEIGHTS)
        .collect()
}

/// The history is newest first, from the checked parent through at most
/// sixteen service anchors. Recent rights reach releases inside the window.
/// A protected anchor also covers every stable choice, bounded by the
/// largest job installed on the branch through that anchor, without a scan
/// over the age of a fallback. Only stake ownership and principal survive
/// into the preflight ledger check. Rotation, exit and tab closure do not
/// rewrite S.
pub(super) fn check(
    history: &[Arc<Point>],
    snapshot: &Ledger,
    service: u128,
    effective: Exponents,
    rules: &Rules,
) -> Result<()> {
    if let Some(protected) = protected_at(history, snapshot)? {
        protected.check(service, effective, rules)?;
    }
    Ok(())
}

pub(super) fn protected_at(history: &[Arc<Point>], snapshot: &Ledger) -> Result<Option<Protected>> {
    protected_work(history, |id| {
        Ok(match snapshot.get(&LedgerKey::Stake(*id))? {
            Some(LedgerLeaf::Stake(stake)) => Some(stake.body),
            _ => None,
        })
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Protected {
    work: u128,
    pub filing_units: u128,
}

impl Protected {
    pub fn check(self, service: u128, effective: Exponents, rules: &Rules) -> Result<()> {
        require(self.work <= service, "historical service work")?;
        let proof = ProofBounds::new(rules);
        let limits = rules.order.capacity().wire_limits(effective, []);
        require(
            proof.allows_filing() && limits.body >= proof.large_tx + 7,
            "historical service proof bounds",
        )
    }
}

fn protected_work(
    history: &[Arc<Point>],
    mut stake_at_preflight: impl FnMut(&Hash) -> Result<Option<Stake>>,
) -> Result<Option<Protected>> {
    let mut protected: Option<Protected> = None;
    for (index, anchor) in history.iter().enumerate() {
        let mut eligible = false;
        for (id, original) in &anchor.stakes {
            if stake_at_preflight(id)?.is_some_and(|stake| {
                stake.owner == original.owner && stake.amount == original.amount
            }) {
                eligible = true;
                break;
            }
        }
        if !eligible {
            continue;
        }
        // 2 p(S) + 4 A(S) + 1073741824 beside the protected job.
        let reserve = anchor.price.forward_regular()?;
        let stable = anchor
            .stable
            .then_some((anchor.profile, anchor.history_work.value));
        let recent = history[index..]
            .iter()
            .map(|release| (release.profile, release.work));
        for (profile, work) in recent.chain(stable) {
            if profile == anchor.profile
                && reserve
                    .checked_add(work)
                    .is_some_and(|cost| cost <= anchor.budget)
            {
                require(
                    anchor.proof.allows_filing(),
                    "historical service origin proof bounds",
                )?;
                let envelope = protected.get_or_insert(Protected {
                    work: 0,
                    filing_units: 0,
                });
                envelope.work = envelope.work.max(work);
                envelope.filing_units = envelope.filing_units.max(anchor.proof.filing_units);
            }
        }
    }
    Ok(protected)
}

pub(super) fn preserving(declaration: &nacre_edit::Declaration) -> bool {
    use nacre_edit::Change::*;
    declaration.changes.iter().any(|change| {
        matches!(
            change,
            Allocate { .. } | Widen { .. } | AddLayer | Grow { .. }
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use nacre_codec::VarU64;

    fn stakes(reader: &mut Reader<'_>) -> BTreeMap<Hash, Stake> {
        let count = VarU64::decode(reader).unwrap().0;
        (0..count)
            .map(|_| {
                assert_eq!(u8::decode(reader).unwrap(), 8);
                let id = Hash::decode(reader).unwrap();
                let size = VarU64::decode(reader).unwrap().0;
                let raw = reader.take(size as usize).unwrap();
                let LedgerLeaf::Stake(stake) =
                    LedgerLeaf::decode_exact_for(&LedgerKey::Stake(id), raw).unwrap()
                else {
                    panic!("expected stake");
                };
                (id, stake.body)
            })
            .collect()
    }

    #[test]
    fn python_historical_service_uses_original_stake_at_preflight() {
        let mut oracle = parity_section(3);
        let work = u128::decode(&mut oracle).unwrap();
        let original = Hash::decode(&mut oracle).unwrap();
        let height = u64::decode(&mut oracle).unwrap();
        assert_eq!(VarU64::decode(&mut oracle).unwrap().0, height + 1);
        let config = nacre_model::Config::nacre_tiny();
        assert_eq!(config.service_work().unwrap(), work);
        let rules = Rules::new(&nacre_rules::ParameterTable::private_tiny()).unwrap();
        let mut history: Vec<_> = (0..=height)
            .map(|height| {
                Arc::new(Point {
                    profile: Profile::NacreTiny,
                    work,
                    price: PanelPrice::plain(config.worst_panel_work().unwrap()),
                    budget: rules.order.capacity().score_unit,
                    stakes: stakes(&mut oracle),
                    proof: ProofBounds::new(&rules),
                    history_work: Source {
                        height,
                        model: [0; 32],
                        value: work,
                    },
                    stable: false,
                })
            })
            .collect();
        let live = stakes(&mut oracle);
        let retired = stakes(&mut oracle);
        assert_eq!(oracle.remaining(), 0);
        assert!(live[&original].release.is_some());
        assert_eq!(
            protected_work(&history, |id| Ok(live.get(id).cloned())).unwrap(),
            Some(Protected {
                work,
                filing_units: rules.order.value(8, "TxUnits")
            })
        );
        assert_eq!(
            protected_work(&history, |id| Ok(retired.get(id).cloned())).unwrap(),
            None
        );

        let anchor = history
            .iter_mut()
            .find(|anchor| anchor.stakes.contains_key(&original))
            .unwrap();
        Arc::get_mut(anchor).unwrap().proof.retain = 15;
        assert!(matches!(
            protected_work(&history, |id| Ok(live.get(id).cloned())),
            Err(Failure::Invalid("historical service origin proof bounds"))
        ));
        assert_eq!(
            protected_work(&history, |id| Ok(retired.get(id).cloned())).unwrap(),
            None
        );
    }

    #[test]
    fn stable_anchor_covers_the_branch_maximum() {
        let config = nacre_model::Config::nacre_tiny();
        let rules = Rules::new(&nacre_rules::ParameterTable::private_tiny()).unwrap();
        let work = config.service_work().unwrap();
        let panel = config.worst_panel_work().unwrap();
        let owner = [5; 32];
        let stake = Stake {
            owner,
            provider: true,
            amount: 1_000,
            delay: 16,
            release: None,
        };
        let point = |height, model, work, budget, stable| Point {
            profile: Profile::NacreTiny,
            work,
            price: PanelPrice::plain(panel),
            budget,
            stakes: BTreeMap::from([([6; 32], stake.clone())]),
            proof: ProofBounds::new(&rules),
            history_work: Source {
                height,
                model,
                value: work,
            },
            stable,
        };
        let reserve = 2 * panel + nacre_rules::capacity::POSITION_COST;
        let budget = reserve + 4 * work;
        // An old release with a larger job is no longer recent, yet a
        // protected anchor keeps it through the branch maximum.
        let old = point(3984, [1; 32], 3 * work, budget, false);
        let anchor = point(6000, [2; 32], work, budget, true).on_branch(Some(&old), true);
        assert_eq!(anchor.history_work, old.history_work);
        // The larger release has left the rolling window by the next prefix.
        let recent = [work; 16];
        let historical = anchor.budget_price(6000, &recent, true).unwrap();
        let child_job = 2 * work;
        let capacity =
            nacre_rules::capacity::forward_reserve(panel, historical, child_job).unwrap();
        assert_eq!(historical, 3 * work);
        assert!(capacity <= budget);
        assert_eq!(anchor.budget_price(6000, &recent, false).unwrap(), work);
        let live = |_: &Hash| Ok(Some(stake.clone()));
        let history = [Arc::new(anchor)];
        assert_eq!(
            protected_work(&history, live).unwrap().map(|p| p.work),
            Some(3 * work)
        );
        // Earlier networks protect recent releases only.
        let legacy = point(6000, [2; 32], work, budget, false).on_branch(Some(&old), false);
        let history = [Arc::new(legacy)];
        assert_eq!(
            protected_work(&history, live).unwrap().map(|p| p.work),
            Some(work)
        );
        // A different profile restarts the maximum.
        let tiny = point(6000, [2; 32], work, budget, true);
        let other = Point {
            profile: Profile::Nacre,
            ..point(3984, [1; 32], 5 * work, budget, false)
        };
        assert_eq!(tiny.on_branch(Some(&other), true).history_work.value, work);
        // A stable maximum that no longer fits the anchor's budget is not
        // protected, while the anchor's own release still is.
        let tight =
            point(6000, [2; 32], work, reserve + 2 * work, true).on_branch(Some(&old), true);
        let history = [Arc::new(tight)];
        assert_eq!(
            protected_work(&history, live).unwrap().map(|p| p.work),
            Some(work)
        );
    }
}
