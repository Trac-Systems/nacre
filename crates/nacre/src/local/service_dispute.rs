//! Local checks and both escrow outcomes of a tag 53 provider
//! dispute (14 §5), shown to a human before disclosure and signing.
//!
//! Consensus still authenticates both signatures and scores the token.
//! These checks refuse empty or stale evidence and filings outside the
//! window before anything becomes public. The window comes from the shared
//! band and deadline resolver: a recent Release allows filings through
//! R + 16, a stable one through S + 16 after its service anchor S.

use nacre_codec::Hash;
use nacre_crypto::Net;
use nacre_ledger::{
    CHALLENGE_ESCROW, DISPUTE_WINDOW, DisputeView, FREEZE_BLOCKS, Ledger, STAKE_EXIT,
    check_dispute_receipt, dispute_view,
};
use nacre_order::node::{At, Coordinator, Failure, ReadPin, Select, ServiceBand};
use nacre_store::Release;

use crate::status::Objects;

use super::{
    admit::{Hosting, JobBinding},
    branch::read_code,
    codec::Value,
    daemon::Node,
    jobs::Caps,
    manifest::schema::Code,
    objects::Reference,
    registry::Start,
};

pub(super) struct ServiceAnchor {
    pub(super) at: At,
    pub(super) ledger: Ledger,
    pub(super) deadline: u64,
}

pub(super) type History<'a> = &'a dyn Fn(DisputeView) -> Result<ServiceAnchor, Code>;

/// Resolve the signed block ID on the pinned ancestry in its original domain.
pub(super) fn anchor<'a>(
    chain: &'a Coordinator<Objects>,
    within: &ReadPin<'_>,
    id: Hash,
    net: Net,
) -> Result<ReadPin<'a>, Code> {
    let found = chain
        .read_published_block(id)
        .map_err(|error| match error {
            Failure::WrongBranch | Failure::NotFound => Code::StaleReference,
            error => read_code(&error),
        })?;
    let at = found.at();
    if at.height > within.at().height || (at.network, at.fork) != (net.network_id(), net.fork_id())
    {
        return Err(Code::StaleReference);
    }
    chain
        .read_on(within.snapshot(), Select::At(at))
        .map_err(|error| read_code(&error))
}

/// The exact checked release and its band under the anchor's origin rules.
pub(super) fn checked_band(
    anchor: &ReadPin<'_>,
    release: &Release,
) -> Result<Option<(ServiceBand, u64)>, Code> {
    if release.point.height > anchor.at().height {
        return Ok(None);
    }
    if anchor
        .ancestor_release(release.point.height)
        .map_err(|error| read_code(&error))?
        != *release
    {
        return Err(Code::StaleReference);
    }
    match anchor.service_band(release) {
        Ok(band) => Ok(Some(band)),
        Err(Failure::Invalid("release outside every service band")) => Ok(None),
        Err(error) => Err(read_code(&error)),
    }
}

fn quote_deadline(
    view: &DisputeView,
    at: At,
    resolve: impl Fn(&Release) -> Result<Option<(ServiceBand, u64)>, Code>,
) -> Result<u64, Code> {
    if at.block_id != view.anchor
        || (at.network, at.fork) != (view.net.network_id(), view.net.fork_id())
        || view.quote_net != view.net
        || at.height > view.quote_valid_until
    {
        return Err(Code::InvalidArgument);
    }
    let mut deadline = None;
    for release in &view.quote_releases {
        let (_, last) = resolve(release)?.ok_or(Code::InvalidArgument)?;
        if *release == view.release {
            deadline = Some(last);
        }
    }
    deadline.ok_or(Code::InvalidArgument)
}

pub(super) fn resolve_service(
    view: &DisputeView,
    service: &ReadPin<'_>,
) -> Result<ServiceAnchor, Code> {
    let at = service.at();
    Ok(ServiceAnchor {
        at,
        deadline: quote_deadline(view, at, |release| checked_band(service, release))?,
        ledger: service.ledger().ledger().clone(),
    })
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct Outcomes {
    pub(super) provider: Hash,
    pub(super) service: u64,
    /// The last filing height for this Release.
    pub(super) deadline: u64,
    pub(super) stake: Hash,
    pub(super) amount: u128,
    pub(super) reward: u128,
    pub(super) burn: u128,
    pub(super) depositor: Hash,
    pub(super) refund: u128,
    pub(super) frozen_until: u64,
    /// A different current stake whose exit the slash starts.
    pub(super) exit: Option<(Hash, u64)>,
    pub(super) expiry: u64,
}

/// Check the objective local predicates of a filing and compute both outcomes.
pub(super) fn review(
    view: &DisputeView,
    h: u64,
    valid_until: u64,
    current: &Ledger,
    history: History<'_>,
    reporter: Hash,
    reserve: u128,
) -> Result<Outcomes, Code> {
    if view.prompt == 0 || view.output == 0 || view.position as usize >= view.output {
        return Err(Code::InvalidArgument);
    }
    if h <= view.release.point.height {
        return Err(Code::Expired);
    }
    let ServiceAnchor {
        at,
        ledger: past,
        deadline,
    } = history(view.clone())?;
    let service = at.height;
    if service >= h {
        return Err(Code::InvalidArgument);
    }
    if h > deadline {
        return Err(Code::Expired);
    }
    // The signed filing must not be able to land after its window.
    if valid_until > deadline {
        return Err(Code::InvalidArgument);
    }
    let unverified = |_| Code::Unverified;
    let (record, original) = past
        .active_provider(view.owner, service)
        .map_err(unverified)?
        .ok_or(Code::InvalidArgument)?;
    if record.body.epoch != view.epoch || record.body.peer != view.quote_peer {
        return Err(Code::InvalidArgument);
    }
    // The original live, unslashed stake must still exist unchanged.
    let id = record.body.stake;
    let stake = current
        .stake(id)
        .map_err(unverified)?
        .filter(|stake| {
            stake.body.owner == view.owner
                && stake.body.provider
                && stake.body.amount == original.body.amount
        })
        .ok_or(Code::InvalidArgument)?;
    let needed = CHALLENGE_ESCROW
        .checked_add(reserve)
        .ok_or(Code::InsufficientFunds)?;
    if current.spendable(reporter).map_err(unverified)? < needed {
        return Err(Code::InsufficientFunds);
    }
    let now = current
        .provider(view.owner)
        .map_err(unverified)?
        .ok_or(Code::Unverified)?;
    let frozen_until = now
        .body
        .frozen
        .max(h.checked_add(FREEZE_BLOCKS).ok_or(Code::InvalidArgument)?);
    let mut exit = None;
    if h < STAKE_EXIT
        && now.body.stake != id
        && let Some(other) = current.stake(now.body.stake).map_err(unverified)?
        && other.body.release.is_none()
    {
        let release = h
            .checked_add(other.body.delay.max(DISPUTE_WINDOW))
            .ok_or(Code::InvalidArgument)?;
        exit = Some((now.body.stake, release));
    }
    let reward = stake.body.amount / 2;
    Ok(Outcomes {
        provider: view.owner,
        service,
        deadline,
        stake: id,
        amount: stake.body.amount,
        reward,
        burn: stake.body.amount - reward,
        depositor: stake.depositor,
        refund: stake.deposit,
        frozen_until,
        exit,
        expiry: h + DISPUTE_WINDOW + 1,
    })
}

/// serve/check: verify imported evidence privately on this node. The job
/// completes with a Verdict without sending anything to a checker.
pub(super) fn check_evidence(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let pin = node
        .0
        .read_on(intent.branch, Select::At(intent.at))
        .map_err(|error| intent.execution_error(&error))?;
    let reference = Reference::from_value(
        input.get("evidence").ok_or(Code::InvalidArgument)?,
        "DisputeEvidence",
    )?;
    let bytes = super::fees::imported(node.7.publisher(), &intent.principal, &pin, reference)?;
    let fields = bytes.get(2..).ok_or(Code::InvalidArgument)?;
    let view = dispute_view(fields).map_err(|_| Code::InvalidArgument)?;
    let signing = evidence_signing(&view, || {
        let service = anchor(&node.0, &pin, view.anchor, view.net)?;
        resolve_service(&view, &service)
    })?;
    let (valid, detail) = verdict(fields, signing.as_deref())?;
    let raw = super::source::verdict_document(pin.release(), valid, detail)?;
    let mut id = [0; 32];
    getrandom::fill(&mut id).map_err(|_| Code::Unavailable)?;
    let binding = JobBinding {
        id,
        net: Net::new(pin.at().network, pin.at().fork).map_err(|_| Code::Unverified)?,
        grant: None,
        hosting: Hosting::Standalone,
    };
    let caps = Caps {
        requests: 0,
        fee_cap: 0,
        spend_cap: 0,
        expiry: None,
    };
    node.7.queue(
        (binding, "serve/check"),
        &intent.principal,
        &pin,
        caps,
        0,
        None,
    )?;
    node.7.begin(&intent.principal, id)?;
    node.7
        .finish_verdict(&intent.principal, id, &node.0, &raw)?;
    Ok(Value::Object(
        [(
            "job_id".into(),
            Value::String(blake3::Hash::from_bytes(id).to_hex().to_string()),
        )]
        .into(),
    ))
}

fn evidence_signing(
    view: &DisputeView,
    resolve: impl FnOnce() -> Result<ServiceAnchor, Code>,
) -> Result<Option<Vec<u8>>, Code> {
    let service = match resolve() {
        Ok(service) => service,
        Err(Code::StaleReference | Code::InvalidArgument) => return Ok(None),
        Err(code) => return Err(code),
    };
    Ok(service
        .ledger
        .active_provider(view.owner, service.at.height)
        .map_err(|_| Code::Unverified)?
        .filter(|(record, _)| {
            record.body.epoch == view.epoch && record.body.peer == view.quote_peer
        })
        .map(|(record, _)| record.body.signing.as_slice().to_vec()))
}

/// The private verdict for evidence under the provider key at its anchor.
pub(super) fn verdict(fields: &[u8], signing: Option<&[u8]>) -> Result<(bool, &'static str), Code> {
    let Some(signing) = signing else {
        return Ok((
            false,
            "The service anchor or provider epoch is not on this branch.",
        ));
    };
    Ok(
        match check_dispute_receipt(fields, signing).map_err(|_| Code::InvalidArgument)? {
            (true, true) => (
                true,
                "Authentic evidence: the signed receipt matches its request, counts, stops, prices and bill. The disputed token was not replayed.",
            ),
            (true, false) => (
                false,
                "Authentic evidence: the signed receipt contradicts its request, counts, stops, prices or bill.",
            ),
            (false, _) => (
                false,
                "The quote, receipt or preimages are not authentic. A changed preimage never proves fraud.",
            ),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local::service_fixture::{
        Market, Service, ServiceTerms, ed_part, provider_fields, release, stake_action,
    };

    fn market() -> (Market, At, [Release; 2]) {
        let mut market = Market::new();
        let stake = stake_action(nacre_ledger::PROVIDER_BOND, 20);
        let id = market.created(false, &stake, 5998, 8);
        assert_eq!(
            market.apply(5998, false, &stake),
            nacre_ledger::Outcome::Success
        );
        assert_eq!(
            market.apply(5999, false, &provider_fields(51, 3, 7, id)),
            nacre_ledger::Outcome::Success
        );

        let anchor = [0x6a; 32];
        let stable = release(market.net, 3984);
        let recent = release(market.net, 5990);
        let at = At {
            network: market.net.network_id(),
            fork: market.net.fork_id(),
            height: 6000,
            block_id: anchor,
        };
        (market, at, [stable, recent])
    }

    fn evidence(market: &Market, at: At, releases: &[Release], requested: Release) -> Vec<u8> {
        Service::with_quote_releases(
            requested,
            releases,
            market.net,
            market.owner.account,
            0,
            at.block_id,
            [0x7a; 32],
            1,
            &[11],
            1,
            7,
            [1_000_000; 2],
            None,
            ServiceTerms {
                peer: ed_part(3),
                limit: 1,
                valid_until: 6000,
            },
        )
        .dispute(0)
    }
    fn deadline(view: &DisputeView, at: At, stable_allowed: bool) -> Result<u64, Code> {
        quote_deadline(view, at, |release| {
            Ok(match release.point.height {
                3984 if stable_allowed => Some((ServiceBand::Stable, 6016)),
                5990 => Some((ServiceBand::Recent, 6006)),
                _ => None,
            })
        })
    }

    fn resolved(view: &DisputeView, at: At, market: &Market) -> Result<ServiceAnchor, Code> {
        Ok(ServiceAnchor {
            at,
            deadline: deadline(view, at, true)?,
            ledger: market.ledger.clone(),
        })
    }

    #[test]
    fn mixed_quote_filing_deadline_follows_requested_release() {
        let (market, at, releases) = market();
        let [stable, recent] = releases;
        let history = |view: DisputeView| resolved(&view, at, &market);
        for (requested, last) in [(stable, 6016), (recent, 6006)] {
            let fields = evidence(&market, at, &releases, requested);
            let view = dispute_view(&fields).unwrap();
            let file = |height, valid_until| {
                review(
                    &view,
                    height,
                    valid_until,
                    &market.ledger,
                    &history,
                    market.client.account,
                    8_000_000,
                )
                .map(|outcome| outcome.deadline)
            };
            assert_eq!(deadline(&view, at, false), Err(Code::InvalidArgument));
            assert_eq!(file(6000, last), Err(Code::InvalidArgument));
            assert_eq!(file(6001, last), Ok(last));
            assert_eq!(file(last, last), Ok(last));
            assert_eq!(file(last + 1, last), Err(Code::Expired));
            assert_eq!(file(6001, last + 1), Err(Code::InvalidArgument));
        }
    }

    #[test]
    fn stable_evidence_uses_the_epoch_at_the_signed_anchor() {
        let (market, at, releases) = market();
        let fields = evidence(&market, at, &releases, releases[0]);
        let view = dispute_view(&fields).unwrap();
        let key = evidence_signing(&view, || resolved(&view, at, &market)).unwrap();
        assert!(verdict(&fields, key.as_deref()).unwrap().0);

        let other = At {
            block_id: [0; 32],
            ..at
        };
        let key = evidence_signing(&view, || resolved(&view, other, &market)).unwrap();
        assert!(!verdict(&fields, key.as_deref()).unwrap().0);
    }
}
