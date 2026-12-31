use crate::local::Verification as Verify;
use nacre_codec::{Encode, Hash, HashContext, h};
use nacre_ledger::LedgerKey;
use nacre_order::node::{At, ReadPin};
use nacre_scorer::estimate::{Margin, Price, passes};
use serde::{Deserialize, Serialize};

use crate::{
    agent::build::Scope,
    local::{
        branch::{decimal_field, hash, read_code},
        codec::Value,
        daemon::Node,
        objects::Reference,
    },
};

use super::{Code, FilingTerms, Grant, Method, Objective, build, hex, private, storage};

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Margins {
    heldout_min_tokens: u64,
    factor: f64,
    extra_ticks: u64,
    absolute_nats: f64,
    relative: f64,
}

impl Default for Margins {
    fn default() -> Self {
        Self {
            heldout_min_tokens: 100_000,
            factor: 1.25,
            extra_ticks: 0,
            absolute_nats: 0.0005,
            relative: 0.0002,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Measurements {
    version: u8,
    build: Hash,
    review: Hash,
    check: Hash,
    block: Hash,
    height: u64,
    payload: Hash,
    payload_bytes: u64,
    heldout: Hash,
    validation_targets: u64,
    validation_parent: u64,
    validation_child: u64,
    loss_sums: Vec<[u64; 2]>,
    proxy: Option<Proxy>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proxy {
    selection: Hash,
    targets: u64,
    parent: u64,
    child: u64,
}

impl Proxy {
    fn passes(&self, selection: Hash, min_gain: u64) -> bool {
        if self.selection != selection || self.targets == 0 || !self.targets.is_multiple_of(128) {
            return false;
        }
        let mean = |loss: u64| {
            let quotient = loss / self.targets;
            let remainder = u128::from(loss % self.targets) * 2;
            let targets = u128::from(self.targets);
            quotient + u64::from(remainder > targets || remainder == targets && quotient % 2 == 1)
        };
        mean(self.parent)
            .checked_sub(mean(self.child))
            .is_some_and(|gain| gain >= min_gain)
    }
}

/// Private durable association between the checked measurements and the
/// signed filing. It is embedded in the prepared and enrolled records.
#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(in super::super) struct Binding {
    pub(super) method: Method,
    work: Hash,
    build: Hash,
    review: Hash,
    check: Hash,
    block: Hash,
    height: u64,
    measurements: Hash,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    rebase: bool,
    #[serde(default, skip_serializing_if = "FilingTerms::is_ordinary")]
    terms: FilingTerms,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    original_review: Option<Hash>,
}

pub(in super::super) fn verify(
    node: &Node,
    principal: &str,
    grant: &Grant,
    scope: Scope,
    pin: &ReadPin<'_>,
    payload: Reference,
) -> Result<Binding, Code> {
    scope.check_pin(pin)?;
    if scope.job.grant.map(|id| id.0) != Some(grant.work) || grant.principal != principal {
        return Err(Code::PermissionDenied);
    }
    let (receipt, _) =
        node.7
            .build_receipt_for(principal, &node.0, pin, payload, Some(scope.job.id))?;
    if receipt != scope {
        return Err(Code::StaleReference);
    }
    let staged =
        super::bound_staged(node, principal, scope, pin, payload)?.ok_or(Code::PermissionDenied)?;
    let review = &staged.review;
    let training = node.13.root()?;
    let heldout = build::heldout(node, &staged.original, review, pin)?;
    let windows = heldout.windows()?;
    let targets = u64::from(heldout.length)
        .checked_mul(windows)
        .ok_or(Code::LimitExceeded)?;
    let name = format!(
        "teacher-gate-{}-{}.json",
        hex(grant.work),
        hex(scope.job.id)
    );
    // Two u64 decimal integers plus framing per window, and fixed metadata.
    let bound = windows
        .checked_mul(48)
        .and_then(|bytes| bytes.checked_add(4096))
        .ok_or(Code::LimitExceeded)?;
    let raw = private::read(training, &name, bound).map_err(storage)?;
    let measured: Measurements =
        serde_json::from_slice(&raw).map_err(|_| Verify::MeasurementSchema.refuse())?;
    if measured.version != 1
        || measured.build != scope.job.id
        || Some(measured.review) != scope.teacher_review
        || (measured.block, measured.height) != (scope.at.block_id, scope.at.height)
        || (measured.payload, measured.payload_bytes) != (payload.id(), payload.bytes())
        || measured.heldout != review.heldout
        || measured.validation_targets == 0
        || measured.validation_parent < measured.validation_child
        || measured.loss_sums.len() as u64 != windows
        || review.margins.heldout_min_tokens == 0
        || targets < review.margins.heldout_min_tokens
    {
        return Err(Verify::MeasurementBinding.refuse());
    }
    let (checked, verdict) =
        node.7
            .checked_teacher_verdict(&node.0, scope, payload, measured.check)?;
    let terms = review.objective.terms(pin.release().point.model);
    check_safety(pin, &verdict, review.objective)?;
    if let Objective::Bounty { id, proxy } = review.objective {
        let min_gain = check_tag(pin, &verdict, id)?;
        if !measured
            .proxy
            .as_ref()
            .is_some_and(|panel| panel.passes(proxy, min_gain))
        {
            return Err(Verify::ProxyGain.refuse());
        }
    } else if measured.proxy.is_some() {
        return Err(Verify::UnexpectedProxy.refuse());
    }
    if terms.repair_only {
        let size = verdict.get("size").ok_or(Code::MissingData)?;
        let parent_cells = wide(size, "parent_cells")?;
        let child_cells = wide(size, "child_cells")?;
        if parent_cells
            != pin
                .manifest()
                .map_err(|error| read_code(&error))?
                .stats()
                .parameters
            || child_cells > parent_cells
            || !nonnegative_drop(&measured.loss_sums)
        {
            return Err(Verify::RepairQuality.refuse());
        }
    } else {
        let parameters = pin.parameters();
        let price = Price {
            floor: parameters
                .value(6, "Floor")
                .ok_or_else(|| Verify::Floor.refuse())?,
            z_score: parameters
                .value(6, "ZScore")
                .ok_or_else(|| Verify::ZScore.refuse())?,
            credit: checked.credit,
            charge: checked.charge,
            shrinks: checked.shrinks,
        };
        let margins = Margin {
            factor: review.margins.factor,
            extra_ticks: review.margins.extra_ticks,
            absolute_nats: review.margins.absolute_nats,
            relative: review.margins.relative,
        };
        if measured.validation_parent == measured.validation_child
            || !passes(&measured.loss_sums, targets, &margins, &price)
        {
            return Err(Verify::Quality.refuse());
        }
    }
    Ok(Binding {
        method: review.method,
        work: grant.work,
        build: scope.job.id,
        review: measured.review,
        check: measured.check,
        block: measured.block,
        height: measured.height,
        measurements: *blake3::hash(&raw).as_bytes(),
        rebase: staged.rebase(),
        terms,
        original_review: staged.original_review(),
    })
}

fn nonnegative_drop(pairs: &[[u64; 2]]) -> bool {
    let (before, after) = pairs
        .iter()
        .fold((0u128, 0u128), |(before, after), [parent, child]| {
            (before + u128::from(*parent), after + u128::from(*child))
        });
    before >= after
}

fn wide(value: &Value, field: &str) -> Result<u128, Code> {
    value
        .get(field)
        .and_then(Value::as_str)
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| Verify::VerdictNumber.refuse())
}

fn check_safety(pin: &ReadPin<'_>, verdict: &Value, objective: Objective) -> Result<(), Code> {
    let ledger = pin.ledger().ledger();
    let behavior = ledger.behavior().map_err(|_| Verify::Behavior.refuse())?;
    let repair = if let Objective::Repair { open_since } = objective {
        if behavior.open_since != Some(open_since) || ledger.safety_terms().is_none() {
            return Err(Code::StaleReference);
        }
        true
    } else {
        false
    };
    let Some(safety) = verdict.get("safety") else {
        // Legacy improvement verdicts predate the optional coverage fields.
        // They are usable while there are no permanent tests to clear.
        return if behavior.count == 0
            && (matches!(objective, Objective::Improvement) || ledger.safety_terms().is_none())
        {
            Ok(())
        } else {
            Err(Code::MissingData)
        };
    };
    let covered = decimal_field(safety, "covered")?;
    let tests = decimal_field(safety, "tests")?;
    let open_since = behavior
        .open_since
        .map_or(Value::Null, |height| Value::String(height.to_string()));
    let child = hash(safety, "child")?;
    let profile = pin
        .manifest()
        .map_err(|error| read_code(&error))?
        .config()
        .profile;
    let scorer = nacre_rules::genesis_scorer(profile)
        .map_err(|_| Verify::Scorer.refuse())?
        .hash();
    let tokenizer = nacre_rules::TokenizerBundle::pinned()
        .map_err(|_| Verify::Tokenizer.refuse())?
        .hash();
    let key = LedgerKey::coverage(child, tokenizer, scorer);
    if tests != behavior.count
        || covered
            != ledger
                .covered(&key)
                .map_err(|_| Verify::Coverage.refuse())?
        || tests
            .checked_sub(covered)
            .is_none_or(|tail| tail > nacre_order::node::coverage::COVERAGE_PAGE)
        || safety.get("open_since") != Some(&open_since)
        || safety.get("permanent_pass") != Some(&Value::Bool(true))
        || safety.get("guards_pass") != Some(&Value::Bool(true))
        || repair && child == pin.release().point.model
    {
        return Err(Verify::Safety.refuse());
    }
    Ok(())
}

fn check_tag(pin: &ReadPin<'_>, verdict: &Value, id: Hash) -> Result<u64, Code> {
    let check = verdict.get("bounty").ok_or(Code::MissingData)?;
    let leaf = pin
        .ledger()
        .ledger()
        .get(&LedgerKey::Bounty(id))
        .map_err(|_| Verify::Bounty.refuse())?
        .ok_or(Code::StaleReference)?;
    let digest = h(HashContext::StateValue, &leaf.encode_to_vec());
    let nacre_ledger::LedgerLeaf::Bounty(record) = leaf else {
        return Err(Verify::BountyType.refuse());
    };
    let trial = pin
        .next_registration()
        .map_err(|error| read_code(&error))?
        .trial;
    let landing = trial.heights.b;
    let history = pin
        .bounty_history(id, &mut super::super::enrollment::history_scan_bytes()?)
        .map_err(|error| read_code(&error))?;
    let earliest = history
        .opened
        .height
        .checked_add(history.trial_blocks)
        .ok_or_else(|| Verify::BountyHeight.refuse())?;
    if hash(check, "id")? != id
        || hash(check, "record")? != digest
        || decimal_field(check, "landing")? != landing
        || check.get("compatible") != Some(&Value::Bool(true))
        || check.get("eligible") != Some(&Value::Bool(true))
        || !record.accepts_tag(landing)
        || landing < earliest
        || wide(check, "work")? > record.terms.test_cost_units
    {
        return Err(Code::StaleReference);
    }
    Ok(record.terms.min_gain)
}

impl Binding {
    pub(in super::super) fn build_id(&self) -> Hash {
        self.build
    }

    pub(in super::super) fn at(&self, domain: At) -> At {
        At {
            height: self.height,
            block_id: self.block,
            ..domain
        }
    }

    pub(in super::super) fn authority(&self, grant: &Grant) -> bool {
        self.work == grant.work
            && grant.allows_teacher(self.method)
            && (!self.rebase || grant.rebase)
            && (!self.terms.repair_only || grant.objectives.repair)
            && (self.terms.bounty.is_none() || grant.objectives.bounties)
    }

    pub(in super::super) fn rebase(&self) -> bool {
        self.rebase
    }

    pub(in super::super) fn terms(&self) -> FilingTerms {
        self.terms
    }

    pub(in super::super) fn training_review(&self) -> Hash {
        self.original_review.unwrap_or(self.review)
    }

    /// Once the same bytes are signed, an in-window retry can keep its
    /// original checked anchor while funds and current source rights hold.
    pub(in super::super) fn filing(
        &self,
        node: &Node,
        grant: &Grant,
        head: &ReadPin<'_>,
        payload: Reference,
    ) -> Result<(), Code> {
        if !self.authority(grant) {
            return Err(Code::PermissionDenied);
        }
        if self.at(head.at()) != head.at() {
            return Err(Code::StaleReference);
        }
        let (scope, _) =
            node.7
                .build_receipt_for(&grant.principal, &node.0, head, payload, Some(self.build))?;
        if verify(node, &grant.principal, grant, scope, head, payload)? != *self {
            return Err(Code::StaleReference);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repair_quality_uses_unrounded_paired_loss() {
        assert!(nonnegative_drop(&[[100, 101], [100, 99]]));
        assert!(!nonnegative_drop(&[[100, 101], [100, 100]]));
        assert!(nonnegative_drop(&[[u64::MAX, u64::MAX]; 2]));
    }

    #[test]
    fn bounty_proxy_matches_selection_and_rounds_each_endpoint_to_even() {
        let panel = Proxy {
            selection: [4; 32],
            targets: 128,
            parent: 3 * 128 + 64,
            child: 2 * 128 + 64,
        };
        assert!(panel.passes([4; 32], 2));
        assert!(!panel.passes([4; 32], 3));
        assert!(!panel.passes([5; 32], 2));
        assert!(
            !Proxy {
                targets: 127,
                ..panel
            }
            .passes([4; 32], 1)
        );
    }
}
