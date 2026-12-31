//! Bounties on the checked branch.

mod held;

use nacre_codec::{Encode, HashContext, List, h};
use nacre_crypto::Net;
use nacre_ledger::{BountySequence, BountyTest, LedgerKey};
use nacre_order::node::Select;

use super::{
    codec::{OperationCodec, Value},
    daemon::Node,
    jobs::Caps,
    manifest::schema::Code,
    objects::Reference,
    registry::Start,
    wallet_accounting::entry,
    wallet_reads::hash,
};

pub(super) const TOKENIZE: &str = "bounty/tokenize";
pub(super) const TEST_KIND: &str = "BountyTest";
const MAX_TEST_IDS: usize = 4096;
const SCORED_TOKENS: u32 = 128;

pub(super) fn tokenize(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let text = input
        .get("text")
        .and_then(Value::as_str)
        .ok_or(Code::InvalidArgument)?;
    let ids = node.15.encode_text(text)?;
    if ids.len() > MAX_TEST_IDS {
        return Err(Code::TooLarge);
    }
    let (job, artifact) = if input.get("store") == Some(&Value::Bool(true)) {
        let (job, artifact) = store_test(node, intent, &ids)?;
        (Value::String(hex(job)), artifact.into_value())
    } else {
        (Value::Null, Value::Null)
    };
    Ok(Value::Object(
        [
            (
                "ids".into(),
                Value::Array(
                    ids.into_iter()
                        .map(|id| Value::Integer(i64::from(id)))
                        .collect(),
                ),
            ),
            ("job_id".into(), job),
            ("artifact".into(), artifact),
        ]
        .into(),
    ))
}

fn store_test(
    node: &mut Node,
    intent: &super::head::ReadIntent,
    ids: &[u32],
) -> Result<(Hash, Reference), Code> {
    let first = (ids.len() as u32)
        .checked_sub(SCORED_TOKENS)
        .filter(|&first| first > 0)
        .ok_or(Code::InvalidArgument)?;
    let ids = List::new(ids.to_vec()).map_err(|_| Code::TooLarge)?;
    let sequence = BountySequence { ids, first };
    let test = BountyTest(List::new(vec![sequence]).map_err(|_| Code::Internal)?);
    if !test.valid_lengths() {
        return Err(Code::InvalidArgument);
    }
    let raw = test.encode_to_vec();
    let digest = h(HashContext::BountyTest, &raw);
    let reference = Reference::declared(TEST_KIND, raw.len() as u64, digest)?;
    let pin = node
        .0
        .read_on(intent.branch, Select::At(intent.at))
        .map_err(|error| intent.execution_error(&error))?;
    let mut id = [0; 32];
    getrandom::fill(&mut id).map_err(|_| Code::Unavailable)?;
    let binding = JobBinding {
        id,
        net: Net::new(intent.at.network, intent.at.fork).map_err(|_| Code::Unverified)?,
        grant: None,
        hosting: Hosting::Standalone,
    };
    let caps = Caps {
        requests: 0,
        fee_cap: 0,
        spend_cap: 0,
        expiry: None,
    };
    let principal = &intent.principal;
    node.7
        .start((binding, TOKENIZE), principal, &pin, caps, raw.len() as u64)?;
    if let Err(code) = node
        .7
        .finish_publication(principal, id, &node.0, (TEST_KIND, raw), None)
        && !node.7.fail_publication(principal, id, code, Ok(None))?
    {
        return Err(code);
    }
    Ok((id, reference))
}

pub(super) fn list(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    node.1
        .page_admitted(
            &intent.principal,
            &OperationCodec::new("bounty/list")?,
            &input,
            &node.0,
            (intent.branch, intent.at),
            |pin, offset, count| {
                let ledger = pin.ledger().ledger();
                let offset = usize::try_from(offset).map_err(|_| Code::StaleCursor)?;
                ledger
                    .bounty_ids()
                    .skip(offset)
                    .take(count)
                    .map(|id| {
                        let bounty = ledger
                            .bounty(id)
                            .map_err(|_| Code::Unverified)?
                            .ok_or(Code::Unverified)?;
                        Ok(entry(
                            pin.at(),
                            id,
                            if bounty.revealed {
                                "bounty-revealed"
                            } else {
                                "bounty"
                            },
                            bounty.creator,
                            [0; 32],
                            bounty.terms.amount,
                            Some(bounty.terms.reveal_by),
                        ))
                    })
                    .collect()
            },
        )
        .map(|page| page.into_value())
}

pub(super) fn show(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let pin = node
        .0
        .read_on(intent.branch, Select::At(intent.at))
        .map_err(|error| intent.execution_error(&error))?;
    let leaf = pin
        .ledger()
        .ledger()
        .get(&LedgerKey::Bounty(hash(&input, "id")?))
        .map_err(|_| Code::Unverified)?
        .ok_or(Code::NotFound)?;
    let bytes = leaf.encode_to_vec();
    let reference = Reference::declared(
        "BountyRecord",
        bytes.len() as u64,
        h(HashContext::StateValue, &bytes),
    )?;
    node.7
        .publisher_mut()
        .retain_published(&intent.principal, &pin, reference, &mut bytes.as_slice())
        .map(Reference::into_value)
}

use nacre_codec::{Decode, Hash};
use nacre_ledger::{
    AuthorityPolicy, BountyRecord, BountyTerms, Ledger, Outcome, Signer, UnsignedTx,
};
use nacre_order::node::{At, ReadPin};

use super::{
    admit::{
        Authorized, Check, Hosting, Identity, JobBinding, SessionMode,
        budget::{Ceiling, Cost, MeteredEffect, Opening},
    },
    branch::read_code,
    fees::quote_error,
    head::Intent,
    human_tx::{Submission, check_queue_room, enqueue, hex, training_policy::TrainingPolicy, wire},
    journal::{Budget, Debit, GrantId},
    spend::Session,
    units::BaseAmount,
};

#[derive(PartialEq, Eq)]
pub(super) struct Filing {
    at: At,
    id: Hash,
    pub(super) bytes: Vec<u8>,
    grant: GrantId,
    /// The host's metered bounty grant for a caller's sender proof.
    /// A filing the node signs with its approved session key has none: it
    /// spends under the wallet session approval like any session payment.
    ceiling: Option<Ceiling>,
    debit: Debit,
}

impl Filing {
    pub(super) fn meter(
        &self,
        check: &Check<'_, (), Intent>,
        hosting: Hosting,
    ) -> Result<Option<MeteredEffect>, Code> {
        let Some(ceiling) = &self.ceiling else {
            return Ok(None);
        };
        if hosting != Hosting::Standalone {
            return Err(Code::PermissionDenied);
        }
        Ok(Some(MeteredEffect {
            job: JobBinding {
                id: self.id,
                net: check.net,
                grant: Some(self.grant),
                hosting,
            },
            domain: self.at,
            intent: self.id,
            live: ceiling.clone(),
            upper: Cost::default(),
            opening: Opening::None,
        }))
    }

    pub(super) fn liability(&self) -> Cost {
        Cost::default().with_budget(&Budget {
            requests: 0,
            amounts: self.debit.clone(),
        })
    }
}

pub(super) fn authorize(
    node: &Node,
    check: &Check<'_, (), Intent>,
    mode: SessionMode,
) -> Result<Authorized<Intent, Session>, Code> {
    let Some(tag @ 22..=24) = check.action_tag else {
        return Err(Code::HumanActionRequired);
    };
    if !matches!(
        check.operation,
        "bounty/open" | "bounty/reveal" | "bounty/settle"
    ) {
        return Err(Code::HumanActionRequired);
    }
    let Identity::Scoped { invoking, .. } = check.identity else {
        return Err(Code::PermissionDenied);
    };
    if node.0.conflict().is_some() {
        return Err(Code::Unverified);
    }
    node.check_writable()?;
    let pin = node
        .0
        .read(Select::Head)
        .map_err(|error| read_code(&error))?;
    let fields = Submission::read(check.input)?;
    if fields.at != pin.at() {
        return Err(Code::StaleReference);
    }
    // Without a sender proof the node signs with the principal's approved
    // session key, never with a stronger one.
    if check.input.get("sender_proof").is_none() {
        return held::authorize(node, check, invoking.principal, &pin, &fields, tag, mode);
    }
    let key_id = check.budget.ok_or(Code::InvalidArgument)?.key_id;
    let (limits, ceiling) = TrainingPolicy::bounty(
        &node.13,
        invoking.principal,
        check.net,
        fields.account,
        key_id,
    )?;
    let policy = AuthorityPolicy::from_table(pin.parameters()).map_err(quote_error)?;
    let core = fields.core(check.net, Signer::Session { key_id }, None, policy)?;
    let tx = UnsignedTx::read(&core, policy).map_err(quote_error)?;
    if tx.tags() != [tag] {
        return Err(Code::InvalidArgument);
    }
    let bytes = fields.signed(&core, &wire(check.input, "sender_proof")?, policy)?;
    let id = nacre_codec::h(nacre_codec::HashContext::Tx, &core);
    let spend = funding(tag, &fields.action, policy)?;
    let payout = TrainingPolicy::payout(&node.13)?;
    let fee = nacre_ledger::base_fee(fields.max_base_fee, fields.unit_limit)
        .ok()
        .and_then(|reserve| reserve.checked_add(fields.tip))
        .ok_or(Code::LimitExceeded)?;
    let mut debit = Debit::default();
    debit.fees = BaseAmount::new(fee);
    debit.spend = BaseAmount::new(spend);
    let plan = Filing {
        at: pin.at(),
        id,
        bytes,
        grant: limits.grant,
        ceiling: Some(ceiling),
        debit: debit.clone(),
    };
    check_queue_room(&node.2, id)?;
    if spend != 0 {
        let reserve = reserve(&pin, &tx, &fields)?;
        funded(&pin, fields.account, spend, reserve)?;
    }
    if !matches!(check.pinned, Some(Intent::Bounty(saved)) if **saved == plan) {
        preview(node, &pin, payout, id, &plan.bytes)?;
    }
    Ok(Authorized {
        intent: Intent::Bounty(Box::new(plan)),
        authority: Session {
            account: fields.account,
            key_id,
        },
        limits,
        debit,
    })
}

/// The NACRE an opening locks: the escrowed amount and the storage deposit
/// at the checked price (08 §6.2). Reveal and settle lock nothing.
fn funding(tag: u8, action: &[u8], policy: AuthorityPolicy) -> Result<u128, Code> {
    if tag != 22 {
        return Ok(0);
    }
    let terms = BountyTerms::decode_exact(action.get(1..).ok_or(Code::InvalidArgument)?)
        .map_err(quote_error)?;
    BountyRecord::deposit(policy.deposit_rate)
        .and_then(|deposit| deposit.checked_add(terms.amount))
        .ok_or(Code::LimitExceeded)
}

/// The fee reserve the sender withholds at the next height, zero when a
/// separate sponsor pays (08 §5.1).
fn reserve(pin: &ReadPin<'_>, tx: &UnsignedTx<'_>, fields: &Submission) -> Result<u128, Code> {
    if tx.sponsor().is_some() {
        return Ok(0);
    }
    nacre_ledger::base_fee(pin.ledger().state().base_rate, fields.unit_limit)
        .ok()
        .and_then(|amount| amount.checked_add(fields.tip))
        .ok_or(Code::LimitExceeded)
}

/// The sender's spendable balance at the next height covers the funding and
/// its own fee reserve.
pub(super) fn funded(
    pin: &ReadPin<'_>,
    account: Hash,
    spend: u128,
    reserve: u128,
) -> Result<(), Code> {
    let (opening, _) = pin.transaction_opening().map_err(|_| Code::Unverified)?;
    let gross = spend.checked_add(reserve).ok_or(Code::LimitExceeded)?;
    check_balance(&opening, account, gross)
}

fn check_balance(opening: &Ledger, account: Hash, gross: u128) -> Result<(), Code> {
    if opening.spendable(account).map_err(|_| Code::Unverified)? < gross {
        return Err(Code::InsufficientFunds);
    }
    Ok(())
}

/// The foreground block preview runs inclusion, every check of the sender
/// proof and the bounty action on the exact signed bytes. Only a successful
/// receipt admits the filing.
fn preview(
    node: &Node,
    pin: &ReadPin<'_>,
    payout: Hash,
    id: Hash,
    bytes: &[u8],
) -> Result<(), Code> {
    let time = pin
        .next_training_block_time()
        .map_err(|error| read_code(&error))?;
    let preview = node
        .0
        .prepare_transaction_block(pin.snapshot(), payout, time, [], [bytes])
        .map_err(|error| read_code(&error))?;
    if preview
        .transactions
        .receipts
        .iter()
        .any(|r| r.tx_id == id && r.outcome == Outcome::Success)
    {
        Ok(())
    } else {
        Err(Code::InvalidArgument)
    }
}

pub(super) fn send(call: Start<'_>, tag: u8) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let Intent::Bounty(plan) = intent else {
        return Err(Code::Internal);
    };
    if wire(&input, "action")?.first() != Some(&tag) || node.checked_head()? != plan.at {
        return Err(Code::StaleReference);
    }
    let id = enqueue(&node.2, plan.id, &plan.bytes, || Ok(()))
        .map_err(crate::failure::Failure::request_code)?;
    Ok(super::daemon::object([(
        "id",
        Value::String(super::human_tx::hex(id)),
    )]))
}

pub(super) fn status(call: Start<'_>) -> Result<Value, Code> {
    use super::{
        branch::at_value,
        daemon::object,
        human_tx::safety::{hash_value, number},
    };

    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let id = hash(&input, "id")?;
    let pin = node
        .0
        .read_on(intent.branch, Select::At(intent.at))
        .map_err(|error| intent.execution_error(&error))?;
    let history = pin
        .bounty_history(id, &mut 16_777_216)
        .map_err(|error| intent.execution_error(&error))?;
    let tags = history
        .tags
        .into_iter()
        .map(|row| {
            object([
                ("height", number(row.tag.height)),
                ("position", number(row.tag.position)),
                ("commit", hash_value(row.tag.commit)),
                ("author", hash_value(row.tag.author)),
                (
                    "gain",
                    row.gain
                        .map_or(Value::Null, |gain| Value::String(gain.to_string())),
                ),
                ("paid", row.paid.map_or(Value::Null, number)),
            ])
        })
        .collect();
    Ok(object([
        ("at", at_value(history.at)),
        ("id", hash_value(id)),
        ("opened", at_value(history.opened)),
        ("trial_blocks", number(history.trial_blocks)),
        ("window", number(history.window)),
        ("settled", history.settled.map_or(Value::Null, at_value)),
        (
            "revealed_at",
            history.revealed_at.map_or(Value::Null, at_value),
        ),
        ("tags", Value::Array(tags)),
        ("refund", history.refund.map_or(Value::Null, number)),
    ]))
}
