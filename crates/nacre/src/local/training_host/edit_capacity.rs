//! Private preflight allowances from one checked publication.

use nacre_codec::{Decode, Encode, VarU64};
use nacre_crypto::Net;
use nacre_order::{
    BlockHeader,
    node::{EditCapacityProjection, ReadPin, Select, capacity::Host},
};
use nacre_p2p::gossip::PENDING_BYTES;
use nacre_rules::capacity::ScaledLimit;

use super::{
    super::{
        admit::{Check, budget::Resource},
        branch::{at, at_value, decimal_field, hash},
        codec::Value,
        daemon::{Node, object},
        head::Intent,
        journal::Journal,
        registry::Start,
        session::{
            self,
            training::{COMMIT, OPEN, PLEDGE},
        },
        spend::{Session, journal_error},
        title::{hash as hash_value, number},
    },
    Code, Grant, dedicated_cli, principal, read_code,
};

pub(in crate::local) const OPERATION: &str = "work/edit-capacity";

pub(in crate::local) fn admit(node: &Node, check: &Check<'_, (), Intent>) -> Result<(), Code> {
    let owner = principal(check)?;
    let grant = matching_grant(node, owner, check.net, check.input)?;
    dedicated_cli(check, &grant)
}

fn matching_grant(node: &Node, owner: &str, net: Net, input: &Value) -> Result<Grant, Code> {
    let grant = node.13.grant(owner, net)?;
    if !grant.opening_millis.is_some_and(|opening| opening > 0)
        || (hash(input, "work")?, hash(input, "filing")?) != (grant.work, grant.filing)
    {
        return Err(Code::PermissionDenied);
    }
    Ok(grant)
}

pub(in crate::local) fn check_head<D>(pin: &ReadPin<'_, D>, input: &Value) -> Result<(), Code> {
    if at(input.get("at").ok_or(Code::InvalidArgument)?)? != pin.at()
        || pin.at() != pin.published_head()
    {
        return Err(Code::WrongBranch);
    }
    Ok(())
}

pub(in crate::local) fn run(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input, control) = call.into_parts_with_control::<Node>()?;
    let intent = intent.read()?;
    let pin = node
        .0
        .read(Select::Head)
        .map_err(|error| read_code(&error))?;
    check_head(&pin, &input)?;
    if pin.snapshot() != intent.branch {
        return Err(Code::WrongBranch);
    }
    let point = pin.at();
    let net = Net::new(point.network, point.fork).map_err(|_| Code::Unverified)?;
    let grant = matching_grant(node, &intent.principal, net, &input)?;
    let room = input.get("room").ok_or(Code::InvalidArgument)?;
    let projection = pin
        .edit_capacity_projection()
        .map_err(|error| read_code(&error))?;
    let rules = pin
        .header()
        .map_or(pin.genesis().rules, |header| header.rules);
    if projection.next.rules != rules
        || projection.next.start.context.anchor != point.block_id
        || projection.next.start.context.net != (point.network, point.fork)
        || projection.next.start.context.start
            != point.height.checked_add(1).ok_or(Code::NotFound)?
    {
        return Err(Code::Unverified);
    }
    let local = LocalPrices::read(node, &pin, &projection, &grant, net, room, control.journal)?;
    let live_grant = matching_grant(node, &intent.principal, net, &input)?;
    if serde_json::to_vec(&grant).map_err(|_| Code::Internal)?
        != serde_json::to_vec(&live_grant).map_err(|_| Code::Internal)?
    {
        return Err(Code::PermissionDenied);
    }
    if !node.0.is_published(pin.snapshot()) {
        return Err(Code::WrongBranch);
    }
    document(&pin, &projection, local)
}

struct LocalPrices {
    direct: bool,
    backed: bool,
    pledge: u128,
    fees: u128,
    spend: u128,
    funds: u128,
    memory: u128,
    storage: u128,
    device: u128,
}

impl LocalPrices {
    fn read(
        node: &Node,
        pin: &ReadPin<'_>,
        terms: &EditCapacityProjection,
        grant: &Grant,
        net: Net,
        room: &Value,
        journal: &Journal,
    ) -> Result<Self, Code> {
        let start = terms.next.trial.heights;
        let usage = journal.metered().map_err(journal_error)?;
        let remaining = |filing: bool| {
            let limits = grant.limits(filing);
            let owner = usage.owner(limits.grant).map_err(journal_error)?;
            let account = if filing {
                grant.account
            } else {
                super::super::jobs::principal_key(&grant.principal)
            };
            if owner.principal != grant.principal
                || (owner.network, owner.fork, owner.account, owner.key_id)
                    != (grant.network, grant.fork, account, 0)
            {
                return Err(Code::Unverified);
            }
            let (expiry, left) = usage
                .remaining(limits.grant, grant.ceiling(filing), pin.at().height)
                .map_err(journal_error)?;
            if expiry <= start.b {
                return Err(Code::Expired);
            }
            if left.get(Resource::Requests) == 0 {
                return Err(Code::LimitExceeded);
            }
            Ok(left)
        };
        let work = remaining(false)?;
        let filing = remaining(true)?;
        let opening = u128::from(grant.opening_millis.ok_or(Code::HumanActionRequired)?);
        if filing.get(Resource::DeviceMillis) < opening || filing.get(Resource::Requests) < 2 {
            return Err(Code::LimitExceeded);
        }
        let held = usage.outstanding_device_millis((grant.network, grant.fork));
        let schedule = u128::from(decimal_field(room, "device_millis")?)
            .saturating_sub(held)
            .checked_sub(opening)
            .ok_or(Code::LimitExceeded)?;
        let device = schedule
            .min(work.get(Resource::DeviceMillis))
            .checked_sub(u128::from(decimal_field(room, "evaluation_millis")?))
            .ok_or(Code::LimitExceeded)?;

        let safety = terms.next.wire.authority.safety;
        let pledge = pin
            .ledger()
            .ledger()
            .safety_terms()
            .map_or(0, |terms| terms.author_pledge);
        let permissions: &[u8] = if safety || net.network_id() == 1 {
            &[PLEDGE, COMMIT, OPEN]
        } else {
            &[COMMIT, OPEN]
        };
        let signer = session::training::installed_through(
            node,
            pin,
            net,
            &grant.principal,
            grant.account,
            permissions,
            (start.b, pledge),
        )?;
        let (opening_ledger, height) = pin
            .transaction_opening()
            .map_err(|error| read_code(&error))?;
        if height != start.a {
            return Err(Code::Unverified);
        }
        let key = opening_ledger
            .session(grant.account, signer.key_id())
            .map_err(|_| Code::Unverified)?
            .ok_or(Code::Unverified)?;
        let mut spend = key
            .remaining(height, [0; 32])
            .map_err(|_| Code::Unverified)?;
        let mut fees = filing.get(Resource::Fees);
        match node.20.limits(
            &grant.principal,
            net,
            Session {
                account: grant.account,
                key_id: signer.key_id(),
            },
        ) {
            Ok(approval) => {
                let (fee, principal) = session_allowance(journal, approval, height)?;
                fees = fees.min(fee);
                if pledge > principal {
                    return Err(Code::LimitExceeded);
                }
                spend = spend.min(fee.saturating_add(principal));
            }
            Err(Code::HumanActionRequired) => {}
            Err(code) => return Err(code),
        }
        let funds = opening_ledger
            .spendable(grant.account)
            .map_err(|_| Code::Unverified)?;
        let (held_fees, held_pledges) =
            super::enrollment::pending_debits(node, pin, grant.account, pledge)?;
        let claims = held_fees.saturating_add(held_pledges);
        spend = spend.saturating_sub(claims);
        let funds = funds.saturating_sub(claims);

        let direct = node.13.payout.is_some() || node.22.has_producer();
        if !direct && (!node.16.local_view().running || node.16.relay_peers().1.is_empty()) {
            return Err(Code::Unavailable);
        }
        let backed =
            direct && super::super::miner::preview_backing(node, pin, &opening_ledger, start.a)?;
        Ok(Self {
            direct,
            backed,
            pledge,
            fees,
            spend,
            funds,
            device,
            memory: memory_room(node, grant, wide(room, "memory_bytes")?)?,
            storage: storage_room(node, wide(room, "storage_bytes")?)?,
        })
    }
}

fn wide(input: &Value, name: &str) -> Result<u128, Code> {
    input
        .get(name)
        .and_then(Value::as_str)
        .and_then(|value| value.parse().ok())
        .ok_or(Code::InvalidArgument)
}

fn session_allowance(
    journal: &Journal,
    limits: super::Limits,
    height: u64,
) -> Result<(u128, u128), Code> {
    if limits.expiry.is_some_and(|expiry| expiry.0.get() <= height) {
        return Err(Code::Expired);
    }
    let used = journal.usage(limits.grant).map_err(journal_error)?;
    Ok((
        limits
            .caps
            .amounts
            .fees
            .get()
            .saturating_sub(used.amounts.fees.get()),
        limits
            .caps
            .amounts
            .spend
            .get()
            .saturating_sub(used.amounts.spend.get()),
    ))
}

fn memory_room(node: &Node, grant: &Grant, service: u128) -> Result<u128, Code> {
    use super::super::{contributor::training_memory, private::held_edit_memory};
    let available = Host::sample_memory()
        .map_err(super::storage)?
        .ok_or(Code::Unavailable)?;
    let process = nacre_host::service::caps()
        .memory_bytes
        .map(|limit| {
            nacre_host::service::usage()
                .map(|usage| u128::from(limit.saturating_sub(usage.resident_bytes)))
        })
        .transpose()
        .map_err(super::storage)?
        .unwrap_or(u128::MAX);
    let operator = training_memory(&node.2)?.map_or(u128::MAX, u128::from);
    let held = u128::from(held_edit_memory()?);
    Ok(service
        .min(operator)
        .min(available)
        .min(process)
        .min(device_memory(grant)?)
        .saturating_sub(held))
}

fn device_memory(grant: &Grant) -> Result<u128, Code> {
    use super::teacher::Method;

    if !grant.allows_teacher(Method::Gradient) && !grant.allows_teacher(Method::Grow) {
        return Ok(u128::MAX);
    }
    Ok(device_headroom()?.map_or(u128::MAX, |available| {
        (available as u128).saturating_sub(u128::from(nacre_host::service::gpu_headroom()))
    }))
}

#[cfg(target_os = "macos")]
fn device_headroom() -> Result<Option<usize>, Code> {
    nacre_scorer_metal::allocated_bytes()
        .map(|_| nacre_scorer_metal::MetalProjector::system_capacity())
        .transpose()
        .map_err(|_| Code::Unavailable)
}

#[cfg(target_os = "linux")]
fn device_headroom() -> Result<Option<usize>, Code> {
    use nacre_scorer_cuda::{CudaProjector, benchmark::device_available};

    if !device_available(0).map_err(|_| Code::Unavailable)? {
        return Ok(None);
    }
    let capacity = CudaProjector::device_capacity(0).map_err(|_| Code::Unavailable)?;
    Ok(Some(capacity.free_bytes))
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn device_headroom() -> Result<Option<usize>, Code> {
    Ok(None)
}

fn storage_room(node: &Node, service: u128) -> Result<u128, Code> {
    use super::super::private::edit_disk_headroom;
    let export = node.14.output_root()?;
    Ok(service
        .min(edit_disk_headroom(&node.2)?)
        .min(edit_disk_headroom(node.13.root()?)?)
        .min(edit_disk_headroom(export)?))
}

fn document<D>(
    pin: &ReadPin<'_, D>,
    terms: &EditCapacityProjection,
    local: LocalPrices,
) -> Result<Value, Code> {
    let next = &terms.next;
    let edits = next.wire.edit;
    let reg = next.parameters;
    let unit = pin.unit_edit_limits();
    if unit.growth.cells == 0 || unit.growth.cells_per_tick == 0 {
        return Err(Code::Unsupported);
    }
    let zero_bond = !local.backed;
    let authority = next.wire.authority;
    let author = u128::from(super::opening::session_authority_bytes(authority)?);
    let signed_reveal = nacre_rules::trials::RevealCore::BYTES as u128 + author;
    if signed_reveal > authority.reveal_bytes as u128 {
        return Err(Code::LimitExceeded);
    }
    // Both optional IDs are present in the bound. There is one absent
    // sponsor tag and a second counted authority for a pledged record.
    let commit_overhead = if authority.safety {
        261 + 2 * author
    } else {
        244 + author
    } + 2 * 32
        + 1;
    let registration_overhead = commit_overhead + count_bytes(1);
    let scale =
        |coefficient| ScaledLimit::new(coefficient, terms.scales.registration).charge_limit();
    let mut commit = next.wire.commitment_bytes;
    let registration_bytes = scale(reg.group_bytes);
    let registration_slots = scale(reg.registrations);
    if zero_bond {
        commit = commit.min(reg.record_bytes);
    }
    if !local.direct {
        commit = commit.min(super::super::relay::COMMITMENT_BYTES as u128);
        super::super::relay::opening_bytes(signed_reveal as u64, terms.delay_segments, 0)?;
    }
    let signed_commit = commit.min(edits.declaration_bytes.saturating_add(commit_overhead));
    if signed_commit < commit_overhead || registration_bytes < registration_overhead {
        return Err(Code::LimitExceeded);
    }
    if !local.direct {
        super::super::relay::commitment_bytes(signed_commit as u64)?;
    }
    let header = if local.backed {
        BlockHeader::MAX_ENCODED_LEN
    } else {
        BlockHeader::MIN_ENCODED_LEN
    } as u128;
    let body = body_bound(terms, signed_reveal);
    if header > terms.coefficients.header_bytes || body > terms.wire.body {
        return Err(Code::LimitExceeded);
    }
    let c = terms.coefficients;
    let s = terms.scales;
    let prices = object([
        ("policy", Value::Integer(terms.policy.into())),
        ("start", number(next.trial.heights.a)),
        ("trial", number(next.trial.heights.j)),
        ("slots", number(terms.slots)),
        ("registration_slots", number(registration_slots)),
        ("registration_bytes", number(registration_bytes)),
        ("registration_overhead_bytes", number(registration_overhead)),
        ("commit_bytes", number(commit)),
        ("commit_overhead_bytes", number(commit_overhead)),
        ("authority_bytes", number(authority.caps.authority_bytes)),
        ("reveal_bytes", number(authority.reveal_bytes)),
        ("signed_commit_bytes", number(signed_commit)),
        ("signed_reveal_bytes", number(signed_reveal)),
        ("header_bytes", number(header)),
        ("header_limit", number(c.header_bytes)),
        ("body_bytes", number(body)),
        ("body_limit", number(terms.wire.body)),
        ("block_limit", number(terms.wire.block)),
        ("package_overhead_bytes", number(0)),
        ("coverage_bytes", number(0)),
        (
            "coverage_limit",
            number(if authority.safety {
                terms.wire.payload
            } else {
                0
            }),
        ),
        ("regular_work_remaining", number(terms.work)),
        ("total_work_remaining", number(terms.work)),
        ("auxiliary_work", number(0)),
        ("uncovered_tests", number(terms.uncovered_tests)),
        ("historical_service", number(terms.historical_service)),
        ("historical_job", number(terms.historical_job)),
        ("promised_work", number(terms.promised)),
        ("forward_limit", number(terms.work)),
        ("zero_bond", Value::Bool(zero_bond)),
        (
            "unbonded_work",
            number(pin.mining_grant_parameters().unbonded_budget),
        ),
        ("base_burn", number(reg.commit_base)),
        ("use_burn", number(reg.commit_use)),
        ("growth_burn", number(reg.commit_structure)),
        ("pledge", number(local.pledge)),
        ("fee_remaining", number(local.fees)),
        ("spend_remaining", number(local.spend)),
        ("funds_available", number(local.funds)),
        ("free_start", number(reg.maturity)),
        ("free_trial", number(reg.free_trial)),
        ("producer_direct", Value::Bool(local.direct)),
        ("pending_bytes", number(PENDING_BYTES)),
        (
            "pending_commit_bytes",
            number(super::super::relay::COMMITMENT_BYTES),
        ),
        ("memory_remaining", number(local.memory)),
        ("storage_remaining", number(local.storage)),
        ("device_millis_remaining", number(local.device)),
        ("growth_cells", number(unit.growth.cells)),
        ("growth_cells_per_tick", number(unit.growth.cells_per_tick)),
        ("gain_demand", number(terms.demand)),
        ("author_award_if_sole_accepted", number(terms.author_award)),
    ]);
    Ok(object([
        ("version", Value::Integer(1)),
        ("phase", Value::String("next".into())),
        ("point", at_value(pin.at())),
        ("rules", hash_value(next.rules)),
        ("release", Value::String(hex(&pin.release().encode()))),
        (
            "scales",
            object([
                ("score", scale_value(c.score_unit, s.score)),
                ("data", scale_value(c.payload_unit, s.data)),
                ("positions", scale_value(c.position_unit, s.positions)),
                ("registration", scale_value(c.registrations, s.registration)),
            ]),
        ),
        ("limits", edit_limits(edits)),
        ("prices", prices),
        (
            "one_unit_limits",
            if zero_bond {
                edit_limits(unit)
            } else {
                Value::Null
            },
        ),
    ]))
}

fn body_bound(terms: &EditCapacityProjection, reveal: u128) -> u128 {
    let lists_and_options =
        2 + 2 * count_bytes(0) + 2 + 2 * u128::from(terms.next.wire.authority.safety);
    let improvement = 6 * 32 + 3 * 8 + count_bytes(1);
    let delay = 2 + count_bytes(terms.delay_segments) + 32 * u128::from(terms.delay_segments);
    let accepted = reveal + 3 * 8 + 32;
    lists_and_options
        + improvement
        + delay
        + accepted
        + count_bytes(terms.comparison_rows)
        + terms.comparison_bytes
}

fn count_bytes(size: u64) -> u128 {
    VarU64(size).encode_to_vec().len() as u128
}

fn scale_value(coefficient: u128, exponent: u64) -> Value {
    object([
        ("coefficient", number(coefficient)),
        ("exponent", number(exponent)),
    ])
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(hex, "{byte:02x}").expect("writing to a string");
    }
    hex
}

fn edit_limits(e: nacre_edit::Limits) -> Value {
    object([
        ("payload_bytes", number(e.payload_bytes)),
        ("block_payload_bytes", number(e.block_payload_bytes)),
        ("operations", number(e.operations)),
        ("uses", number(e.uses)),
        ("declared_uses", number(e.uses)),
        ("declaration_bytes", number(e.declaration_bytes)),
        ("cells", number(e.cells)),
        ("values", number(e.values)),
        ("positions", number(e.chunks.positions)),
        ("rank", number(e.rank)),
        ("products", number(e.products)),
        ("block_products", number(e.block_products)),
        ("structural_cells", number(e.structural_cells)),
        ("raw_bytes", number(e.chunks.bytes)),
        ("recipe_bytes", number(e.recipe_bytes)),
        ("data", number(e.data)),
        ("requests", number(e.requests)),
        ("text_bytes", number(e.text_bytes)),
        ("locator_bytes", number(e.locator_bytes)),
        ("settings_bytes", number(e.settings_bytes)),
        ("ref_bytes", number(e.ref_bytes)),
    ])
}
