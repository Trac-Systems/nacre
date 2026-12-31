use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Encode, Hash};
use nacre_edit::{Change, LayerRef, Mode};
use nacre_ledger::evidence::Target;
use nacre_order::node::{ActivityBlock, ActivityDeclaration, ActivityOutcome, At, ReadPin, Select};
use nacre_store::{Binding, Region};

use super::{Code, Registration, Start, Value};
use crate::local::{
    branch::{at_value, read_code},
    codec::OperationCodec,
    daemon::{Node, object},
    human_tx::safety::hash_value,
    trials::deadline_value,
};

const NAME: &str = "work/edit-activity";
pub(super) const OWNER: Registration = Registration::new(NAME, start);

const LOOKUPS: u64 = 16_384;
const DECLARATION_BYTES: u64 = 16 * 1024 * 1024;
const PART_BYTES: usize = 64 * 1024;

fn start(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let after = crate::local::branch::decimal_field(&input, "after")?;
    let pin = node
        .0
        .read_on(intent.branch, Select::At(intent.at))
        .map_err(|error| intent.execution_error(&error))?;
    if pin.published_head() != pin.snapshot().head {
        return Err(Code::StaleCursor);
    }
    let from = pin.ancestor(after).map_err(|error| read_code(&error))?;
    let from = node
        .0
        .read_on(intent.branch, Select::At(from))
        .map_err(|error| intent.execution_error(&error))?;
    node.1
        .page_keyed(
            &intent.principal,
            &OperationCodec::new(NAME)?,
            &input,
            (intent.branch, intent.at),
            |limit, cursor| page_with_budget(&pin, &from, limit as usize, cursor, LOOKUPS),
        )
        .map(super::super::page::Page::into_value)
}

type ActivityPage = (Vec<Value>, Option<(u64, u64)>);

fn page_with_budget<D>(
    pin: &ReadPin<'_, D>,
    from: &ReadPin<'_, D>,
    limit: usize,
    cursor: Option<(u64, u64)>,
    mut remaining: u64,
) -> Result<ActivityPage, Code> {
    let live = pin.activity_live(&mut remaining).map_err(|error| read_code(&error))?;
    let head = pin.at().height;
    let after = from.at().height;
    let blocks = head.checked_sub(after).ok_or(Code::NotFound)?;
    let first_block = 1 + live.len() as u64;
    let end = first_block.checked_add(blocks).ok_or(Code::LimitExceeded)?;
    let (mut slot, mut part) = cursor.unwrap_or_default();
    if slot >= end || (slot == 0 && part != 0) {
        return Err(Code::StaleCursor);
    }
    let mut output = ActivityItems {
        items: Vec::new(),
        limit,
        lookups: remaining,
        bytes: DECLARATION_BYTES,
    };

    if slot == 0 {
        output.items.push(header(pin, from, live.len(), blocks)?);
        slot = 1;
    }
    while slot < first_block && !output.full() {
        let registration = &live[slot as usize - 1];
        let (count, next) = output.edit(
            pin,
            registration.registered_at.into(),
            registration.registration.id,
            None,
            part,
        )?;
        if part >= count {
            return Err(Code::StaleCursor);
        }
        if next < count {
            return Ok((output.items, Some((slot, next))));
        }
        slot += 1;
        part = 0;
    }
    while slot < end && !output.full() {
        // The cursor addresses the block directly. Later pages never walk
        // earlier blocks to recover their position in the activity stream.
        let height = after + (slot - first_block) + 1;
        let block = pin
            .activity_block(height, &mut output.lookups)
            .map_err(|error| read_code(&error))?;
        if part == 0 {
            output.items.push(block_value(&block));
        }
        let mut offset = 1;
        for target in &block.targets {
            if output.full() {
                return Ok((output.items, Some((slot, offset))));
            }
            let start = part.saturating_sub(offset);
            let (count, next) = output.edit(pin, block.at, target.commit, Some(target), start)?;
            if start < count && next < count {
                return Ok((output.items, Some((slot, offset + next))));
            }
            offset = offset.checked_add(count).ok_or(Code::LimitExceeded)?;
        }
        if part >= offset {
            return Err(Code::StaleCursor);
        }
        slot += 1;
        part = 0;
    }
    Ok((output.items, (slot < end).then_some((slot, part))))
}

fn header<D>(
    pin: &ReadPin<'_, D>,
    from: &ReadPin<'_, D>,
    live: usize,
    blocks: u64,
) -> Result<Value, Code> {
    let rules = |pin: &ReadPin<'_, D>| pin.header().map_or(pin.genesis().rules, |h| h.rules);
    let next = if pin.at() == pin.snapshot().head && !pin.next_exam_transition() {
        let start = pin.at().height.checked_add(1).ok_or(Code::Unverified)?;
        let trial = pin.training_trial(start).map_err(|error| read_code(&error))?;
        deadline_value(trial)
    } else {
        Value::Null
    };
    let accepted = pin.activity_count(from.at().height).map_err(|error| read_code(&error))?;
    let accepted = u64::try_from(accepted).map_err(|_| Code::LimitExceeded)?;
    Ok(wrap(
        "header",
        object([
            ("from", at_value(from.at())),
            ("at", at_value(pin.at())),
            ("from_rules", hash_value(rules(from))),
            ("rules", hash_value(rules(pin))),
            ("from_model", hash_value(from.release().point.model)),
            ("model", hash_value(pin.release().point.model)),
            ("next", next),
            ("live", number(live)),
            ("blocks", number(blocks)),
            ("accepted", number(accepted)),
        ]),
    ))
}

fn block_value(block: &ActivityBlock) -> Value {
    let outcome = match block.outcome {
        ActivityOutcome::Ordinary => "ordinary",
        ActivityOutcome::Active => "active",
        ActivityOutcome::Failed => "failed",
        ActivityOutcome::Rejected => "rejected",
    };
    wrap(
        "block",
        object([
            ("at", at_value(block.at)),
            ("parent", hash_value(block.parent)),
            ("outcome", Value::String(outcome.into())),
            ("accepted", number(block.targets.len())),
        ]),
    )
}

struct ActivityItems {
    items: Vec<Value>,
    limit: usize,
    lookups: u64,
    bytes: u64,
}

impl ActivityItems {
    fn full(&self) -> bool {
        self.items.len() == self.limit
    }

    /// Return the total parts and the next part within this edit.
    fn edit<D>(
        &mut self,
        pin: &ReadPin<'_, D>,
        at: At,
        commit: Hash,
        target: Option<&Target>,
        start: u64,
    ) -> Result<(u64, u64), Code> {
        let edit = pin
            .activity_terms(commit, target, &mut self.lookups)
            .map_err(|error| read_code(&error))?;
        let changes = edit.changes.len();
        let uses = edit.explicit_access_count();
        let first_change = 1 + edit.bytes.len().div_ceil(PART_BYTES);
        let first_use = first_change + changes;
        let count = first_use + uses;
        if start >= count as u64 {
            return Ok((count as u64, start));
        }
        let start = start as usize;
        let end = count.min(start.saturating_add(self.limit - self.items.len()));
        let use_offset = |part: usize| part.saturating_sub(first_use).min(uses);
        let accesses = pin
            .activity_accesses(&edit, use_offset(start)..use_offset(end), &mut self.lookups)
            .map_err(|error| read_code(&error))?;
        let mut accesses = accesses.iter();
        for index in start..end {
            let access = if index < first_use {
                None
            } else {
                Some(accesses.next().ok_or(Code::Unverified)?)
            };
            self.items.push(edit_part(
                at,
                target.copied(),
                &edit,
                changes + uses,
                index,
                access,
                &mut self.bytes,
            )?);
        }
        Ok((count as u64, end as u64))
    }
}

fn edit_part(
    at: At,
    target: Option<Target>,
    edit: &ActivityDeclaration<'_>,
    access_count: usize,
    part: usize,
    access: Option<&(Mode, Region, Binding)>,
    bytes_remaining: &mut u64,
) -> Result<Value, Code> {
    let optional_hash = |id: Option<Hash>| id.map_or(Value::Null, hash_value);
    if part == 0 {
        return Ok(wrap(
            "edit",
            object([
                ("at", at_value(at)),
                ("commit", hash_value(edit.commit)),
                ("author", hash_value(edit.author)),
                ("deadline", deadline_value(edit.deadline)),
                ("repair_only", Value::Bool(edit.repair_only)),
                ("expected", optional_hash(edit.expected)),
                ("bounty", optional_hash(edit.bounty)),
                (
                    "target",
                    target.map_or(Value::Null, |target| wire(&target.encode_to_vec())),
                ),
                ("declaration_bytes", number(edit.bytes.len())),
                ("accesses", number(access_count)),
            ]),
        ));
    }
    let declaration_parts = edit.bytes.len().div_ceil(PART_BYTES);
    let offset = part - 1;
    let fields = if offset < declaration_parts {
        let start = offset * PART_BYTES;
        let bytes = &edit.bytes[start..edit.bytes.len().min(start + PART_BYTES)];
        *bytes_remaining = bytes_remaining
            .checked_sub(bytes.len() as u64)
            .ok_or(Code::LimitExceeded)?;
        object([
            ("commit", hash_value(edit.commit)),
            ("offset", number(start)),
            ("declaration", wire(bytes)),
        ])
    } else {
        let offset = offset - declaration_parts;
        if let Some((mode, region, binding)) = access {
            let shape = binding
                .shape
                .iter()
                .map(|&dim| {
                    u32::try_from(dim)
                        .map(|dim| Value::Integer(dim.into()))
                        .map_err(|_| Code::Unverified)
                })
                .collect::<Result<Vec<_>, _>>()?;
            object([
                ("commit", hash_value(edit.commit)),
                ("offset", number(offset)),
                (
                    "region",
                    wire(&region.encode().map_err(|_| Code::Unverified)?),
                ),
                ("owner", Value::String(binding.name.clone())),
                (
                    "slot",
                    binding
                        .slot
                        .map_or(Value::Null, |slot| Value::Integer(slot.into())),
                ),
                ("shape", Value::Array(shape)),
                (
                    "mode",
                    Value::Integer(u32::from(*mode == Mode::Write).into()),
                ),
            ])
        } else {
            let change = *edit.changes.get(offset).ok_or(Code::Unverified)?;
            reservation_fields(edit.commit, offset, change)
        }
    };
    Ok(wrap("part", fields))
}

fn reservation_fields(commit: Hash, offset: usize, change: Change) -> Value {
    let layer = change_layer(change);
    object([
        ("commit", hash_value(commit)),
        ("offset", number(offset)),
        ("change", number(offset)),
        ("layer", layer.map_or(Value::Null, layer_wire)),
    ])
}

fn change_layer(change: Change) -> Option<LayerRef> {
    match change {
        Change::Release { layer, .. }
        | Change::Allocate { layer, .. }
        | Change::Widen { layer, .. }
        | Change::Enable { layer, .. } => Some(layer),
        Change::AddLayer => None,
        Change::ClearBypass { index } => Some(LayerRef::Main(index)),
        Change::Grow { layer, .. } => layer,
    }
}

fn layer_wire(layer: LayerRef) -> Value {
    match layer {
        LayerRef::Main(index) => {
            let mut raw = vec![0];
            index.encode(&mut raw);
            wire(&raw)
        }
        LayerRef::Mtp => wire(&[1]),
    }
}

fn wrap(name: &str, value: Value) -> Value {
    object([(name, value)])
}

fn wire(bytes: &[u8]) -> Value {
    Value::String(URL_SAFE_NO_PAD.encode(bytes))
}

fn number(value: impl ToString) -> Value {
    Value::String(value.to_string())
}

#[cfg(test)]
#[test]
fn large_activity_declaration_advances_one_part_at_a_time() {
    crate::training::reveal::tests::with_large_registered_edit(|node, id| {
        let pin = node.read(Select::Head).unwrap();
        let (_, edit_cursor) = page_with_budget(&pin, &pin, 1, None, LOOKUPS).unwrap();
        let (edit, mut cursor) = page_with_budget(&pin, &pin, 1, edit_cursor, LOOKUPS).unwrap();
        let edit = edit[0].get("edit").unwrap();
        assert_eq!(edit.get("commit"), Some(&hash_value(id)));
        assert_eq!(edit.get("accesses"), Some(&number(16_384)));
        let size: usize = edit
            .get("declaration_bytes")
            .unwrap()
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let first = 1 + size.div_ceil(PART_BYTES) as u64;
        for _ in 1..first {
            let (item, next) = page_with_budget(&pin, &pin, 1, cursor, LOOKUPS).unwrap();
            assert!(item[0].get("part").unwrap().get("declaration").is_some());
            cursor = next;
        }
        assert_eq!(cursor, Some((1, first)));
        for offset in [0, 1, 16_383] {
            let (item, next) = page_with_budget(&pin, &pin, 1, Some((1, first + offset)), LOOKUPS).unwrap();
            let item = item[0].get("part").unwrap();
            assert_eq!(item.get("offset"), Some(&number(offset)));
            assert!(item.get("region").is_some());
            assert_eq!(next, (offset < 16_383).then_some((1, first + offset + 1)));
        }
    });
}

#[cfg(test)]
#[test]
fn activity_pages_include_a_registration_before_the_interval() {
    crate::training::reveal::tests::with_registered_edit(|node, _, id| {
        let pin = node.read(Select::Head).unwrap();
        let mut cursor = None;
        let mut items = Vec::new();
        loop {
            let (page, next) = page_with_budget(&pin, &pin, 1, cursor, LOOKUPS).unwrap();
            OperationCodec::new(NAME)
                .unwrap()
                .encode_result(
                    &crate::local::page::Page {
                        items: page.clone(),
                        next_cursor: None,
                    }
                    .into_value(),
                )
                .unwrap();
            items.extend(page);
            cursor = next;
            if cursor.is_none() {
                break;
            }
        }
        let header = items[0].get("header").unwrap();
        assert_eq!(header.get("live"), Some(&number(1)));
        assert_eq!(header.get("blocks"), Some(&number(0)));
        assert_eq!(
            items[1].get("edit").unwrap().get("commit"),
            Some(&hash_value(id))
        );
        assert!(items[2].get("part").unwrap().get("declaration").is_some());
        assert!(items[3].get("part").unwrap().get("region").is_some());
    });
}


#[cfg(test)]
#[test]
fn historical_activity_has_no_forecast() {
    crate::training::reveal::tests::with_registered_edit(|node, _, _| {
        let pin = node.read(Select::Height(0)).unwrap();
        let (items, next) = page_with_budget(&pin, &pin, 1, None, LOOKUPS).unwrap();
        assert_eq!(items[0].get("header").unwrap().get("next"), Some(&Value::Null));
        assert_eq!(next, None);
    });
}

#[cfg(test)]
#[test]
fn structural_reservation_identifies_the_change_position() {
    let row = reservation_fields([1; 32], 0, Change::ClearBypass { index: 0 });
    assert_eq!(row.get("change"), Some(&number(0)));
    assert_eq!(row.get("layer"), Some(&layer_wire(LayerRef::Main(0))));
}

#[cfg(test)]
#[test]
fn activity_header_does_not_spend_lookups_on_the_block_interval() {
    crate::training::reveal::tests::with_registered_edit(|node, _, _| {
        let pin = node.read(Select::Head).unwrap();
        let mut unused = LOOKUPS;
        pin.activity_live(&mut unused).unwrap();
        let (items, next) = page_with_budget(&pin, &node.read(Select::Height(0)).unwrap(), 1, None, LOOKUPS - unused).unwrap();
        assert_eq!(items[0].get("header").unwrap().get("blocks"), Some(&number(1)));
        assert!(next.is_some());
    });
}

#[cfg(test)]
#[test]
fn structural_accesses_page_the_reservation_before_the_explicit_use() {
    crate::training::reveal::tests::with_structural_registered_edit(|node, id| {
        let pin = node.read(Select::Head).unwrap();
        let mut cursor = None;
        let mut items = Vec::new();
        loop {
            let (page, next) = page_with_budget(&pin, &pin, 1, cursor, LOOKUPS).unwrap();
            items.extend(page);
            cursor = next;
            if cursor.is_none() {
                break;
            }
        }
        let edit = items[1].get("edit").unwrap();
        assert_eq!(edit.get("commit"), Some(&hash_value(id)));
        assert_eq!(edit.get("accesses"), Some(&number(2)));
        let reservation = items[3].get("part").unwrap();
        assert_eq!(reservation.get("offset"), Some(&number(0)));
        assert_eq!(reservation.get("change"), Some(&number(0)));
        assert_eq!(reservation.get("layer"), Some(&layer_wire(LayerRef::Main(0))));
        let explicit = items[4].get("part").unwrap();
        assert_eq!(explicit.get("offset"), Some(&number(1)));
        assert!(explicit.get("region").is_some());
        assert_eq!(items.len(), 5);
    });
}
