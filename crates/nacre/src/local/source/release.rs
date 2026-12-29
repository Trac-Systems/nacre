//! Model versions, identities and differences on the daemon's checked branch.
//!
//! The foreground node lends its coordinator, pager and job store. Every
//! height on the branch has its own Release, including heights where the
//! model is unchanged (02 §Versions). A difference reports blocks, raw gain
//! and the digest difference between two checked endpoints. Accumulated
//! sampled gains are labelled history without a common panel. A requested
//! common panel is reported unavailable instead of being derived from that
//! history (spec 12 §5; spec 13 §2).

use std::collections::BTreeMap;

use nacre_store::Patch;

use super::*;
use crate::local::{
    admit::{Check, Hosting, JobBinding},
    branch::{self, at_value, read_code as checked_code},
    codec::OperationCodec,
    daemon::Node,
    head::{Intent, ReadIntent},
    jobs::{Caps, Collection},
    registry::Start,
};

pub(in crate::local) const VERSIONS: &str = "model/versions";
pub(in crate::local) const DIFF: &str = "model/diff";

/// Heights one difference may visit. Larger spans fail before any read.
pub(in crate::local) const MAX_DIFF_BLOCKS: u64 = 1024;

/// Entry kinds in a model/diff result (spec 13 §2).
pub(in crate::local) const BLOCK: &str = "block";
pub(in crate::local) const FIELDS: &str = "fields";
pub(in crate::local) const HISTORY: &str = "history-without-common-panel";
pub(in crate::local) const PANEL_UNAVAILABLE: &str = "common-panel-unavailable";

/// Both endpoints of one difference, resolved once on the same publication.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::local) struct DiffIntent {
    pub(in crate::local) branch: BranchSnapshot,
    pub(in crate::local) from: At,
    pub(in crate::local) to: At,
    pub(in crate::local) principal: String,
    pub(in crate::local) net: Net,
    pub(in crate::local) panel: Option<Hash>,
}

impl DiffIntent {
    pub(in crate::local) fn read(
        node: &Node,
        check: &Check<'_, (), Intent>,
        principal: &str,
    ) -> Result<Self> {
        let bad = Code::InvalidArgument;
        let from = branch::select(check.input.get("from").ok_or(bad)?)?;
        let to = branch::select(check.input.get("to").ok_or(bad)?)?;
        let panel = check
            .input
            .get("common_panel")
            .map(|value| {
                let text = value.as_str().ok_or(bad)?;
                blake3::Hash::from_hex(text)
                    .map(|hash| *hash.as_bytes())
                    .map_err(|_| bad)
            })
            .transpose()?;
        let target = node.0.read(to).map_err(|error| checked_code(&error))?;
        let branch = target.snapshot();
        let to = target.at();
        if (to.network, to.fork) != (check.net.network_id(), check.net.fork_id()) {
            return Err(Code::WrongBranch);
        }
        // Resolve the source on the same publication as the target.
        let from = node
            .0
            .read_on(branch, from)
            .map_err(|error| checked_code(&error))?
            .at();
        if from.height > to.height {
            return Err(bad);
        }
        if to.height - from.height > MAX_DIFF_BLOCKS {
            return Err(Code::LimitExceeded);
        }
        Ok(Self {
            branch,
            from,
            to,
            principal: principal.to_owned(),
            net: check.net,
            panel,
        })
    }

    pub(in crate::local) fn read_live(&self, node: &Node) -> Result<()> {
        for at in [self.from, self.to] {
            node.0
                .read_on(self.branch, Select::At(at))
                .map_err(|error| stale(&error))?;
        }
        Ok(())
    }
}

fn stale(error: &Failure) -> Code {
    match error {
        Failure::WrongBranch => Code::StaleReference,
        error => checked_code(error),
    }
}

/// The checked Release at the read pin. The node measured its manifest
/// when it checked the release. A missing model is missing data.
fn checked_release<D>(pin: &ReadPin<'_, D>) -> Result<Release> {
    let release = pin.release();
    pin.manifest_bytes().map_err(|error| checked_code(&error))?;
    if At::from(release) != pin.at() {
        return Err(Code::Unverified);
    }
    Ok(release)
}

fn reopen<'a>(node: &'a Node, intent: &ReadIntent) -> Result<ReadPin<'a>> {
    node.0
        .read_on(intent.branch, Select::At(intent.at))
        .map_err(|error| intent.execution_error(&error))
}

pub(in crate::local) fn info(call: Start<'_>) -> Result<Value> {
    let (node, intent, _) = call.into_parts::<Node>()?;
    let pin = reopen(node, intent.read()?)?;
    Ok(super::info(checked_release(&pin)?))
}

/// One Wire<Release> per height from genesis through the selected point.
pub(in crate::local) fn versions(call: Start<'_>) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let codec = OperationCodec::new(VERSIONS)?;
    let page = node.1.page_admitted(
        &intent.principal,
        &codec,
        &input,
        &node.0,
        (intent.branch, intent.at),
        |pin, offset, count| {
            let end = pin.at().height;
            let mut items = Vec::new();
            let mut height = offset;
            while height <= end && items.len() < count {
                let at = pin.ancestor(height).map_err(|error| checked_code(&error))?;
                let point = node
                    .0
                    .read_on(pin.snapshot(), Select::At(at))
                    .map_err(|error| checked_code(&error))?;
                items.try_reserve(1).map_err(|_| Code::LimitExceeded)?;
                items.push(super::info(checked_release(&point)?));
                height += 1;
            }
            Ok(items)
        },
    )?;
    Ok(page.into_value())
}

fn text(hash: Hash) -> Value {
    Value::String(blake3::Hash::from_bytes(hash).to_hex().to_string())
}

fn entry(at: At, kind: &str, [id, account, asset]: [Hash; 3], amount: u128) -> Value {
    Value::Object(BTreeMap::from([
        ("at".into(), at_value(at)),
        ("id".into(), text(id)),
        ("kind".into(), Value::String(kind.into())),
        ("account".into(), text(account)),
        ("asset".into(), text(asset)),
        ("amount".into(), Value::String(amount.to_string())),
        ("unlock".into(), Value::Null),
    ]))
}

/// Build the ordered entries: every block in (from, to], the 02 digest
/// difference, then one history partition per rules and pool version,
/// and the common-panel status when a panel was requested.
pub(in crate::local) fn entries(node: &Node, intent: &DiffIntent) -> Result<Vec<Value>> {
    let reopen = |at| {
        node.0
            .read_on(intent.branch, Select::At(at))
            .map_err(|error| stale(&error))
    };
    let source = reopen(intent.from)?;
    let target = reopen(intent.to)?;
    let (from, to) = (checked_release(&source)?, checked_release(&target)?);
    let mut items = Vec::new();
    let mut history: BTreeMap<(Hash, Hash), u128> = BTreeMap::new();
    for height in intent.from.height + 1..=intent.to.height {
        let at = target
            .ancestor(height)
            .map_err(|error| checked_code(&error))?;
        let pin = reopen(at)?;
        let header = pin.header().ok_or(Code::Unverified)?;
        // A version 7 or 8 block keeps the ID of its checked envelope; the
        // historical BlockHeader encoding hashes version 6 only.
        let id = pin
            .header_envelope()
            .map_or_else(|| header.id(), |envelope| envelope.id());
        if id != at.block_id || header.model != pin.release().point.model {
            return Err(Code::Unverified);
        }
        let gain = u128::from(header.gain);
        let total = history.entry((header.rules, header.pool)).or_default();
        *total = total.checked_add(gain).ok_or(Code::LimitExceeded)?;
        items.try_reserve(1).map_err(|_| Code::LimitExceeded)?;
        items.push(entry(
            at,
            BLOCK,
            [header.id(), header.producer, header.model],
            gain,
        ));
    }
    let source_manifest = source.manifest().map_err(|error| checked_code(&error))?;
    let target_manifest = target.manifest().map_err(|error| checked_code(&error))?;
    let patch =
        Patch::build(from, to, &source_manifest, target_manifest).map_err(|_| Code::Unverified)?;
    items.push(entry(
        intent.to,
        FIELDS,
        [to.id(), from.id(), to.point.model],
        patch.missing().len() as u128,
    ));
    for ((rules, pool), gain) in history {
        items.push(entry(
            intent.to,
            HISTORY,
            [pool, rules, to.point.model],
            gain,
        ));
    }
    if let Some(panel) = intent.panel {
        items.push(entry(
            intent.to,
            PANEL_UNAVAILABLE,
            [panel, from.point.model, to.point.model],
            0,
        ));
    }
    Ok(items)
}

/// Freeze the entries in a job under the reader's principal. The job is
/// complete when the reply returns. Its pages are read through jobs/page.
pub(in crate::local) fn diff(call: Start<'_>) -> Result<Value> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let Intent::Diff(intent) = intent else {
        return Err(Code::Internal);
    };
    let items = entries(node, intent)?;
    let pin = node
        .0
        .read_on(intent.branch, Select::At(intent.to))
        .map_err(|error| stale(&error))?;
    let collection = Collection::new(&OperationCodec::new(DIFF)?, &input)?;
    let mut id = [0; 32];
    getrandom::fill(&mut id).map_err(|_| Code::Unavailable)?;
    let binding = JobBinding {
        id,
        net: intent.net,
        grant: None,
        hosting: Hosting::Standalone,
    };
    let caps = Caps {
        requests: 0,
        fee_cap: 0,
        spend_cap: 0,
        expiry: None,
    };
    node.7.start_collection(
        (binding, DIFF),
        &intent.principal,
        &pin,
        caps,
        1,
        collection,
    )?;
    node.7
        .finish_collection(&intent.principal, id, &node.0, &items)?;
    Ok(Value::Object(BTreeMap::from([("job_id".into(), text(id))])))
}
