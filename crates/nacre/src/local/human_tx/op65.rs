//! Human rejection of a scheduled successor on a stopped foreground node.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    process::ExitCode,
};

use nacre_codec::Hash;
use nacre_order::{
    BlockHistory, OrderParameters, Rejection,
    node::{At, Coordinator, Select},
};

use super::hex;
use crate::{
    failure::Failure,
    local::{
        branch,
        cli::{
            human_terminal, terminal_failure, wallet_allowance, wallet_failure,
            with_stopped_archive,
        },
        codec::Value,
        daemon::startup_failure,
        launcher::{self, RootKind},
        manifest::schema::Code,
        roots::Root,
        upgrades::{self, Governance},
    },
    status::{Objects, local_definition},
};

fn hash(fields: &BTreeMap<String, Value>, name: &str) -> Result<Hash, Failure> {
    let text = fields
        .get(name)
        .and_then(Value::as_str)
        .ok_or(Code::InvalidArgument)?;
    blake3::Hash::from_hex(text)
        .map(|id| *id.as_bytes())
        .map_err(|_| Code::InvalidArgument.into())
}

fn rejection_definition(root: &Root) -> Result<(Hash, OrderParameters), Failure> {
    let (bundle, table, ..) = local_definition(root)?;
    let order = OrderParameters::from_checked(&table).map_err(|_| Code::Unverified)?;
    Ok((bundle.genesis.hash(), order))
}

/// `upgrade reject <proposal> --at <At>`: confirm the full split digest of
/// the scheduled activation on the private terminal and pin it locally.
/// No ledger debit. Queued old-domain submissions are discarded, and this
/// archive no longer resumes until the split history is replayed.
pub(in crate::local) fn reject(
    data: Option<&Path>,
    fields: &BTreeMap<String, Value>,
    json: bool,
) -> Result<ExitCode, Failure> {
    let proposal = hash(fields, "proposal")?;
    let at = branch::at(fields.get("at").ok_or(Code::InvalidArgument)?)?;
    let mut terminal = human_terminal()?;
    let launcher = launcher::approved(data)?;
    let root = launcher.root(RootKind::Data)?;
    let governance = Governance::open(root)?;
    let (genesis, order) = rejection_definition(root)?;
    let decided = with_stopped_archive(&launcher, false, |node, same_archive| {
        let archived = Coordinator::<Objects>::archive_rejections(launcher.data_path(), genesis)
            .map_err(startup_failure)?;
        let (selection, review) = prepare(node, at, proposal, archived, &order)?;
        same_archive()?;
        wallet_allowance(&mut terminal)?;
        let typed = terminal
            .confirm_typed(&review, 3 * 64)
            .map_err(wallet_failure)?;
        let discarded = record(&governance, &selection, &typed, || {
            terminal.check_foreground().map_err(terminal_failure)?;
            same_archive()
        })?;
        let split = selection.last().ok_or(Code::Internal)?.clone();
        Ok((split, discarded))
    })?;
    let (decided, discarded) = decided;
    if json {
        Ok(crate::failure::success_json(r#"{"accepted":true}"#))
    } else {
        Ok(crate::failure::success(
            &format!(
                "Rejection recorded for activation {}. Discarded {discarded} queued old-domain submission(s).\n",
                decided.activation
            ),
            false,
        ))
    }
}

/// The complete split selection to pin, the archive's earlier splits and
/// then the reviewed rejection, with the review text for the terminal.
pub(in crate::local) fn prepare(
    node: &Coordinator<Objects>,
    at: At,
    proposal: Hash,
    mut archived: Vec<Rejection>,
    order: &OrderParameters,
) -> Result<(Vec<Rejection>, String), Failure> {
    let pin = node.read(Select::Head).map_err(startup_failure)?;
    let head = pin.at();
    if head != at {
        return Err(Code::StaleReference.into());
    }
    let status = node
        .upgrade_status()
        .map_err(startup_failure)?
        .filter(|status| status.proposal == proposal)
        .ok_or(Code::NotFound)?;
    if head.height.checked_add(1) != Some(status.activation) {
        return Err(Code::MissingData.into());
    }
    let (entry, _) = pin
        .upgrade_proposal(proposal)
        .map_err(startup_failure)?
        .ok_or(Code::NotFound)?;
    let used: BTreeSet<u32> = std::iter::once(0)
        .chain(std::iter::once(head.fork))
        .chain(
            archived
                .iter()
                .map(|split| upgrades::wire_fork(split.digest)),
        )
        .collect();
    let digest =
        upgrades::split_digest(head.network, head.fork, status.activation, proposal, &used)
            .ok_or(Code::LimitExceeded)?;
    let split = Rejection {
        activation: status.activation,
        parent: head.block_id,
        proposal,
        artifact: entry.proposal.artifact,
        digest,
    };
    // Check the complete selection exactly as the archive will on open.
    archived.push(split);
    BlockHistory::new(pin.genesis(), order)
        .and_then(|history| history.with_rejections(archived.clone()))
        .map_err(|_| Code::Unverified)?;
    let fork = upgrades::wire_fork(digest);
    let review = format!(
        "Reject upgrade {proposal} at activation {activation}.\n\
             Parent {parent} at height {height}.\n\
             Split digest {digest}.\n\
             Old domain: network {network} fork {old}. New domain from {activation}: \
             network {network} fork {fork}.\n\
             Pending old-domain transactions and training are discarded and never resumed \
             on this archive. Unpaid service in the old domain stays unpaid there. \
             Open tab totals need new signatures on the new domain.\n\
             This records a local decision with no ledger debit.",
        proposal = hex(proposal),
        activation = status.activation,
        parent = hex(head.block_id),
        height = head.height,
        digest = hex(digest),
        network = head.network,
        old = head.fork,
    );
    Ok((archived, review))
}

/// Pin the reviewed `selection` from [`prepare`]. The typed digest confirms
/// its last split, the new rejection.
pub(in crate::local) fn record(
    governance: &Governance,
    selection: &[Rejection],
    typed: &str,
    recheck: impl FnOnce() -> Result<(), Failure>,
) -> Result<usize, Failure> {
    let split = selection.last().ok_or(Code::Internal)?;
    upgrades::check_typed_digest(typed, split.digest)?;
    recheck()?;
    // Pin the decision while the stopped archive's writer lock is still held.
    Ok(governance.record_rejection(selection)?)
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;

    use nacre_codec::Network;
    use nacre_model::Profile;

    use super::*;
    use crate::local::{
        fixture_daemon::fixture::{TempTree, copy_tokenizer},
        founding_home,
        upgrades::split_digest,
    };

    #[test]
    fn founding_rejection_loads_order_for_split_review() {
        let tree = TempTree::new();
        let inputs = tree.0.join(crate::status::INITIAL_INPUTS);
        fs::create_dir(&inputs).unwrap();
        let network = Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap();
        let bundle =
            founding_home::write_founding_definition(&inputs, network, Profile::NacreTiny, |dir| {
                fs::create_dir(dir).unwrap()
            });
        copy_tokenizer(&inputs);
        let root = Root::approve_data(tree.0.to_str().unwrap()).unwrap();

        let (genesis, order) = rejection_definition(&root).unwrap();
        assert_eq!(genesis, bundle.genesis.hash());
        assert!(order.is_founding());
        assert_eq!(order.hash(), bundle.genesis.parameters);

        let activation = 10_081;
        let proposal = [42; 32];
        let digest =
            split_digest(network.id(), 0, activation, proposal, &BTreeSet::from([0])).unwrap();
        let split = Rejection {
            activation,
            parent: [43; 32],
            proposal,
            artifact: None,
            digest,
        };
        assert!(
            BlockHistory::new(&bundle.genesis, &order)
                .and_then(|history| history.with_rejections(vec![split]))
                .is_ok()
        );
    }
}
