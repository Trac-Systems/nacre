use super::*;
use crate::node::{package::Copies, replay::ReplayBounds};
use std::io::{self, Read};

impl<S: CatalogSource, D: Clone> Coordinator<S, D> {
    /// Assemble the exact inputs of a child of a checked block: the published
    /// head, a checked staging leaf or an interior block of a checked branch.
    /// A fork may replace any descendant of the checkpoint, and selection
    /// compares it by work (06 Finality and recovery), so an interior parent
    /// is read through its own prefix, as staging reads it. A child that is
    /// already checked below a leaf is stale: its cursor has advanced. Each
    /// opener call receives the owner hash context and ID and must start at
    /// byte zero.
    ///
    /// The read allowance is debited for returned bytes and one credit per
    /// successful EOF probe, including on failure. The other allowances bound
    /// retained wire bytes and the package part buffer for this call.
    /// The caller can submit a successful result to `stage` for full replay.
    ///
    /// A child at a scheduled outcome is read under the checked parent's
    /// decision (10 §4 Scheduled outcome blocks): the configured rejection
    /// or the locked proposal's retained or successor rules, with the
    /// transition replay bounds. An outcome this software cannot check is
    /// [`Failure::Unsupported`].
    pub fn assemble_package<R: Read>(
        &self,
        parent: Hash,
        child: Hash,
        read_bytes: &mut u64,
        retained_bytes: u64,
        scratch_bytes: u64,
        mut open: impl FnMut(HashContext, Hash) -> io::Result<R>,
    ) -> Result<BlockInput> {
        self.running()?;
        if self.excluded.contains(&parent) || self.excluded.contains(&child) {
            return Err(Failure::WrongBranch);
        }
        let state = &self.nodes.get(&parent).ok_or(Failure::Pending)?.state;
        let prefix;
        let order = if parent == self.published.tip.release.block_id {
            self.selected_order()?
        } else if let Some(cursor) = self.cursors.get(&parent) {
            cursor
        } else if self.nodes.contains_key(&child) {
            return Err(Failure::StaleCursor);
        } else {
            // The same bound as staging this child: one copy of the
            // branch history up to the parent.
            let height = state.release.point.height;
            let bytes = self
                .history_containing(parent, height)?
                .clone_capacity_bytes();
            capacity::MemoryAllowance::sample(self.env.capacity_source.as_ref())?.reserve(bytes)?;
            prefix = self.prefix(parent)?;
            &prefix
        };
        let mut copies = Copies::new(
            |object: crate::node::package::Object| {
                let (kind, id) = object.key();
                open(kind, id)
            },
            read_bytes,
            retained_bytes,
            scratch_bytes,
        );
        let (envelope, bytes) = copies.header(child, &state.rules)?;
        // A coverage page's supplement is the target's difference to the
        // parent model.
        let parent_model = || Ok(self.env.store.read_manifest(state.release.point.model)?);
        let header = envelope.fields();
        let (net, rejection) = self.env.domain(order, state)?;
        if header.parent != parent
            || order.tip_id() != parent
            || state.ledger.height().checked_add(1) != Some(header.height)
            || header.network != order.network()
            || header.genesis != order.genesis_id()
        {
            return Err(Failure::WrongBranch);
        }
        let due = state.upgrades.due(header.height);
        if rejection.is_none() && due.is_none() {
            if header.rules != order.active().rules {
                return Err(Failure::Unsupported);
            }
            if header.fork != net.fork_id() {
                return Err(Failure::WrongBranch);
            }
            require(
                header.parameters == state.rules.order.hash()
                    && header.pool == order.active().pool
                    && header.guards == order.active().guards,
                "block domain",
            )?;
            let bounds = ReplayBounds::new(order, state, false)?;
            return copies.package_against(
                &envelope,
                bytes,
                &state.rules,
                &bounds.starts,
                bounds.body(false),
                false,
                parent_model,
            );
        }
        // 10 §5: resolve the selected domain before reading any authority.
        if header.fork != net.fork_id() {
            return Err(Failure::WrongBranch);
        }
        let active = order.active();
        let retained = (
            &*state.rules,
            (
                active.rules,
                active.parameters.hash(),
                active.pool,
                active.guards,
            ),
        );
        // The checked parent fixes the possible outcomes: a configured
        // rejection and a failure keep the prior rules, success installs the
        // locked successor. Replay recomputes which one applies.
        let ((rules, domain), migration) = match due.filter(|_| rejection.is_none()) {
            None => (retained, false),
            Some(live) if !live.supported() => return Err(Failure::Unsupported),
            Some(live) => {
                let definition = live.successor_definition();
                let migration = live.capacity_candidate().is_some();
                if header.rules == definition.hash() {
                    let successor = live.capacity_rules();
                    let fields = (
                        definition.hash(),
                        successor.order.hash(),
                        definition.pool,
                        definition.guards,
                    );
                    ((successor, fields), migration)
                } else {
                    // A failed migration still carries its comparison rows.
                    (retained, migration && header.item_count != 0)
                }
            }
        };
        require(
            (header.rules, header.parameters, header.pool, header.guards) == domain,
            "block domain",
        )?;
        let bounds = ReplayBounds::new(order, state, true)?;
        copies.package_against(
            &envelope,
            bytes,
            rules,
            &bounds.starts,
            bounds.body(migration),
            true,
            parent_model,
        )
    }
}
