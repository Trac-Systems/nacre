//! The coverage step of a founding height (16 Coverage and availability,
//! Settlement and continuity steps 3 and 4). The optional page and every
//! listed child are checked against the **parent** coverage and the post-Tx
//! roster. Their checked prefixes are recorded once by maximum, and the
//! first clearing edit is recognized from the verified sequence. The
//! journal posts 37 and the repair order with the landing.

use nacre_codec::Hash;
use nacre_ledger::{ClearingInput, CoverageTest, HeightJournal};

use super::{
    CoverageKey, CoverageWrites, Page, Roster, SafetyRunner, SafetyTest, Supplement, Tail,
    TestPrice, check_page, tail,
};
use crate::node::regular::founding;
use crate::node::{Failure, Result, require};

/// The target tokenizer and scorer of every coverage key at this height.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Interpreters {
    pub tokenizer: Hash,
    pub scorer: Hash,
}

impl Interpreters {
    pub fn key(&self, model: Hash) -> CoverageKey {
        CoverageKey::new(model, self.tokenizer, self.scorer)
    }
}

/// A listed page with its verified supplement and the prices of its layout.
#[derive(Clone, Copy, Debug)]
pub struct ListedPage<'a> {
    pub page: &'a Page,
    pub supplement: &'a Supplement,
    pub price: TestPrice,
}

/// One listed child: its signed terms, its verified measurements at the
/// real prefix and A on its loaded layout. Its permanent-test bit is
/// derived here, never taken from the producer.
#[derive(Clone, Copy, Debug)]
pub struct Child {
    pub signed: founding::Signed,
    pub measured: founding::Measured,
    pub job: u128,
}

/// The listed sequence of an improvement or standalone repair.
#[derive(Clone, Copy, Debug)]
pub struct Edits<'a> {
    pub context: founding::Context,
    pub children: &'a [Child],
}

/// The checked coverage of one height.
#[derive(Debug)]
pub struct Covered {
    /// The landing effects when edits were listed.
    pub effects: Option<founding::Effects>,
    /// One cold L, A per page test and the replacement positions.
    pub page_work: u128,
    /// A per uncovered test on every child.
    pub tail_work: u128,
    /// The recorded prefixes, merged by maximum.
    pub writes: CoverageWrites,
}

/// Check the page and the listed children of one height and record the
/// result on the journal. `resolve` rebuilds a stored permanent test (32)
/// from its canonical Proof. Any listed shortfall, unsafe page, failing
/// child or other listed miss makes the block invalid; nothing is retained
/// then, and the roster keeps its post-Tx status.
pub fn cover(
    journal: &mut HeightJournal<'_>,
    roster: &mut Roster,
    resolve: impl FnMut(u64, &CoverageTest) -> Result<SafetyTest>,
    interpreters: Interpreters,
    page: Option<ListedPage<'_>>,
    edits: Option<Edits<'_>>,
    runner: &mut impl SafetyRunner,
) -> Result<Covered> {
    // Post-transaction N, including tests adjudicated in this block.
    roster.sync(journal.ledger(), resolve)?;
    let status = roster.status();
    let result = check(journal, roster, interpreters, page, edits, runner);
    if result.is_err() {
        roster.undo(super::RosterUndo {
            status,
            appended: false,
        });
    }
    result
}

fn check(
    journal: &mut HeightJournal<'_>,
    roster: &mut Roster,
    interpreters: Interpreters,
    page: Option<ListedPage<'_>>,
    edits: Option<Edits<'_>>,
    runner: &mut impl SafetyRunner,
) -> Result<Covered> {
    // Coverage is read from the parent: neither height-start events nor Tx
    // write 34, and a simultaneous page cannot help a landing.
    let parent = journal.effective_parent();
    let mut writes = CoverageWrites::default();
    let mut page_work = 0;
    if let Some(listed) = page {
        let proposed = check_page(
            roster,
            parent,
            interpreters.key(listed.page.model),
            listed.page,
            listed.supplement,
            listed.price,
            runner,
        )?;
        writes.propose(proposed.key, proposed.through);
        page_work = proposed.work;
    }
    let mut tail_work = 0u128;
    let mut effects = None;
    if let Some(edits) = edits {
        require(
            edits.context.height == journal.height(),
            "landing coverage height",
        )?;
        let mut listed = Vec::with_capacity(edits.children.len());
        for child in edits.children {
            let key = interpreters.key(child.measured.after);
            let (pass, proposed) = match tail(roster, parent, key, child.job, runner)? {
                Tail::Shortfall { .. } => {
                    return Err(Failure::Invalid("listed coverage shortfall"));
                }
                Tail::Checked { pass, proposed } => (pass, proposed),
            };
            tail_work = tail_work
                .checked_add(proposed.work)
                .ok_or(Failure::Invalid("tail work"))?;
            if pass {
                writes.propose(proposed.key, proposed.through);
            }
            listed.push(founding::Listed {
                signed: child.signed,
                measured: founding::Measured {
                    tests_pass: pass,
                    ..child.measured
                },
            });
        }
        // A failing child is a listed miss: the block is invalid.
        let landed = founding::settle(edits.context, &listed, roster)
            .map_err(|founding::Miss(reason)| Failure::Invalid(reason))?;
        effects = Some(landed);
    }
    for (key, through) in writes.iter() {
        journal.record_coverage(key.ledger_key(), through)?;
    }
    if let Some(fact) = effects.as_ref().and_then(|effects| effects.clearing) {
        journal.set_clearing(ClearingInput {
            commit: fact.commit,
            episode: fact.episode,
            before: fact.before,
            after: fact.after,
            count: fact.count,
            quality: fact.quality,
        })?;
    }
    Ok(Covered {
        effects,
        page_work,
        tail_work,
        writes,
    })
}

#[cfg(test)]
pub(crate) mod tests;
