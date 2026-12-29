//! Release eligibility after behavior findings, stable release selection and
//! the protected service bands shared by discovery, review, checking, filing
//! and ledger adjudication.
//!
//! Every checked block owns one root of a persistent ordered index of
//! eligible heights. Undo and reads at a past anchor use the root that was
//! current at that block. A root is local derived state and no ledger proof.

use std::sync::Arc;

use nacre_codec::Hash;
use nacre_ledger::{Receipt, SettledLedger};

use super::{Result, Snapshot, require};

/// Default and shortest wait before a release serves as stable.
pub const STABLE_WAIT: u64 = 2016;
/// Longest configurable wait.
pub const LONGEST_WAIT: u64 = 4032;
/// Anchors within this many heights of a release hold recent rights, and a
/// filing must follow its deadline anchor within this many heights.
pub const SERVICE_WINDOW: u64 = 16;

/// Missing service history, distinct from an invalid claim.
pub(super) const MISSING_SERVICE: nacre_codec::Error =
    nacre_codec::Error::InvalidValue("missing-data");

/// New associations and the settled outstanding status at the end of the
/// child of `parent`: the earliest target height of the associations
/// recorded at this height and the end-of-height counters. Settlement
/// derives both from the checked ledger without scanning the roster.
pub(super) fn settled_findings(
    _parent: &Hash,
    ledger: &SettledLedger,
    _receipts: &[Receipt],
) -> (Option<u64>, BehaviorStatus) {
    #[cfg(test)]
    if let Some(found) = tests::injected(_parent) {
        return found;
    }
    let behavior = ledger.behavior();
    (
        ledger.finding_target(),
        BehaviorStatus {
            count: behavior.count,
            cleared_through: behavior.cleared_through,
            open_since: behavior.open_since,
        },
    )
}

/// The number of test jobs reserved beside the anchor's panels. Founding
/// capacity reserves four even before any tests enter the roster. Service
/// adjudication prices them on the verified anchor layout.
pub(super) fn test_reserve<D>(snapshot: &Snapshot<D>) -> u128 {
    if snapshot.rules.terms.safety().is_some() {
        4
    } else {
        0
    }
}

/// Only the founding catalog, which fixes the longest wait, protects
/// stable service. Earlier networks keep the recent-only predicate.
pub(super) fn protects_stable(rules: &super::Rules) -> bool {
    rules.table.value(14, "StableMax") == Some(u128::from(LONGEST_WAIT))
}

impl<D> Snapshot<D> {
    pub(super) fn service_price(&self, rules: &super::Rules) -> Result<u128> {
        self.service_history
            .first()
            .ok_or(super::Failure::Pending)?
            .budget_price(
                self.release.point.height,
                &self.services,
                protects_stable(rules),
            )
    }

    /// The band rules of this anchor's origin profile.
    pub(super) fn bands(&self) -> Bands<'_> {
        if protects_stable(&self.rules) {
            Bands::Protected(&self.eligibility)
        } else {
            Bands::RecentOnly
        }
    }

    pub(super) fn eligibility(&self) -> &Eligibility {
        &self.eligibility
    }
}

/// Keys below 2^LEAF_LEVEL share one bitmap leaf.
const LEAF_LEVEL: u32 = 6;
const LEVELS: u32 = 64;

/// Settled outstanding behavior counters at the end of one height.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BehaviorStatus {
    pub count: u64,
    pub cleared_through: u64,
    pub open_since: Option<u64>,
}

impl BehaviorStatus {
    pub fn open(&self) -> bool {
        self.open_since.is_some()
    }
}

#[derive(Debug)]
enum Node {
    /// Greatest key below this node and the two halves of its range.
    Branch {
        max: u64,
        children: [Option<Arc<Node>>; 2],
    },
    /// Presence of the 64 keys starting at the leaf base.
    Leaf { bits: u64 },
}

impl Node {
    fn max(&self, base: u64) -> u64 {
        match self {
            Self::Branch { max, .. } => *max,
            Self::Leaf { bits } => base + u64::from(63 - bits.leading_zeros()),
        }
    }
}

fn half(level: u32) -> u64 {
    1 << (level - 1)
}

fn level_for(key: u64) -> u32 {
    (LEVELS - key.leading_zeros()).max(LEAF_LEVEL)
}

/// Persistent ordered set of eligible heights. Each operation follows at
/// most 64 levels of one path, copies only that path and shares every
/// untouched subtree with the previous root.
#[derive(Clone, Debug, Default)]
pub struct Eligibility {
    root: Option<Arc<Node>>,
    // The root covers keys below 2^level.
    level: u32,
}

impl Eligibility {
    /// Genesis is eligible.
    pub fn genesis() -> Self {
        Self::default()
            .appended(0)
            .expect("empty index accepts genesis")
    }

    /// Greatest eligible height.
    pub fn last(&self) -> Option<u64> {
        self.root.as_ref().map(|root| root.max(0))
    }

    pub fn contains(&self, key: u64) -> bool {
        self.predecessor(key) == Some(key)
    }

    /// Greatest eligible height at or below `key`.
    pub fn predecessor(&self, key: u64) -> Option<u64> {
        let mut node = self.root.as_deref()?;
        let (mut level, mut base, mut candidate) = (self.level, 0u64, None);
        loop {
            let max = node.max(base);
            if max <= key {
                return Some(max);
            }
            // Here base <= key < max, so the key is inside this range.
            match node {
                Node::Leaf { bits } => {
                    let offset = key - base;
                    let below = bits & (u64::MAX >> (63 - offset));
                    return match below {
                        0 => candidate,
                        bits => Some(base + u64::from(63 - bits.leading_zeros())),
                    };
                }
                Node::Branch { children, .. } => {
                    let half = half(level);
                    level -= 1;
                    if key - base >= half {
                        if let Some(left) = &children[0] {
                            candidate = Some(left.max(base));
                        }
                        base += half;
                        match &children[1] {
                            Some(right) => node = right,
                            None => return candidate,
                        }
                    } else {
                        match &children[0] {
                            Some(left) => node = left,
                            None => return candidate,
                        }
                    }
                }
            }
        }
    }

    /// Remove every height at or above `from`.
    pub fn truncated(&self, from: u64) -> Self {
        fn cut(node: &Arc<Node>, level: u32, base: u64, from: u64) -> Option<Arc<Node>> {
            if from <= base {
                return None;
            }
            if node.max(base) < from {
                return Some(node.clone());
            }
            match &**node {
                Node::Leaf { bits } => {
                    let kept = bits & ((1u64 << (from - base)) - 1);
                    (kept != 0).then(|| Arc::new(Node::Leaf { bits: kept }))
                }
                Node::Branch { children, .. } => {
                    let half = half(level);
                    let [left, right] = children;
                    let (left, right) = if from - base > half {
                        let right = right
                            .as_ref()
                            .and_then(|right| cut(right, level - 1, base + half, from));
                        (left.clone(), right)
                    } else {
                        let left = left
                            .as_ref()
                            .and_then(|left| cut(left, level - 1, base, from));
                        (left, None)
                    };
                    let max = match (&left, &right) {
                        (_, Some(right)) => right.max(base + half),
                        (Some(left), None) => left.max(base),
                        (None, None) => return None,
                    };
                    Some(Arc::new(Node::Branch {
                        max,
                        children: [left, right],
                    }))
                }
            }
        }
        let root = self
            .root
            .as_ref()
            .and_then(|root| cut(root, self.level, 0, from));
        Self {
            level: if root.is_some() { self.level } else { 0 },
            root,
        }
    }

    /// Add a height above every eligible height.
    pub fn appended(&self, key: u64) -> Result<Self> {
        fn insert(node: Option<&Arc<Node>>, level: u32, base: u64, key: u64) -> Arc<Node> {
            if level == LEAF_LEVEL {
                let bits = match node.map(|node| &**node) {
                    Some(Node::Leaf { bits }) => *bits,
                    _ => 0,
                };
                return Arc::new(Node::Leaf {
                    bits: bits | 1 << (key - base),
                });
            }
            let mut children = match node.map(|node| &**node) {
                Some(Node::Branch { children, .. }) => children.clone(),
                _ => [None, None],
            };
            let half = half(level);
            let (side, base) = if key - base >= half {
                (1, base + half)
            } else {
                (0, base)
            };
            children[side] = Some(insert(children[side].as_ref(), level - 1, base, key));
            Arc::new(Node::Branch { max: key, children })
        }
        require(
            self.last().is_none_or(|last| last < key),
            "eligible height order",
        )?;
        let mut grown = self.clone();
        let level = level_for(key);
        if grown.root.is_none() {
            grown.level = level;
        }
        while grown.level < level {
            let max = grown.last().expect("nonempty index");
            grown.root = grown.root.map(|root| {
                Arc::new(Node::Branch {
                    max,
                    children: [Some(root), None],
                })
            });
            grown.level += 1;
        }
        grown.root = Some(insert(grown.root.as_ref(), grown.level, 0, key));
        Ok(grown)
    }

    /// Eligibility at the end of `height` from the parent's index: one cut
    /// for the earliest target height of the new associations recorded at
    /// this height, then an append when no behavior episode is open.
    pub fn advance(&self, height: u64, cut: Option<u64>, status: BehaviorStatus) -> Result<Self> {
        require(
            self.last().is_none_or(|last| last < height),
            "eligible height order",
        )?;
        let index = match cut {
            Some(target) => {
                require(target < height, "same-height association target")?;
                self.truncated(target)
            }
            None => self.clone(),
        };
        if status.open() {
            Ok(index)
        } else {
            index.appended(height)
        }
    }

    /// Maximal runs of consecutive eligible heights in increasing order.
    pub fn intervals(&self) -> Vec<(u64, u64)> {
        fn visit(node: &Node, level: u32, base: u64, runs: &mut Vec<(u64, u64)>) {
            match node {
                Node::Leaf { bits } => {
                    // Clear each run in place so every bit keeps its offset
                    // from the leaf base.
                    let mut bits = *bits;
                    while bits != 0 {
                        let start = bits.trailing_zeros();
                        let length = (bits >> start).trailing_ones();
                        let (first, last) = (
                            base + u64::from(start),
                            base + u64::from(start + length - 1),
                        );
                        match runs.last_mut() {
                            Some(run) if run.1 + 1 == first => run.1 = last,
                            _ => runs.push((first, last)),
                        }
                        // Here 1 <= length <= 64 - start.
                        bits &= !((u64::MAX >> (64 - length)) << start);
                    }
                }
                Node::Branch { children, .. } => {
                    for (side, child) in children.iter().enumerate() {
                        if let Some(child) = child {
                            let base = base + side as u64 * half(level);
                            visit(child, level - 1, base, runs);
                        }
                    }
                }
            }
        }
        let mut runs = Vec::new();
        if let Some(root) = &self.root {
            visit(root, self.level, 0, &mut runs);
        }
        runs
    }

    /// Upper bound of the new local bytes one advance retains: the cut
    /// path, any intermediate levels added for the appended height and the
    /// appended path. Together they stay within two full paths.
    pub const fn advance_bytes() -> u128 {
        let node = size_of::<Node>() + 2 * size_of::<usize>();
        (2 * (LEVELS - LEAF_LEVEL + 1) as usize * node) as u128
    }
}

impl PartialEq for Eligibility {
    fn eq(&self, other: &Self) -> bool {
        self.intervals() == other.intervals()
    }
}

impl Eq for Eligibility {}

/// Why no stable release can be returned.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StableRefusal {
    /// The configured wait is outside [2016, 4032].
    Wait,
    /// The tip is below the wait.
    Young,
    /// No eligible height at or below tip minus wait.
    Absent,
    /// The selected release or its canonical data is not verifiably held.
    Missing,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Unavailable {
    pub reason: StableRefusal,
    /// First tip height that can return a release on this branch.
    pub earliest: Option<u64>,
    /// The exact selection when only its data is missing.
    pub height: Option<u64>,
}

impl Unavailable {
    fn new(reason: StableRefusal) -> Self {
        Self {
            reason,
            earliest: None,
            height: None,
        }
    }

    pub fn missing(height: u64) -> Self {
        Self {
            height: Some(height),
            ..Self::new(StableRefusal::Missing)
        }
    }
}

pub fn valid_wait(wait: u64) -> bool {
    (STABLE_WAIT..=LONGEST_WAIT).contains(&wait)
}

/// Greatest eligible height at or below tip minus wait, as known at the tip.
/// No age cutoff applies.
pub fn stable(
    eligibility: &Eligibility,
    tip: u64,
    wait: u64,
) -> std::result::Result<u64, Unavailable> {
    if !valid_wait(wait) {
        return Err(Unavailable::new(StableRefusal::Wait));
    }
    let Some(through) = tip.checked_sub(wait) else {
        return Err(Unavailable {
            earliest: Some(wait),
            ..Unavailable::new(StableRefusal::Young)
        });
    };
    eligibility
        .predecessor(through)
        .ok_or(Unavailable::new(StableRefusal::Absent))
}

/// The two disjoint protected service bands at one anchor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceBand {
    Recent,
    Stable,
}

/// The rule set of an anchor's origin profile.
#[derive(Clone, Copy, Debug)]
pub enum Bands<'a> {
    /// Earlier networks keep the recent-only predicate on every release.
    RecentOnly,
    /// Eligibility as known at the anchor.
    Protected(&'a Eligibility),
}

/// The band of a listed release of height `release` at anchor height
/// `anchor`. None means nonmembership.
pub fn band(bands: Bands<'_>, anchor: u64, release: u64) -> Option<ServiceBand> {
    if release <= anchor && anchor - release < SERVICE_WINDOW {
        return Some(ServiceBand::Recent);
    }
    let Bands::Protected(eligibility) = bands else {
        return None;
    };
    let newest = anchor.checked_sub(STABLE_WAIT)?;
    let oldest = anchor.saturating_sub(LONGEST_WAIT);
    let inside = (oldest..=newest).contains(&release) && eligibility.contains(release);
    let fallback = anchor >= LONGEST_WAIT && eligibility.predecessor(oldest) == Some(release);
    (inside || fallback).then_some(ServiceBand::Stable)
}

/// Last filing height that may charge the provider for a request of the
/// given band. Every filing is also strictly after the anchor.
pub fn deadline(anchor: u64, release: u64, band: ServiceBand) -> Option<u64> {
    match band {
        ServiceBand::Stable => anchor.checked_add(SERVICE_WINDOW),
        ServiceBand::Recent => release.checked_add(SERVICE_WINDOW),
    }
}

/// Every distinct stable choice at an anchor, newest first: the eligible
/// heights in [max(0, s-4032), s-2016] and, when s >= 4032, the latest
/// eligible height at or below s-4032. At most 2017 heights.
pub fn stable_choices(eligibility: &Eligibility, anchor: u64) -> Vec<u64> {
    let Some(newest) = anchor.checked_sub(STABLE_WAIT) else {
        return Vec::new();
    };
    let oldest = anchor.saturating_sub(LONGEST_WAIT);
    let mut choices = Vec::new();
    let mut next = eligibility.predecessor(newest);
    while let Some(height) = next {
        choices.push(height);
        if height <= oldest {
            break;
        }
        next = height
            .checked_sub(1)
            .and_then(|below| eligibility.predecessor(below));
    }
    choices
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::collections::BTreeMap;

    type Finding = (Option<u64>, BehaviorStatus);

    static INJECTED: std::sync::Mutex<BTreeMap<Hash, Finding>> =
        std::sync::Mutex::new(BTreeMap::new());

    /// Record the settled findings of the child of `parent` for replay.
    pub(in crate::node) fn inject(parent: Hash, cut: Option<u64>, status: BehaviorStatus) {
        INJECTED.lock().unwrap().insert(parent, (cut, status));
    }

    pub(super) fn injected(parent: &Hash) -> Option<Finding> {
        INJECTED.lock().unwrap().get(parent).copied()
    }

    /// Whether a filing at `filing` falls inside the band's single deadline.
    fn files_in_time(anchor: u64, release: u64, band: ServiceBand, filing: u64) -> bool {
        release <= anchor
            && anchor < filing
            && deadline(anchor, release, band).is_some_and(|last| filing <= last)
    }

    /// One branch of end-of-height indices with cuts by filing height and
    /// the heights whose end status has an open episode.
    struct Branch {
        roots: Vec<Eligibility>,
    }

    impl Branch {
        fn build(through: u64, cuts: &[(u64, u64)], open: &[(u64, u64)]) -> Self {
            let cuts: BTreeMap<_, _> = cuts.iter().copied().collect();
            let mut roots = vec![Eligibility::genesis()];
            for height in 1..=through {
                let status = BehaviorStatus {
                    open_since: open
                        .iter()
                        .find(|(start, end)| (*start..=*end).contains(&height))
                        .map(|(start, _)| *start),
                    ..BehaviorStatus::default()
                };
                let next = roots[height as usize - 1]
                    .advance(height, cuts.get(&height).copied(), status)
                    .unwrap();
                roots.push(next);
            }
            Self { roots }
        }

        fn at(&self, height: u64) -> &Eligibility {
            &self.roots[height as usize]
        }

        fn stable(&self, tip: u64, wait: u64) -> std::result::Result<u64, Unavailable> {
            stable(self.at(tip), tip, wait)
        }
    }

    #[test]
    fn index_matches_sorted_set() {
        let mut keys = std::collections::BTreeSet::new();
        let mut index = Eligibility::default();
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = 0u64;
        for step in 0..3000u64 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            if state.is_multiple_of(7) && !keys.is_empty() {
                let from = *keys.iter().nth((state as usize / 7) % keys.len()).unwrap();
                keys.retain(|&k| k < from);
                index = index.truncated(from);
            } else {
                next += 1 + state % 90;
                keys.insert(next);
                index = index.appended(next).unwrap();
            }
            if step.is_multiple_of(500) {
                for probe in 0..=next + 2 {
                    let expected = keys.range(..=probe).next_back().copied();
                    assert_eq!(index.predecessor(probe), expected);
                }
                let mut runs: Vec<(u64, u64)> = Vec::new();
                for &key in &keys {
                    match runs.last_mut() {
                        Some(run) if run.1 + 1 == key => run.1 = key,
                        _ => runs.push((key, key)),
                    }
                }
                assert_eq!(index.intervals(), runs);
            }
            assert_eq!(index.last(), keys.last().copied());
        }
        let wide = Eligibility::genesis()
            .appended(u64::MAX - 1)
            .unwrap()
            .appended(u64::MAX)
            .unwrap();
        assert_eq!(wide.predecessor(u64::MAX - 2), Some(0));
        assert_eq!(wide.predecessor(u64::MAX), Some(u64::MAX));
        assert_eq!(
            wide.intervals(),
            [(0, 0), (u64::MAX - 1, u64::MAX)].as_slice()
        );
        assert_eq!(wide.truncated(1).intervals(), [(0, 0)].as_slice());
        assert!(matches!(
            wide.appended(5),
            Err(super::super::Failure::Invalid("eligible height order"))
        ));
        assert_eq!(wide.truncated(0).last(), None);
    }

    #[test]
    fn stable_wait_and_genesis_boundaries() {
        let branch = Branch::build(4033, &[], &[]);
        let young = branch.stable(2015, STABLE_WAIT).unwrap_err();
        assert_eq!(young.reason, StableRefusal::Young);
        assert_eq!(young.earliest, Some(2016));
        assert_eq!(branch.stable(2016, STABLE_WAIT), Ok(0));
        assert_eq!(branch.stable(4032, STABLE_WAIT), Ok(2016));
        assert_eq!(branch.stable(4032, LONGEST_WAIT), Ok(0));
        assert_eq!(branch.stable(4033, LONGEST_WAIT), Ok(1));
        for wait in [2015, 4033, 0, u64::MAX] {
            assert_eq!(
                branch.stable(4033, wait).unwrap_err().reason,
                StableRefusal::Wait
            );
        }
        let none = Eligibility::default();
        assert_eq!(
            stable(&none, 5000, STABLE_WAIT).unwrap_err().reason,
            StableRefusal::Absent
        );
    }

    #[test]
    fn unsafe_live_finding_cuts_batch_and_keeps_fallback() {
        // A,B,C land at 200 and the first win against B files at 2216
        // while the live baseline is still unsafe.
        let branch = Branch::build(4300, &[(2216, 200)], &[(2216, 4300)]);
        assert_eq!(branch.at(2215).intervals(), [(0, 2215)].as_slice());
        assert_eq!(branch.at(2216).intervals(), [(0, 199)].as_slice());
        assert!(!branch.at(2216).contains(2216));
        assert_eq!(branch.stable(2216, STABLE_WAIT), Ok(199));
        assert_eq!(branch.stable(4300, STABLE_WAIT), Ok(199));

        // The same proof with a live baseline already clean.
        let clean = Branch::build(4232, &[(2216, 200)], &[]);
        assert_eq!(clean.at(2216).intervals(), [(0, 199), (2216, 2216)]);
        assert_eq!(clean.stable(4231, STABLE_WAIT), Ok(199));
        assert_eq!(clean.stable(4232, STABLE_WAIT), Ok(2216));
    }

    #[test]
    fn clearing_qualifies_only_after_the_wait() {
        let branch = Branch::build(6262, &[(2216, 200)], &[(2216, 2229)]);
        assert_eq!(branch.at(2230).intervals(), [(0, 199), (2230, 2230)]);
        assert_eq!(branch.stable(4245, STABLE_WAIT), Ok(199));
        assert_eq!(branch.stable(4246, STABLE_WAIT), Ok(2230));
        assert_eq!(branch.stable(6261, LONGEST_WAIT), Ok(199));
        assert_eq!(branch.stable(6262, LONGEST_WAIT), Ok(2230));
    }

    #[test]
    fn nested_cuts_restore_on_undo() {
        let cuts = [(2216, 200), (2240, 210), (2250, 150)];
        let branch = Branch::build(2250, &cuts, &[(2216, 2229)]);
        assert_eq!(branch.at(2239).intervals(), [(0, 199), (2230, 2239)]);
        assert_eq!(branch.at(2240).intervals(), [(0, 199), (2240, 2240)]);
        assert_eq!(branch.at(2249).intervals(), [(0, 199), (2240, 2249)]);
        assert_eq!(branch.at(2250).intervals(), [(0, 149), (2250, 2250)]);

        // Undo the second cut, then the first: each prior root is intact.
        let undone = &branch.roots[..2250];
        assert_eq!(undone[2249].intervals(), [(0, 199), (2240, 2249)]);
        let undone = &undone[..2240];
        assert_eq!(undone[2239].intervals(), [(0, 199), (2230, 2239)]);

        // A replacement suffix from the same ancestor rebuilds the same set.
        let replay = undone[2239]
            .advance(2240, Some(210), BehaviorStatus::default())
            .unwrap();
        assert_eq!(replay, branch.roots[2240]);
        // No deleted height reenters on clearance.
        assert!(!branch.at(2250).contains(2216));
        assert!(!branch.at(2250).contains(200));
    }

    #[test]
    fn fallback_older_than_four_weeks() {
        let branch = Branch::build(9000, &[(2216, 200)], &[(2216, 9000)]);
        assert_eq!(branch.stable(9000, STABLE_WAIT), Ok(199));
        assert_eq!(branch.stable(9000, LONGEST_WAIT), Ok(199));
        let at = Bands::Protected(branch.at(9000));
        assert_eq!(band(at, 9000, 199), Some(ServiceBand::Stable));
        assert_eq!(band(at, 9000, 198), None);
        assert_eq!(stable_choices(branch.at(9000), 9000), [199]);
        // A later clearing leaves the old fallback as the unique choice
        // until the new release ages into the band.
        let cleared = Branch::build(9000, &[(2216, 200)], &[(2216, 8999)]);
        assert_eq!(stable_choices(cleared.at(9000), 9000), [199]);
        assert_eq!(cleared.stable(9000, STABLE_WAIT), Ok(199));
    }

    #[test]
    fn stable_anchor_sixteen_then_expired() {
        let branch = Branch::build(6000, &[], &[]);
        let at = Bands::Protected(branch.at(6000));
        assert_eq!(branch.stable(6000, STABLE_WAIT), Ok(3984));
        for r in [1968, 1969, 3983, 3984] {
            assert_eq!(band(at, 6000, r), Some(ServiceBand::Stable), "{r}");
        }
        for r in [1967, 3985, 5984] {
            assert_eq!(band(at, 6000, r), None, "{r}");
        }
        for r in [5985, 5990, 6000] {
            assert_eq!(band(at, 6000, r), Some(ServiceBand::Recent), "{r}");
        }
        assert_eq!(band(at, 6000, 6001), None);
        let choices = stable_choices(branch.at(6000), 6000);
        assert_eq!(choices.len(), 2017);
        assert_eq!((choices[0], choices[2016]), (3984, 1968));

        let stable_band = ServiceBand::Stable;
        assert!(!files_in_time(6000, 3984, stable_band, 6000));
        assert!(files_in_time(6000, 3984, stable_band, 6001));
        assert!(files_in_time(6000, 3984, stable_band, 6016));
        assert!(!files_in_time(6000, 3984, stable_band, 6017));
        let recent = ServiceBand::Recent;
        assert!(files_in_time(6000, 5990, recent, 6006));
        assert!(!files_in_time(6000, 5990, recent, 6007));
        // Earlier networks keep the recent-only predicate.
        assert_eq!(band(Bands::RecentOnly, 6000, 3984), None);
        assert_eq!(
            band(Bands::RecentOnly, 6000, 5990),
            Some(ServiceBand::Recent)
        );

        let early = Branch::build(2016, &[], &[]);
        let at = Bands::Protected(early.at(2016));
        assert_eq!(band(at, 2016, 0), Some(ServiceBand::Stable));
        assert_eq!(stable_choices(early.at(2016), 2016), [0]);
        assert_eq!(band(Bands::Protected(early.at(2015)), 2015, 0), None);
    }

    #[test]
    fn eligibility_is_read_at_the_anchor() {
        // A later cut at 6005 against an edit at 3000 removes 3984, yet
        // the claim at anchor 6000 keeps its stable band.
        let branch = Branch::build(6016, &[(6005, 3000)], &[]);
        assert_eq!(
            band(Bands::Protected(branch.at(6000)), 6000, 3984),
            Some(ServiceBand::Stable)
        );
        assert_eq!(band(Bands::Protected(branch.at(6005)), 6005, 3984), None);
        assert!(files_in_time(6000, 3984, ServiceBand::Stable, 6016));
    }

    #[test]
    fn intervals_keep_offsets_after_a_gap_within_one_leaf() {
        // 0..=201 eligible, then a cut at 200 filed at 202 with a clean end
        // state. The leaf from 192 holds bits 0..=7 and 10.
        let branch = Branch::build(202, &[(202, 200)], &[]);
        assert_eq!(branch.at(201).intervals(), [(0, 201)].as_slice());
        assert_eq!(branch.at(202).intervals(), [(0, 199), (202, 202)]);
        assert!(branch.at(202).contains(202));
        assert!(!branch.at(202).contains(200));
        // Undo restores the parent root unchanged, and the replay rebuilds
        // the same child.
        let restored = &branch.roots[..202];
        assert_eq!(restored[201].intervals(), [(0, 201)].as_slice());
        let replay = restored[201]
            .advance(202, Some(200), BehaviorStatus::default())
            .unwrap();
        assert_eq!(replay.intervals(), [(0, 199), (202, 202)]);
        assert_ne!(replay, restored[201]);

        // Several gaps inside one leaf and runs across leaf boundaries.
        let mut index = Eligibility::default();
        for key in [1, 2, 5, 9, 10, 11, 63, 64, 65, 130] {
            index = index.appended(key).unwrap();
        }
        assert_eq!(
            index.intervals(),
            [(1, 2), (5, 5), (9, 11), (63, 65), (130, 130)]
        );
        let sparse = Eligibility::genesis().appended(2).unwrap();
        assert_ne!(sparse, Eligibility::genesis().appended(1).unwrap());
    }

    /// Nodes reachable from `next` that the previous root does not share.
    fn new_nodes(previous: &Eligibility, next: &Eligibility) -> u128 {
        fn collect(node: &Arc<Node>, seen: &mut std::collections::HashSet<*const Node>) {
            if seen.insert(Arc::as_ptr(node))
                && let Node::Branch { children, .. } = &**node
            {
                for child in children.iter().flatten() {
                    collect(child, seen);
                }
            }
        }
        let mut old = std::collections::HashSet::new();
        if let Some(root) = &previous.root {
            collect(root, &mut old);
        }
        let mut new = std::collections::HashSet::new();
        if let Some(root) = &next.root {
            collect(root, &mut new);
        }
        new.difference(&old).count() as u128
    }

    #[test]
    fn advance_estimate_covers_cut_and_append_paths() {
        let node = (size_of::<Node>() + 2 * size_of::<usize>()) as u128;
        let clean = BehaviorStatus::default();
        // An eligible prefix ending at 2^36-1. Only the paths to 200 and to
        // the last key matter, so the middle is left out.
        let mut prefix = Eligibility::default();
        for key in (0..=201).chain([(1 << 36) - 2, (1 << 36) - 1]) {
            prefix = prefix.appended(key).unwrap();
        }
        let next = prefix.advance(1 << 36, Some(200), clean).unwrap();
        assert_eq!(next.predecessor((1 << 36) - 1), Some(199));
        assert_eq!(next.last(), Some(1 << 36));
        // The cut path from level 36 to the leaf at 192 stays as the left
        // subtree beside a new level-37 root and its right path.
        assert_eq!(new_nodes(&prefix, &next), 63);
        assert!(63 * node <= Eligibility::advance_bytes());

        // The widest growth: a cut on a one-leaf index, then an append at
        // the top level, which retains every intermediate level.
        let low = Eligibility::genesis().appended(7).unwrap();
        let top = low.advance(1 << 63, Some(5), clean).unwrap();
        assert_eq!(top.intervals(), [(0, 0), (1 << 63, 1 << 63)]);
        let retained = new_nodes(&low, &top);
        assert_eq!(retained, 117);
        assert!(retained * node <= Eligibility::advance_bytes());
    }

    #[test]
    fn rejects_same_height_target_and_reordering() {
        let index = Eligibility::genesis();
        assert!(
            index
                .advance(5, Some(5), BehaviorStatus::default())
                .is_err()
        );
        let index = index.advance(5, None, BehaviorStatus::default()).unwrap();
        assert!(index.advance(5, None, BehaviorStatus::default()).is_err());
        assert!(index.advance(4, None, BehaviorStatus::default()).is_err());
    }
}
