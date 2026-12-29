//! The one release selector shared by every chat entry and default paid
//! purchase (16 Local boundaries, Selection and pinning).
//!
//! CLI and dashboard chat, chat/complete, MCP chat and the loopback
//! OpenAI-compatible listener all resolve their source here, once per job,
//! on the checked publication. The default is the stable release: the
//! greatest eligible height r with r + w ≤ t for the checked tip t and the
//! configured wait w. Only an explicit `{latest:true}` (alias
//! `nacre-latest`) selects the checked current release, with a warning.
//!
//! Eligibility comes from the persistent root of the checked publication.

#[cfg(test)]
use std::ops::RangeInclusive;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_crypto::Net;
use nacre_order::node::{At, BranchSnapshot, Coordinator, Failure, ReadPin, Select, StableRefusal};
use nacre_store::Release;

use crate::status::Objects;

use super::{
    branch::{self, at_value},
    codec::Value,
    manifest::schema::Code,
};

/// The configured local wait in blocks: an integer in 2016..=4032.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Wait(u64);

impl Wait {
    pub(super) const MIN: u64 = 2016;
    pub(super) const MAX: u64 = 4032;
    pub(super) const DEFAULT: Self = Self(Self::MIN);

    pub(super) fn new(blocks: u64) -> Result<Self, Code> {
        (Self::MIN..=Self::MAX)
            .contains(&blocks)
            .then_some(Self(blocks))
            .ok_or(Code::InvalidArgument)
    }

    /// A decimal block count without sign, fraction or leading zero.
    pub(super) fn parse(text: &str) -> Result<Self, Code> {
        if text.is_empty()
            || !text.bytes().all(|byte| byte.is_ascii_digit())
            || (text.len() > 1 && text.starts_with('0'))
        {
            return Err(Code::InvalidArgument);
        }
        Self::new(text.parse().map_err(|_| Code::InvalidArgument)?)
    }

    pub(super) fn blocks(self) -> u64 {
        self.0
    }

    /// A short wait for fixture chains far below 2016 blocks.
    #[cfg(test)]
    pub(super) const fn fixture(blocks: u64) -> Self {
        Self(blocks)
    }
}

impl Default for Wait {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// `ChatSource`: what a chat request asks to run on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Source {
    Stable,
    Latest,
    At(At),
    Height(u64),
}

impl Source {
    /// Read an optional ChatSource. An omitted source and `{stable:true}`
    /// select stable, only `{latest:true}` selects latest. `{head:true}`,
    /// false selectors, mixed alternatives, null and unknown selectors are
    /// invalid.
    pub(super) fn parse(value: Option<&Value>) -> Result<Self, Code> {
        let Some(value) = value else {
            return Ok(Self::Stable);
        };
        let Value::Object(fields) = value else {
            return Err(Code::InvalidArgument);
        };
        let mut fields = fields.iter();
        let (Some((key, value)), None) = (fields.next(), fields.next()) else {
            return Err(Code::InvalidArgument);
        };
        match (key.as_str(), value) {
            ("stable", Value::Bool(true)) => Ok(Self::Stable),
            ("latest", Value::Bool(true)) => Ok(Self::Latest),
            ("at", point) => Ok(Self::At(branch::at(point)?)),
            ("height", Value::String(height)) => Ok(Self::Height(
                height.parse().map_err(|_| Code::InvalidArgument)?,
            )),
            _ => Err(Code::InvalidArgument),
        }
    }

    #[cfg(test)]
    pub(super) fn value(self) -> Value {
        let (key, value) = match self {
            Self::Stable => ("stable", Value::Bool(true)),
            Self::Latest => ("latest", Value::Bool(true)),
            Self::At(at) => ("at", at_value(at)),
            Self::Height(height) => ("height", Value::String(height.to_string())),
        };
        Value::Object([(key.to_owned(), value)].into())
    }
}

/// The selection status label.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Status {
    Stable,
    Latest,
    Historical,
}

impl Status {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Latest => "latest",
            Self::Historical => "historical",
        }
    }
}

const LATEST_WARNING: &str = "Explicit latest release: it has not aged through the stable wait and can carry a behavior that a later finding excludes.";
const LATEST_EXCLUDED: &str = "Explicit latest release: a recorded safety finding excludes this height while its behavior is outstanding.";
const HISTORICAL_WARNING: &str =
    "Explicit historical release: it was selected by coordinate, not by the stable rule.";
const HISTORICAL_EXCLUDED: &str =
    "Explicit historical release: a recorded safety finding excludes this height from stable use.";

/// The shared Selection: the exact Release, the checked view it was
/// resolved at and the configured wait.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Selection {
    pub(super) checked: At,
    pub(super) release: Release,
    pub(super) wait: Wait,
    pub(super) status: Status,
    pub(super) warning: &'static str,
}

impl Selection {
    /// checked.height − release.point.height.
    pub(super) fn age(&self) -> u64 {
        self.checked.height - self.release.point.height
    }

    /// The selected model hash.
    pub(super) fn fingerprint(&self) -> nacre_codec::Hash {
        self.release.point.model
    }

    /// `Selection` in the local JSON value form.
    pub(super) fn value(&self) -> Value {
        let decimal = |number: u64| Value::String(number.to_string());
        Value::Object(
            [
                ("checked", at_value(self.checked)),
                (
                    "release",
                    Value::String(URL_SAFE_NO_PAD.encode(self.release.encode())),
                ),
                ("wait", decimal(self.wait.blocks())),
                ("age", decimal(self.age())),
                ("status", Value::String(self.status.label().into())),
                ("fingerprint", Value::String(hex(self.fingerprint()))),
                ("warning", Value::String(self.warning.into())),
            ]
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
        )
    }
}

/// Why no default release can be selected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Reason {
    /// t < w: no release has aged through the wait yet.
    Waiting,
    /// No eligible height at or below t − w.
    NoCandidate,
    /// The exact selected release or its manifest is not verifiably here.
    MissingData,
    /// Fork choice stopped at finality: no new selection.
    FinalityStop,
}

impl Reason {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::NoCandidate => "no-candidate",
            Self::MissingData => "missing-data",
            Self::FinalityStop => "finality-stop",
        }
    }

    pub(super) fn text(self) -> &'static str {
        match self {
            Self::Waiting => {
                "No release has aged through the stable wait yet. Explicit latest is available only on request."
            }
            Self::NoCandidate => {
                "No eligible release lies at or below the stable bound: recorded safety findings exclude every candidate."
            }
            Self::MissingData => {
                "The selected stable release or its manifest is not verifiably available here. No other release is substituted."
            }
            Self::FinalityStop => {
                "Fork choice stopped at finality. New selections wait until it resumes."
            }
        }
    }

    /// The local request Code: an absent candidate is unavailable, missing
    /// verifiable selected data is missing-data.
    pub(super) fn code(self) -> Code {
        match self {
            Self::MissingData => Code::MissingData,
            Self::Waiting | Self::NoCandidate | Self::FinalityStop => Code::Unavailable,
        }
    }
}

/// `history.stable` declined: the reason and, when known, the next height
/// at which a default selection can exist.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Unavailable {
    pub(super) reason: Reason,
    pub(super) earliest: Option<u64>,
    pub(super) missing: Option<Release>,
}

impl Unavailable {
    pub(super) const fn new(reason: Reason) -> Self {
        Self {
            reason,
            earliest: None,
            missing: None,
        }
    }
}

/// A refused selection: an invalid or unreadable request keeps its Code, a
/// declined default keeps its reason.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Refusal {
    Code(Code),
    Unavailable(Unavailable),
}

impl Refusal {
    pub(super) fn request_code(self) -> Code {
        match self {
            Self::Code(code) => code,
            Self::Unavailable(unavailable) => unavailable.reason.code(),
        }
    }
}

impl From<Code> for Refusal {
    fn from(code: Code) -> Self {
        Self::Code(code)
    }
}

/// An ordered set of eligible heights as disjoint ascending ranges, with
/// suffix truncation, append and predecessor.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[cfg(test)]
pub(super) struct Eligible(Vec<RangeInclusive<u64>>);

#[cfg(test)]
impl Eligible {
    /// Every height 0..=tip.
    #[allow(
        clippy::single_range_in_vec_init,
        reason = "one range holding every height"
    )]
    pub(super) fn through(tip: u64) -> Self {
        Self(vec![0..=tip])
    }

    /// Remove every height at or above `target`.
    pub(super) fn truncate(&mut self, target: u64) {
        while let Some(last) = self.0.last_mut() {
            if *last.start() >= target {
                self.0.pop();
            } else {
                if *last.end() >= target {
                    *last = *last.start()..=target - 1;
                }
                return;
            }
        }
    }

    /// Append a height above every member.
    pub(super) fn append(&mut self, height: u64) {
        match self.0.last_mut() {
            Some(last) if last.end().checked_add(1) == Some(height) => {
                *last = *last.start()..=height;
            }
            Some(last) if *last.end() >= height => {}
            _ => self.0.push(height..=height),
        }
    }

    /// The greatest member at or below `bound`.
    pub(super) fn predecessor(&self, bound: u64) -> Option<u64> {
        let after = self.0.partition_point(|range| *range.start() <= bound);
        let range = self.0.get(after.checked_sub(1)?)?;
        Some(bound.min(*range.end()))
    }

    pub(super) fn contains(&self, height: u64) -> bool {
        self.predecessor(height) == Some(height)
    }

    #[cfg(test)]
    pub(super) fn ranges(&self) -> &[RangeInclusive<u64>] {
        &self.0
    }
}

/// One checked association: the opening at `at` targets the edit landed at
/// `target`, removing every eligible height in [target, at).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg(test)]
pub(super) struct Cut {
    pub(super) at: u64,
    pub(super) target: u64,
}

/// The local adapter for the checked safety history of the selected branch:
/// associations in filing order and the heights at whose end a behavior
/// stayed outstanding. Empty on this software's checked history.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[cfg(test)]
pub(super) struct Findings {
    cuts: Vec<Cut>,
    /// Half-open [opened, cleared) spans with an outstanding behavior.
    outstanding: Vec<(u64, Option<u64>)>,
}

#[cfg(test)]
impl Findings {
    #[cfg(test)]
    pub(super) fn new(cuts: Vec<Cut>, outstanding: Vec<(u64, Option<u64>)>) -> Self {
        Self { cuts, outstanding }
    }

    fn open_at_end(&self, height: u64) -> bool {
        self.outstanding
            .iter()
            .any(|&(opened, cleared)| opened <= height && cleared.is_none_or(|end| height < end))
    }

    /// The eligible set as known at checked tip `tip`: genesis, then per
    /// height its cuts followed by an append when no behavior is outstanding
    /// at the end of that height.
    pub(super) fn eligible(&self, tip: u64) -> Eligible {
        if self.cuts.is_empty() && self.outstanding.is_empty() {
            return Eligible::through(tip);
        }
        let mut eligible = Eligible::through(0);
        let mut cuts = self.cuts.clone();
        cuts.sort_by_key(|cut| cut.at);
        let mut cuts = cuts.into_iter().peekable();
        for height in 1..=tip {
            while let Some(cut) = cuts.next_if(|cut| cut.at <= height) {
                if cut.at == height && cut.target <= cut.at {
                    eligible.truncate(cut.target);
                }
            }
            if !self.open_at_end(height) {
                eligible.append(height);
            }
        }
        eligible
    }
}

/// `history.stable`: the greatest eligible r ≤ t − w, as a height.
#[cfg(test)]
pub(super) fn stable_height(eligible: &Eligible, tip: u64, wait: Wait) -> Result<u64, Unavailable> {
    let bound = tip.checked_sub(wait.blocks()).ok_or(Unavailable {
        earliest: Some(wait.blocks()),
        ..Unavailable::new(Reason::Waiting)
    })?;
    eligible
        .predecessor(bound)
        .ok_or(Unavailable::new(Reason::NoCandidate))
}

/// `local.select`: resolve a chat source once on the checked publication.
pub(super) fn select(
    chain: &Coordinator<Objects>,
    net: Net,
    source: Source,
    wait: Wait,
) -> Result<(Selection, BranchSnapshot), Refusal> {
    if chain
        .finality_conflict()
        .map_err(|error| branch::read_code(&error))?
        .is_some()
    {
        return Err(Refusal::Unavailable(Unavailable::new(Reason::FinalityStop)));
    }
    let head = chain
        .read(Select::Head)
        .map_err(|error| branch::read_code(&error))?;
    let checked = head.at();
    if (checked.network, checked.fork) != (net.network_id(), net.fork_id()) {
        return Err(Code::WrongBranch.into());
    }
    let snapshot = head.snapshot();
    select_at_head(chain, head, source, wait).map(|selection| (selection, snapshot))
}

/// Resolve the chat source against the head retained by admission.
pub(super) fn select_at_head(
    chain: &Coordinator<Objects>,
    head: ReadPin<'_>,
    source: Source,
    wait: Wait,
) -> Result<Selection, Refusal> {
    let checked = head.at();
    let eligible = head.eligibility();
    let (pin, status, warning) = match source {
        Source::Stable => {
            let release = checked_stable_release(chain, &head, wait)?;
            let missing = |_| {
                Refusal::Unavailable(Unavailable {
                    missing: Some(release),
                    ..Unavailable::new(Reason::MissingData)
                })
            };
            let pin = chain
                .read_on(head.snapshot(), Select::At(release.into()))
                .map_err(missing)?;
            (pin, Status::Stable, "")
        }
        Source::Latest => {
            let warning = if eligible.contains(checked.height) {
                LATEST_WARNING
            } else {
                LATEST_EXCLUDED
            };
            (head, Status::Latest, warning)
        }
        Source::At(_) | Source::Height(_) => {
            let select = match source {
                Source::At(at) => Select::At(at),
                Source::Height(height) => Select::Height(height),
                _ => return Err(Code::Internal.into()),
            };
            let pin = chain
                .read_on(head.snapshot(), select)
                .map_err(|error| branch::read_code(&error))?;
            let warning = if eligible.contains(pin.at().height) {
                HISTORICAL_WARNING
            } else {
                HISTORICAL_EXCLUDED
            };
            (pin, Status::Historical, warning)
        }
    };
    let release = pin.release();
    chain.check_model_at(&pin).map_err(|error| match error {
        Failure::MissingData | Failure::Pending | Failure::Model(_) => {
            Refusal::Unavailable(Unavailable {
                missing: Some(release),
                ..Unavailable::new(Reason::MissingData)
            })
        }
        error => branch::read_code(&error).into(),
    })?;
    Ok(Selection {
        checked,
        release,
        wait,
        status,
        warning,
    })
}

pub(super) fn checked_stable_release(
    chain: &Coordinator<Objects>,
    head: &ReadPin<'_>,
    wait: Wait,
) -> Result<Release, Refusal> {
    #[cfg(test)]
    if wait.blocks() < Wait::MIN {
        let bound = head
            .at()
            .height
            .checked_sub(wait.blocks())
            .ok_or(Refusal::Unavailable(Unavailable {
                earliest: Some(wait.blocks()),
                ..Unavailable::new(Reason::Waiting)
            }))?;
        let height = head
            .eligibility()
            .predecessor(bound)
            .ok_or(Refusal::Unavailable(Unavailable::new(Reason::NoCandidate)))?;
        return head
            .ancestor_release(height)
            .map_err(|_| Refusal::Unavailable(Unavailable::new(Reason::MissingData)));
    }
    chain
        .stable_release(head.release(), wait.blocks())
        .map_err(|error| branch::read_code(&error))?
        .map_err(|missing| {
            let reason = match missing.reason {
                StableRefusal::Young => Reason::Waiting,
                StableRefusal::Absent => Reason::NoCandidate,
                StableRefusal::Missing => Reason::MissingData,
                StableRefusal::Wait => return Code::InvalidArgument.into(),
            };
            let earliest = if reason == Reason::NoCandidate {
                earliest_eligible(head).and_then(|height| height.checked_add(wait.blocks()))
            } else {
                missing.earliest
            };
            Refusal::Unavailable(Unavailable {
                reason,
                earliest,
                missing: missing
                    .height
                    .and_then(|height| head.ancestor_release(height).ok()),
            })
        })
}

/// The first eligible checked height, when any remain in the index.
fn earliest_eligible(head: &ReadPin<'_>) -> Option<u64> {
    let eligible = head.eligibility();
    let (mut lo, mut hi) = (0, eligible.last()?);
    while lo < hi {
        let middle = lo + (hi - lo) / 2;
        if eligible.predecessor(middle).is_some() {
            hi = middle;
        } else {
            lo = middle + 1;
        }
    }
    Some(lo)
}

/// `local.revalidate`: a pinned job continues on its original Release while
/// that Release stays on the checked selected ancestry and, for a stable
/// selection, eligible as known at the current tip. An ordinary extension
/// keeps it. An orphan or a new cut covering it stops the job.
pub(super) fn revalidate<'a>(
    chain: &'a Coordinator<Objects>,
    selection: &Selection,
) -> Result<ReadPin<'a>, Code> {
    let pin = chain
        .read(Select::At(selection.release.into()))
        .map_err(|error| match error {
            Failure::WrongBranch | Failure::NotFound => Code::StaleReference,
            error => branch::read_code(&error),
        })?;
    if pin.release() != selection.release {
        return Err(Code::StaleReference);
    }
    if selection.status == Status::Stable {
        let head = chain
            .read_on(pin.snapshot(), Select::Head)
            .map_err(|error| branch::read_code(&error))?;
        if !head.eligibility().contains(selection.release.point.height) {
            return Err(Code::StaleReference);
        }
    }
    Ok(pin)
}

/// Which protection bands a network's service rules define.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg(test)]
pub(super) enum Profile {
    /// Earlier networks: the recent band only, for every listed Release.
    Legacy,
    /// The founding safety profile: the recent band or the stable band.
    Founding,
}

/// Service anchors after which a recent Release is protected, and blocks
/// after a stable anchor in which a filing can land.
#[cfg(test)]
pub(super) const RECENT: u64 = nacre_ledger::DISPUTE_WINDOW;

#[cfg(test)]
pub(super) use nacre_order::node::ServiceBand as Band;

/// `market.band`: the band of the Release at height `release` for service
/// anchor `anchor`, with eligibility as known at the anchor. None is
/// nonmembership. Recent needs r ≤ s < r + 16. Stable needs s ≥ 2016 and
/// either an eligible r in [max(0, s − 4032), s − 2016] or, when s ≥ 4032,
/// the latest eligible height at or below s − 4032.
#[cfg(test)]
pub(super) fn band(
    profile: Profile,
    eligible: &Eligible,
    anchor: u64,
    release: u64,
) -> Option<Band> {
    if release <= anchor && anchor - release < RECENT {
        return Some(Band::Recent);
    }
    if profile == Profile::Legacy {
        return None;
    }
    let high = anchor.checked_sub(Wait::MIN)?;
    let low = anchor.saturating_sub(Wait::MAX);
    let banded = (low..=high).contains(&release) && eligible.contains(release);
    let fallback = anchor
        .checked_sub(Wait::MAX)
        .is_some_and(|bound| eligible.predecessor(bound) == Some(release));
    (banded || fallback).then_some(Band::Stable)
}

/// `market.deadline`: the last filing height for a request on `release` at
/// `anchor`. Stable filings land in (s, s + 16], recent ones in (s, r + 16].
#[cfg(test)]
pub(super) fn deadline(band: Band, anchor: u64, release: u64) -> Option<u64> {
    match band {
        Band::Stable => anchor.checked_add(RECENT),
        Band::Recent => release.checked_add(RECENT),
    }
}

fn hex(bytes: nacre_codec::Hash) -> String {
    blake3::Hash::from_bytes(bytes).to_hex().to_string()
}

#[cfg(test)]
#[allow(
    clippy::single_range_in_vec_init,
    reason = "eligible sets compare as range lists"
)]
#[path = "stable/tests.rs"]
mod tests;
