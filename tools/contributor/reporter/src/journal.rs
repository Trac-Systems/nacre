//! The protected append-only journal.
//!
//! Every effect is journaled before it can happen: the scanner checkpoint
//! with any observation, the candidate, the entire protected opening before
//! the 58 is sent, intent before each signature, the signed bytes and IDs
//! after it and possible exposure before each send. On restart the journal
//! is folded into one state per pair. A signature with intent but no stored
//! bytes is an uncertain outcome: the attempt is retired, never re-signed.
//! Stored signed bytes are the only bytes ever sent again.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::{Error, Hash, Result, accounting::Amounts, store};

pub const JOURNAL_FILE: &str = "journal.jsonl";
const JOURNAL_BYTES: u64 = 1 << 30;

/// Hex-encoded private bytes inside the protected journal.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct Bytes(pub String);

impl Bytes {
    pub fn new(bytes: &[u8]) -> Self {
        Self(crate::hex(bytes))
    }

    pub fn decode(&self) -> Result<Vec<u8>> {
        let text = self.0.as_bytes();
        if !text.len().is_multiple_of(2) {
            return Err(Error::Invalid("journal bytes"));
        }
        text.chunks(2)
            .map(|pair| {
                std::str::from_utf8(pair)
                    .ok()
                    .and_then(|digits| u8::from_str_radix(digits, 16).ok())
                    .ok_or(Error::Invalid("journal bytes"))
            })
            .collect()
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub enum Tag {
    Commit,
    Open,
}

impl Tag {
    pub fn action(self) -> u8 {
        match self {
            Self::Commit => 58,
            Self::Open => 59,
        }
    }
}

/// A checked branch point.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Point {
    pub height: u64,
    pub block: Hash,
}

/// The checked inclusion of one signed ID on the selected branch.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Inclusion {
    pub at: Point,
    /// 0 success, 1 or 2 a failed action with no safety verdict.
    pub status: u8,
    /// The safety outcome of a completed 59: 0 burn, 1 pay, 2 association,
    /// 3 duplicate.
    pub outcome: Option<u8>,
    pub fee: u128,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub enum Record {
    /// The scanner checkpoint, and the candidate it staged if any.
    Scan {
        cursor: Bytes,
        candidate: Option<Candidate>,
    },
    /// The entire protected opening, persisted before the 58 is sent.
    Plan(Box<Plan>),
    /// About to sign `tag` over the planned core.
    Intent { pair: Hash, tag: Tag },
    /// The complete signed bytes and their Tx ID.
    Signed {
        pair: Hash,
        tag: Tag,
        signed: Bytes,
        id: Hash,
    },
    /// About to send the stored bytes of `tag`.
    Exposed { pair: Hash, tag: Tag, id: Hash },
    /// The checked receipt of a signed ID on the selected branch.
    Included {
        pair: Hash,
        tag: Tag,
        id: Hash,
        inclusion: Inclusion,
    },
    /// A previously included ID left the selected branch.
    Reverted { pair: Hash, tag: Tag, id: Hash },
    /// No further signature or send for this pair. Watching continues.
    Retired { pair: Hash, reason: String },
}

/// A reproduced, checked candidate from the scanner.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    pub pair: Hash,
    /// The scan baseline at which it was reproduced.
    pub at: Point,
    pub commit: Hash,
    pub test: Hash,
    pub target: Bytes,
    pub landing: Bytes,
    pub proof: Bytes,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub pair: Hash,
    /// The planned inclusion height of 58.
    pub c: u64,
    /// The checked parent of c.
    pub parent: Point,
    pub salt: Bytes,
    pub commit_core: Bytes,
    pub commit_id: Hash,
    pub open_core: Bytes,
    pub open_id: Hash,
    pub open_valid_until: u64,
    pub reserved: Amounts,
}

/// The folded state of one tag of a pair.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Step {
    pub intent: bool,
    pub signed: Option<(Vec<u8>, Hash)>,
    pub exposed: bool,
    pub included: Option<Inclusion>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Pair {
    pub candidate: Option<Candidate>,
    pub plan: Option<Plan>,
    pub steps: BTreeMap<Tag, Step>,
    pub retired: Option<String>,
}

impl Pair {
    pub fn step(&self, tag: Tag) -> Step {
        self.steps.get(&tag).cloned().unwrap_or_default()
    }
}

/// The folded journal.
#[derive(Debug, Default)]
pub struct State {
    pub cursor: Option<Vec<u8>>,
    pub pairs: BTreeMap<Hash, Pair>,
    pub records: u64,
}

impl State {
    fn apply(&mut self, record: Record) -> Result<()> {
        self.records += 1;
        match record {
            Record::Scan { cursor, candidate } => {
                self.cursor = Some(cursor.decode()?);
                if let Some(candidate) = candidate {
                    let pair = self.pairs.entry(candidate.pair).or_default();
                    if pair.candidate.as_ref().is_some_and(|old| *old != candidate) {
                        return Err(Error::Invalid("changed candidate"));
                    }
                    pair.candidate = Some(candidate);
                }
            }
            Record::Plan(plan) => {
                let pair = self.pair(plan.pair)?;
                if pair.plan.is_some() {
                    return Err(Error::Invalid("second plan for a pair"));
                }
                pair.plan = Some(*plan);
            }
            Record::Intent { pair, tag } => {
                let pair = self.planned(pair)?;
                pair.steps.entry(tag).or_default().intent = true;
            }
            Record::Signed {
                pair,
                tag,
                signed,
                id,
            } => {
                let pair = self.planned(pair)?;
                let step = pair.steps.entry(tag).or_default();
                if !step.intent || step.signed.is_some() {
                    return Err(Error::Invalid("signature without intent"));
                }
                step.signed = Some((signed.decode()?, id));
            }
            Record::Exposed { pair, tag, id } => {
                let pair = self.planned(pair)?;
                let step = pair.steps.entry(tag).or_default();
                if step.signed.as_ref().is_none_or(|(_, signed)| *signed != id) {
                    return Err(Error::Invalid("exposure without signed bytes"));
                }
                step.exposed = true;
            }
            Record::Included {
                pair,
                tag,
                id,
                inclusion,
            } => {
                let pair = self.planned(pair)?;
                let planned = pair.plan.as_ref().map(|plan| match tag {
                    Tag::Commit => plan.commit_id,
                    Tag::Open => plan.open_id,
                });
                if planned != Some(id) {
                    return Err(Error::Invalid("inclusion of another ID"));
                }
                pair.steps.entry(tag).or_default().included = Some(inclusion);
            }
            Record::Reverted { pair, tag, id } => {
                let pair = self.planned(pair)?;
                let step = pair.steps.entry(tag).or_default();
                if step.included.is_none() {
                    return Err(Error::Invalid("reversal without inclusion"));
                }
                let _ = id;
                step.included = None;
            }
            Record::Retired { pair, reason } => {
                self.pair(pair)?.retired.get_or_insert(reason);
            }
        }
        Ok(())
    }

    fn pair(&mut self, pair: Hash) -> Result<&mut Pair> {
        self.pairs
            .get_mut(&pair)
            .ok_or(Error::Invalid("record for an unknown pair"))
    }

    fn planned(&mut self, pair: Hash) -> Result<&mut Pair> {
        let pair = self.pair(pair)?;
        if pair.plan.is_none() {
            return Err(Error::Invalid("record before the plan"));
        }
        Ok(pair)
    }
}

/// The journal file and its folded state.
pub struct Journal {
    path: PathBuf,
    pub state: State,
}

impl Journal {
    /// Open and fold the journal. A trailing partial line from an
    /// interrupted append is ignored; any other malformed line disables
    /// the reporter.
    pub fn open(state_dir: &Path) -> Result<Self> {
        store::private_dir(state_dir)?;
        let path = state_dir.join(JOURNAL_FILE);
        let mut state = State::default();
        if let Some(bytes) = store::read_private(&path, JOURNAL_BYTES)? {
            let complete = match bytes.iter().rposition(|byte| *byte == b'\n') {
                Some(end) => &bytes[..=end],
                None => &[][..],
            };
            for line in complete.split(|byte| *byte == b'\n') {
                if line.is_empty() {
                    continue;
                }
                let record: Record =
                    serde_json::from_slice(line).map_err(|_| Error::Invalid("journal record"))?;
                state.apply(record)?;
            }
            if complete.len() != bytes.len() {
                // Drop the torn tail so the next append starts a fresh line.
                let (dir, name) = (state_dir, JOURNAL_FILE);
                store::replace_durable(dir, name, complete)?;
            }
        }
        Ok(Self { path, state })
    }

    /// Durably append one record, then fold it.
    pub fn append(&mut self, record: Record) -> Result<()> {
        // Check against a copy first so a refused record is never written.
        let mut line = serde_json::to_vec(&record).map_err(|_| Error::Invalid("journal record"))?;
        line.push(b'\n');
        let mut probe = State {
            cursor: None,
            pairs: self.state.pairs.clone(),
            records: 0,
        };
        probe.apply(record.clone())?;
        store::append_durable(&self.path, &line)?;
        self.state.apply(record)
    }

    pub fn pair(&self, pair: &Hash) -> Option<&Pair> {
        self.state.pairs.get(pair)
    }
}
