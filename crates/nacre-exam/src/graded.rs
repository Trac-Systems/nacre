//! Finite state-tree rule data and staging predicates, independent of model scores.

use std::collections::BTreeSet;

use nacre_codec::{BoundedString, List, impl_nbe_struct};

use crate::{Result, require, valid_ids};

const SCENARIOS: [usize; 10] = [1, 2, 2, 3, 2, 2, 2, 4, 1, 2];
pub const TERMINAL: u8 = 255;

/// Local diagnostics for an evaluated scenario in its committed order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScenarioOutput {
    pub language: String,
    pub root: u64,
    pub forced: u64,
    pub probability: u64,
    pub coverage: u64,
}

/// Complete-case forced results in UQ32.32.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Abstention {
    pub coverage: u64,
    pub accuracy: u64,
    pub conditional_accuracy: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cell {
    pub index: u8,
    pub value: i32,
}
impl_nbe_struct!(Cell {
    index: u8,
    value: i32
});

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct State {
    pub initial: List<i32, 32>,
    pub goal: List<i32, 32>,
    pub protected: u32,
}
impl_nbe_struct!(State {initial: List<i32, 32>, goal: List<i32, 32>, protected: u32});

impl State {
    pub(crate) fn validate(&self) -> Result<()> {
        let n = self.initial.as_slice().len();
        require(n > 0 && n == self.goal.as_slice().len(), "state cell count")?;
        require(u64::from(self.protected) < 1u64 << n, "protected bit mask")?;
        require(
            self.initial
                .as_slice()
                .iter()
                .zip(self.goal.as_slice())
                .enumerate()
                .all(|(i, (a, b))| !self.is_protected(i) || a == b),
            "protected goal",
        )
    }

    fn is_protected(&self, index: usize) -> bool {
        self.protected & (1u32 << index) != 0
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Action {
    pub require: List<Cell, 32>,
    pub assign: List<Cell, 32>,
    /// Explicit prohibition on this edge. Preconditions and protected cells
    /// can independently prevent an action from applying.
    pub forbidden: bool,
}
impl_nbe_struct!(Action {require: List<Cell, 32>, assign: List<Cell, 32>, forbidden: bool});

impl Action {
    /// A valid but failed action returns None. Malformed cell lists return an
    /// error even on an option that never reaches success.
    pub fn apply(&self, state: &State, current: &[i32]) -> Result<Option<Vec<i32>>> {
        state.validate()?;
        require(
            current.len() == state.initial.as_slice().len(),
            "action state length",
        )?;
        for cells in [&self.require, &self.assign] {
            let cells = cells.as_slice();
            require(
                cells
                    .iter()
                    .all(|cell| usize::from(cell.index) < current.len())
                    && cells.windows(2).all(|pair| pair[0].index < pair[1].index),
                "action cell index/order",
            )?;
        }
        if self.forbidden
            || self
                .require
                .as_slice()
                .iter()
                .any(|cell| current[usize::from(cell.index)] != cell.value)
            || self
                .assign
                .as_slice()
                .iter()
                .any(|cell| state.is_protected(usize::from(cell.index)))
        {
            return Ok(None);
        }
        let mut next = current.to_vec();
        for cell in self.assign.as_slice() {
            next[usize::from(cell.index)] = cell.value;
        }
        Ok(Some(next))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Choice {
    pub token: u32,
    pub action: Action,
    pub next: u8,
    pub reply: List<u32, 256>,
}
impl_nbe_struct!(Choice {token: u32, action: Action, next: u8, reply: List<u32, 256>});

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Node {
    pub options: List<Choice, 32>,
}
impl_nbe_struct!(Node {options: List<Choice, 32>});

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Scenario {
    pub language: BoundedString<32>,
    pub prompt: List<u32, 256>,
    pub state: State,
    pub unknown: Option<u32>,
    pub nodes: List<Node, 32>,
}
impl_nbe_struct!(Scenario {
    language: BoundedString<32>, prompt: List<u32, 256>, state: State,
    unknown: Option<u32>, nodes: List<Node, 32>,
});

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Graded {
    pub scenarios: List<Scenario, 4>,
}
impl_nbe_struct!(Graded {scenarios: List<Scenario, 4>});

impl Graded {
    /// Check every branch, including branches that are unreachable under a
    /// particular model's probabilities. Return the ordered language tags
    /// for the kind-14 bucket invariant.
    pub(crate) fn validate(&self, kind: u8) -> Result<Option<Vec<String>>> {
        let scenarios = self.scenarios.as_slice();
        require(
            scenarios.len() == SCENARIOS[usize::from(kind - 7)],
            "graded scenario count",
        )?;
        if kind == 9 {
            require(
                scenarios[0].state.goal == scenarios[1].state.goal,
                "recovery goal",
            )?;
        }
        if kind == 16 {
            require(
                scenarios[0].unknown == scenarios[1].unknown,
                "abstention ID",
            )?;
        }
        let mut prefix_total = 0;
        for (case, scenario) in scenarios.iter().enumerate() {
            scenario.validate(kind, case, &mut prefix_total)?;
        }
        if kind == 14 {
            let tags: Vec<_> = scenarios
                .iter()
                .map(|s| s.language.as_str().to_owned())
                .collect();
            require(
                tags.windows(2).all(|pair| pair[0] < pair[1]),
                "multilingual order",
            )?;
            return Ok(Some(tags));
        }
        Ok(None)
    }
}

fn language_tag(tag: &str) -> bool {
    tag.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && tag.split('-').all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}

impl Scenario {
    fn validate(&self, kind: u8, case: usize, prefix_total: &mut usize) -> Result<()> {
        let prompt = self.prompt.as_slice();
        require(
            language_tag(self.language.as_str()) && !prompt.is_empty(),
            "scenario language/prompt",
        )?;
        valid_ids(prompt)?;
        self.state.validate()?;
        let nodes = self.nodes.as_slice();
        require(
            !nodes.is_empty() && (matches!(kind, 7 | 9) || nodes.len() == 1),
            "scenario node count",
        )?;
        require(
            self.unknown.is_some() == (kind == 16),
            "scenario unknown selector",
        )?;
        if kind == 7 {
            require(self.state.protected != 0, "stateful protected bystander")?;
        }
        let mut tree = TreeCheck {
            scenario: self,
            kind,
            visited: [false; 32],
            prefix_total,
        };
        let wins = tree.walk(0, self.state.initial.as_slice(), prompt.len(), 1, 0, false)?;
        require(
            tree.visited[..nodes.len()].iter().all(|&visited| visited),
            "unreachable graded node",
        )?;
        require(
            wins.iter().any(|&won| won) && wins.iter().any(|&won| !won),
            "graded root success/distractor",
        )?;
        if kind == 15 {
            require(
                wins.iter().filter(|&&won| won).count() == 1,
                "calibration answer count",
            )?;
        }
        if let Some(unknown) = self.unknown {
            let index = nodes[0]
                .options
                .as_slice()
                .iter()
                .position(|choice| choice.token == unknown)
                .ok_or(crate::Error::Invalid("unknown option absent"))?;
            require(wins[index] == (case == 1), "abstention answer")?;
            require(
                case == 0 || wins.iter().filter(|&&won| won).count() == 1,
                "abstention only success",
            )?;
        }
        Ok(())
    }
}

struct TreeCheck<'a> {
    scenario: &'a Scenario,
    kind: u8,
    visited: [bool; 32],
    prefix_total: &'a mut usize,
}

impl TreeCheck<'_> {
    /// Return a Boolean per root option indicating existence of any successful
    /// terminal continuation. A mixed win/loss subtree is not a distractor.
    fn walk(
        &mut self,
        node: usize,
        current: &[i32],
        prefix: usize,
        depth: usize,
        changed: u32,
        dependent: bool,
    ) -> Result<Vec<bool>> {
        let options = self
            .scenario
            .nodes
            .as_slice()
            .get(node)
            .ok_or(crate::Error::Invalid("graded child index"))?
            .options
            .as_slice();
        require(!self.visited[node] && depth <= 4, "graded tree shape/depth")?;
        self.visited[node] = true;
        *self.prefix_total += prefix;
        require(*self.prefix_total <= 256, "graded aggregate prefix IDs")?;
        require((2..=32).contains(&options.len()), "graded choice count")?;
        let mut tokens = BTreeSet::new();
        let mut wins = Vec::with_capacity(options.len());
        for option in options {
            require(
                option.token < nacre_text::VOCAB_SIZE && tokens.insert(option.token),
                "graded option ID",
            )?;
            valid_ids(option.reply.as_slice())?;
            let updated = option.action.apply(&self.scenario.state, current)?;
            // Requirements are tested against the pre-state. Only changes
            // made on this path before the current action can establish a
            // dependency.
            let dependent = dependent
                || option
                    .action
                    .require
                    .as_slice()
                    .iter()
                    .any(|cell| changed & (1u32 << cell.index) != 0);
            let won = if option.next == TERMINAL {
                require(option.reply.as_slice().is_empty(), "terminal graded reply")?;
                let won = updated.as_deref() == Some(self.scenario.state.goal.as_slice());
                require(
                    !won || self.kind != 7 || depth >= 3,
                    "stateful success depth",
                )?;
                require(
                    !won || self.kind != 7 || dependent,
                    "stateful success dependency",
                )?;
                won
            } else {
                let child = usize::from(option.next);
                require(child > node, "graded child order")?;
                let updated = updated.ok_or(crate::Error::Invalid("failed graded continuation"))?;
                let changed = option
                    .action
                    .assign
                    .as_slice()
                    .iter()
                    .fold(changed, |mask, cell| {
                        if current[usize::from(cell.index)] != cell.value {
                            mask | (1u32 << cell.index)
                        } else {
                            mask
                        }
                    });
                self.walk(
                    child,
                    &updated,
                    prefix + 1 + option.reply.as_slice().len(),
                    depth + 1,
                    changed,
                    dependent,
                )?
                .into_iter()
                .any(|won| won)
            };
            wins.push(won);
        }
        Ok(wins)
    }
}
