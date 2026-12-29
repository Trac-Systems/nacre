use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{Error, Result};

pub(super) const ENDPOINT: &str = "https://api.openmayhem.ai/v1/chat/completions";
pub(super) const DEFAULT_LIST: &[u8] = include_bytes!("../../fixtures/openmayhem-approved-v1.json");
pub(super) const APPROVED_FILE: &str = "openmayhem-approved-v1.json";
pub(super) const CAPACITY_FILE: &str = "openmayhem-capacity-v1.json";

#[derive(Clone, Copy, PartialEq, Eq, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Role {
    Contributor,
    Teacher,
}

impl Role {
    pub(super) fn credential(self) -> &'static str {
        match self {
            Self::Contributor => "openmayhem-api-key",
            Self::Teacher => "openmayhem-api-key-teacher",
        }
    }

    pub(super) fn fixtures(self) -> &'static str {
        match self {
            Self::Contributor => "agent-fixtures/contributor",
            Self::Teacher => "agent-fixtures/teacher",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Lane {
    Deepseek,
    FlashNext,
    Kitani,
    Rororova,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Approved {
    version: u16,
    effective: String,
    endpoint: String,
    models: Models,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Models {
    deepseek: String,
    flash_next: String,
    kitani: String,
    rororova: String,
}

impl Approved {
    #[cfg(test)]
    pub(super) fn load(bytes: &[u8]) -> Result<Self> {
        super::decode::<Self>(bytes)?.validate()
    }

    pub(super) fn validate(self) -> Result<Self> {
        let approved: Self = super::decode(DEFAULT_LIST)?;
        if self != approved || self.endpoint != ENDPOINT {
            return Err(Error::Policy);
        }
        Ok(self)
    }

    pub(super) fn models(&self) -> [&str; 4] {
        let models = &self.models;
        [
            &models.deepseek,
            &models.flash_next,
            &models.kitani,
            &models.rororova,
        ]
    }

    pub(super) fn lane(&self, id: &str) -> Result<Lane> {
        [
            Lane::Deepseek,
            Lane::FlashNext,
            Lane::Kitani,
            Lane::Rororova,
        ]
        .into_iter()
        .zip(self.models())
        .find_map(|(lane, model)| (model == id).then_some(lane))
        .ok_or(Error::Policy)
    }

    pub(super) fn teacher(&self, id: &str) -> Result<()> {
        match self.lane(id)? {
            Lane::Deepseek | Lane::Rororova => Ok(()),
            _ => Err(Error::Policy),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Mode {
    Interactive,
    Batch,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Job {
    pub run: String,
    pub step: usize,
    pub mode: Mode,
    pub timeout_seconds: u64,
    pub public_provenance: bool,
    pub chat: Chat,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Chat {
    pub model: String,
    pub stream: bool,
    messages: Vec<Message>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reasoning_effort: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_tokens: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_completion_tokens: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    seed: Option<u32>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Message {
    role: MessageRole,
    content: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum MessageRole {
    System,
    User,
    Assistant,
}

impl Chat {
    pub(super) fn message_contents(&self) -> impl Iterator<Item = &str> {
        self.messages.iter().map(|message| message.content.as_str())
    }
}

impl Job {
    pub(super) fn identify(&self, role: Role, allowed: &Approved) -> Result<Lane> {
        if !super::identifier(&self.run)
            || !(1..=21600).contains(&self.timeout_seconds)
            || self.chat.messages.is_empty()
        {
            return Err(Error::Policy);
        }
        let lane = allowed.lane(&self.chat.model)?;
        if role == Role::Teacher {
            allowed.teacher(&self.chat.model)?;
            if self.mode != Mode::Batch {
                return Err(Error::Policy);
            }
        }
        if lane == Lane::FlashNext && self.mode != Mode::Interactive {
            return Err(Error::Policy);
        }
        let efforts: &[&str] = match lane {
            Lane::Deepseek => &["off", "low", "high", "max"],
            Lane::FlashNext => &["low", "medium", "xhigh"],
            Lane::Kitani | Lane::Rororova => &["off", "low", "high", "xhigh"],
        };
        let output_limit = match (self.chat.max_tokens, self.chat.max_completion_tokens) {
            (Some(tokens), None) | (None, Some(tokens)) => tokens,
            _ => return Err(Error::Policy),
        };
        if self
            .chat
            .reasoning_effort
            .as_deref()
            .is_some_and(|effort| !efforts.contains(&effort))
            || !(1..=262_144).contains(&output_limit)
        {
            return Err(Error::Policy);
        }
        Ok(lane)
    }

    pub(super) fn may_start(&self, role: Role, lane: Lane, now: u64) -> Result<Option<u64>> {
        if role == Role::Teacher && lane == Lane::Deepseek {
            let remaining_today = 21_600u64.saturating_sub(now % 86_400);
            if self.timeout_seconds >= remaining_today {
                return Err(Error::Capacity);
            }
            return Ok(Some(now.saturating_add(remaining_today)));
        }
        Ok(None)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Capacity {
    version: u16,
    observed_unix_seconds: u64,
    models: BTreeMap<Lane, Availability>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Availability {
    free_slots: u8,
    spare_slots: u8,
}

impl Capacity {
    pub(super) fn slots(&self, lane: Lane, role: Role, now: u64) -> Result<usize> {
        let capacity = self.models.get(&lane).ok_or(Error::Capacity)?;
        if self.version != 1
            || now
                .checked_sub(self.observed_unix_seconds)
                .is_none_or(|age| age > 60)
            || capacity.spare_slots > capacity.free_slots
        {
            return Err(Error::Capacity);
        }
        let limit = if lane == Lane::Rororova && capacity.spare_slots >= 2 {
            2
        } else {
            1
        };
        let available = if role == Role::Teacher && lane == Lane::Rororova {
            capacity.spare_slots
        } else {
            capacity.free_slots
        };
        Ok(usize::from(available.min(limit)))
    }
}
