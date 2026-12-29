use serde::{Deserialize, Serialize};

use super::{
    Error, Result,
    models::{Model, ModelRole, Models},
};

/// The `nacre agent` command a job runs under.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Role {
    Contributor,
    Teacher,
}

impl Role {
    pub(super) fn fixtures(self) -> &'static str {
        match self {
            Self::Contributor => "agent-fixtures/contributor",
            Self::Teacher => "agent-fixtures/teacher",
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

/// A reasoning effort the endpoint interprets. The node passes it on as
/// written and checks only that it is a short word.
fn effort(value: &str) -> bool {
    (1..=32).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
}

impl Job {
    /// The role a model needs for this job: the teacher role for teacher
    /// work, which runs in batch mode only, and for contributor work the
    /// interactive or contributor role by mode.
    pub(super) fn needs(&self, role: Role) -> Result<ModelRole> {
        match (role, self.mode) {
            (Role::Teacher, Mode::Batch) => Ok(ModelRole::Teacher),
            (Role::Teacher, Mode::Interactive) => Err(Error::Policy),
            (Role::Contributor, Mode::Interactive) => Ok(ModelRole::Interactive),
            (Role::Contributor, Mode::Batch) => Ok(ModelRole::Contributor),
        }
    }

    /// The configured model this job names, if it has the role the job
    /// needs. No other route, model or provider is reachable.
    pub(super) fn identify<'a>(&self, role: Role, models: &'a Models) -> Result<&'a Model> {
        if !super::identifier(&self.run)
            || self.timeout_seconds == 0
            || self.chat.messages.is_empty()
        {
            return Err(Error::Policy);
        }
        let needs = self.needs(role)?;
        let model = models
            .model(&self.chat.model)
            .filter(|model| model.has(needs))
            .ok_or(Error::Policy)?;
        let chat = &self.chat;
        if (chat.max_tokens.is_some() && chat.max_completion_tokens.is_some())
            || chat.max_tokens == Some(0)
            || chat.max_completion_tokens == Some(0)
            || chat
                .reasoning_effort
                .as_deref()
                .is_some_and(|value| !effort(value))
        {
            return Err(Error::Policy);
        }
        Ok(model)
    }
}
