//! MCP prompts: the agent prompts of the agent manual.
//!
//! `SKILL.md` is the one source of their text. Each prompt is the fenced
//! `text` block after the line that names it ("MCP prompt:" and the name in
//! backticks), and its title is the heading above that line. AgentHub runs
//! the prompt `nacre_start` as the app's agent loop, so it takes no
//! arguments, like the others. Over MCP its reads answer without the
//! person only once the host lists the mining care reads in
//! `agent-reads.json` (`agent_reads`). A read that answers
//! `human-action-required` is reported once and not repeated.

use rmcp::model::{GetPromptResult, Prompt, PromptMessage, Role};

const MANUAL: &str = include_str!("../../../../SKILL.md");

/// The prompt names in the order of the manual, with a one-line description.
pub(super) const PROMPTS: &[(&str, &str)] = &[
    (
        "nacre_setup",
        "Install Nacre, set service caps in limits.json and agent reads in agent-reads.json, and \
         check mining readiness.",
    ),
    (
        "nacre_check",
        "Check mining readiness and pay, and attempt one service restart if needed.",
    ),
    (
        "nacre_start",
        "Check mining readiness, service state and pay with reads only.",
    ),
    (
        "nacre_archive",
        "Set up a separate archive node beside the miner and check that it verifies from genesis.",
    ),
];

/// The heading and the text of one prompt in the manual.
pub(super) fn section(name: &str) -> Option<(&'static str, String)> {
    let marker = format!("MCP prompt: `{name}`");
    let mut title = None;
    let mut lines = MANUAL.lines();
    while let Some(line) = lines.next() {
        if let Some(heading) = line.strip_prefix("### ") {
            title = Some(heading);
        }
        if line != marker {
            continue;
        }
        let mut block = lines.by_ref().skip_while(|line| line.is_empty());
        if block.next()? != "```text" {
            return None;
        }
        let text: Vec<&str> = block.take_while(|line| *line != "```").collect();
        return Some((title?, text.join("\n")));
    }
    None
}

pub(super) fn list() -> Vec<Prompt> {
    PROMPTS
        .iter()
        .filter_map(|(name, description)| {
            let (title, _) = section(name)?;
            Some(Prompt::new(*name, Some(*description), None).with_title(title))
        })
        .collect()
}

pub(super) fn get(name: &str) -> Option<GetPromptResult> {
    let (_, description) = PROMPTS.iter().find(|(known, _)| *known == name)?;
    let (_, text) = section(name)?;
    Some(
        GetPromptResult::new(vec![PromptMessage::new_text(Role::User, text)])
            .with_description(*description),
    )
}
