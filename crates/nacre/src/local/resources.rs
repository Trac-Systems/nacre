//! Fixed MCP resource URIs and their embedded operator documentation.

use rmcp::model::{ReadResourceResult, Resource, ResourceContents};

use super::manifest::entries::MCP_RESOURCES;

pub(super) struct Entry {
    uri: &'static str,
    name: &'static str,
    mime: &'static str,
    pub(super) manual: Option<&'static str>,
}

const ENTRIES: &[Entry] = &[
    Entry {
        uri: MCP_RESOURCES[0],
        name: "Nacre manual",
        mime: "text/markdown",
        manual: Some(include_str!("../../../../docs/manual.md")),
    },
    Entry {
        uri: MCP_RESOURCES[1],
        name: "Nacre contributor manual",
        mime: "text/markdown",
        manual: Some(include_str!("../../../../docs/contributor-manual.md")),
    },
    Entry {
        uri: MCP_RESOURCES[2],
        name: "Local node status",
        mime: "application/json",
        manual: None,
    },
];

pub(super) fn list() -> Vec<Resource> {
    ENTRIES
        .iter()
        .map(|entry| Resource::new(entry.uri, entry.name).with_mime_type(entry.mime))
        .collect()
}

pub(super) fn find(uri: &str) -> Option<&'static Entry> {
    ENTRIES.iter().find(|entry| entry.uri == uri)
}

impl Entry {
    pub(super) fn read(&self, text: String) -> ReadResourceResult {
        ReadResourceResult::new(vec![
            ResourceContents::text(text, self.uri).with_mime_type(self.mime),
        ])
    }
}
