//! Local MCP server backed by the scoped local HTTP client.

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use rmcp::{
    RoleServer, ServerHandler, ServiceExt,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ErrorData,
        GetPromptRequestParams, GetPromptResponse, Implementation, ListPromptsResult,
        ListResourcesResult, ListToolsResult, MetaObject, PaginatedRequestParams,
        ReadResourceRequestParams, ReadResourceResponse, ServerCapabilities, ServerConfig, Tool,
    },
    service::RequestContext,
};
use serde_json::{Value as Json, json};

use crate::failure::{Failure, NO_DATA_ROOT, RefusalReason, interface_error_text};

use super::{
    agent_reads::AgentReads,
    auth::decision::Header,
    bindings::Binding,
    cli::{self, apply_node_start_options},
    codec::{OperationCodec, Value, encode_error},
    launcher::{Launcher, approved_for_start},
    manifest::{
        entries::{LOCAL_ENTRIES, LocalEntry, McpLocal},
        schema::{Code, JSON_BYTES, JSON_DEPTH},
    },
    prompts, resources,
    schema::{self, Shape},
};

mod stdio;

type PreparedCall = Result<Call, Code>;

#[derive(Clone)]
struct Decision(String);

#[derive(Clone)]
enum Call {
    Operation { name: &'static str, body: Arc<[u8]> },
    Start(Value),
}

fn node_start() -> (&'static LocalEntry, &'static str, &'static str) {
    LOCAL_ENTRIES
        .iter()
        .find_map(|entry| match entry.mcp {
            McpLocal::Launcher { name, result } => Some((entry, name, result)),
            _ => None,
        })
        .expect("one reserved MCP launcher")
}

fn prepare(name: &str, raw: &[u8]) -> PreparedCall {
    if name == node_start().1 {
        return prepare_start(raw, |name| std::env::var_os(name)).map(Call::Start);
    }
    let (_, row) = Binding::Mcp
        .operations()
        .find(|(spelling, _)| spelling == name)
        .ok_or(Code::NotFound)?;
    let codec = OperationCodec::new(row.name)?;
    let value = codec.decode_request(raw)?;
    if row.requires_human(&value) || row.mcp_disclosure(&value) {
        return Err(Code::HumanActionRequired);
    }
    Ok(Call::Operation {
        name: row.name,
        body: codec.encode_request(&value)?.into(),
    })
}

pub(super) fn prepare_start(
    raw: &[u8],
    env: impl FnMut(&str) -> Option<std::ffi::OsString>,
) -> Result<Value, Code> {
    super::codec::check_size(raw.len())?;
    let shape = Shape::fields(node_start().0.fields)?;
    let input = std::str::from_utf8(raw).map_err(|_| Code::InvalidArgument)?;
    let Value::Object(mut values) = schema::decode(input, &shape)? else {
        return Err(Code::Internal);
    };
    apply_node_start_options(&mut values, env).map_err(|_| Code::InvalidArgument)?;
    Ok(Value::Object(values))
}

fn tool_registry(reads: AgentReads) -> Result<Vec<Tool>, Code> {
    let mut tools = Binding::Mcp.operations().map(|(name, row)| {
        let (_, job) = row.output.schemas();
        let metadata = json!({
            "role": row.role.code(),
            "moneySensitive": row.money_sensitive,
            "approvalRequired": !reads.allows(row),
            "humanGuarded": row.role.human_guarded(),
            "guardError": row.role.human_guarded().then_some(Code::HumanActionRequired.as_str()),
            "job": job.is_some(), "jobResult": job,
            "actionTag": row.tag(), "trainingActionTag": row.training_tag(),
            "disclosureTags": row.disclosure_tags(),
            "errors": Code::ALL,
        });
        tool(name, row.name, Shape::request(row)?.json_object_schema(), Shape::result(row)?, metadata)
    }).collect::<Result<Vec<_>, Code>>()?;

    let (entry, name, result) = node_start();
    let mut input = Shape::fields(entry.fields)?.json_object_schema();
    let properties = input.get_mut("properties").ok_or(Code::Internal)?;
    properties["kind"]["enum"] = json!(cli::NODE_KINDS);
    properties["check"]["enum"] = json!(cli::NODE_CHECKS);
    input.insert(
        "if".into(),
        json!({
            "required": ["kind"], "properties": {"kind": {"enum": cli::NODE_KINDS_WITHOUT_CHECK}},
        }),
    );
    input.insert("then".into(), json!({"not": {"required": ["check"]}}));
    tools.push(tool(
        name.into(),
        "Start a local node with a single-use host approval.",
        input,
        Shape::compile(result)?,
        json!({"role": entry.role.map(|role| role.code()), "authority": entry.authority,
               "moneySensitive": false, "humanGuarded": false, "approvalRequired": true, "job": true,
               "available": true, "errors": Code::ALL}),
    )?);
    Ok(tools)
}

fn tool(
    name: String,
    description: &'static str,
    mut input: rmcp::model::JsonObject,
    result: Shape<'_>,
    metadata: Json,
) -> Result<Tool, Code> {
    input.insert("x-nacre-maxBytes".into(), json!(JSON_BYTES));
    input.insert("x-nacre-maxDepth".into(), json!(JSON_DEPTH));
    let mut output = Shape::response(result)?.json_object_schema();
    output.insert("x-nacre-maxBytes".into(), json!(JSON_BYTES));
    output.insert("x-nacre-maxDepth".into(), json!(JSON_DEPTH));
    let meta = MetaObject(serde_json::Map::from_iter([("nacre".into(), metadata)]));
    Ok(Tool::new(name, description, Arc::new(input))
        .with_raw_output_schema(Arc::new(output))
        .with_meta(meta))
}

struct Mcp {
    launcher: LauncherSetup,
}

struct LauncherSetup {
    data: Option<PathBuf>,
    checked: Mutex<Option<Arc<Launcher>>>,
}

impl LauncherSetup {
    fn get(&self) -> Result<Arc<Launcher>, Failure> {
        let mut checked = self.checked.lock().map_err(|_| Code::Internal)?;
        if let Some(launcher) = checked.as_ref() {
            return Ok(Arc::clone(launcher));
        }
        let launcher = Arc::new(approved_for_start(self.data.as_deref())?);
        // A later start can still retry recovery if the directory is offline.
        let _ = super::launch_job::recover(&launcher);
        *checked = Some(Arc::clone(&launcher));
        Ok(launcher)
    }

    #[cfg(test)]
    fn checked(launcher: Launcher) -> Self {
        Self {
            data: None,
            checked: Mutex::new(Some(Arc::new(launcher))),
        }
    }
}

impl Mcp {
    fn start(&self, fields: &Value, decision: Option<&str>) -> Result<Vec<u8>, ErrorData> {
        match self.launcher.get() {
            Ok(launcher) => super::launch_job::start(&launcher, fields, decision)
                .or_else(|failure| launch_error(&failure)),
            // A launch is a permission the host has not given yet.
            Err(Failure::NoDataRoot) => approval_error(Code::PermissionDenied, NO_DATA_ROOT),
            Err(failure) => launch_error(&failure),
        }
    }

    async fn request(
        &self,
        name: &str,
        body: &[u8],
        human: bool,
        decision: Option<&str>,
    ) -> Result<(Vec<u8>, Option<String>), ErrorData> {
        let launcher = match self.launcher.get() {
            Ok(launcher) => launcher,
            Err(failure) => return Ok((launch_error(&failure)?, None)),
        };
        let codec = match OperationCodec::new(name) {
            Ok(codec) => codec,
            Err(code) => return Ok((envelope(Err(code))?, None)),
        };
        let response = match decision {
            Some(reference) => {
                launcher
                    .request_mcp_with_header(&codec, body, Header::Use(reference))
                    .await
            }
            None => {
                launcher
                    .request(&codec, body, super::grants::Client::Mcp)
                    .await
            }
        };
        let response = match response {
            Ok(response) => response,
            Err(failure) => return Ok((launch_error(&failure)?, None)),
        };
        let companion = if !human {
            None
        } else if let Some(display) = response.mining_display(&codec) {
            let (codec, body) = display.request(None);
            let mut first = None;
            let mut current = None;
            if launcher
                .agent_reads()
                .await
                .is_ok_and(|reads| reads.allows(codec.operation()))
            {
                let page = launcher
                    .request_mcp_with_header(&codec, &body, Header::Unattended)
                    .await;
                if let Some((codec, body)) = display.continuation(&page) {
                    current = Some(
                        launcher
                            .request_mcp_with_header(&codec, &body, Header::Unattended)
                            .await,
                    );
                }
                first = Some(page);
            }
            Some(display.render_summary(first, current))
        } else {
            response.genesis_display(&codec)
        };
        let body = response
            .into_safe_bytes()
            .or_else(|code| super::codec::encode_error(code, None))
            .map_err(|_| internal_error())?;
        Ok((body, companion))
    }
}

/// The remedy for a data root without a host approval. Agents get no path or
/// command, because only the host user can approve a directory.
const ASK_HOST: &str = "Ask the host user to approve the data directory, then retry.";

fn approval_error(code: Code, message: &str) -> Result<Vec<u8>, ErrorData> {
    super::codec::encode_error_with_text(code, None, (message, ASK_HOST))
        .map_err(|_| internal_error())
}

fn launch_error(failure: &Failure) -> Result<Vec<u8>, ErrorData> {
    #[cfg(unix)]
    if matches!(
        failure,
        Failure::DaemonReply { .. } | Failure::ConfigAccess(_)
    ) {
        let (_, code, message, hint) = failure.details();
        return super::codec::encode_error_with_text(code, None, (message, hint))
            .map_err(|_| internal_error());
    }
    match failure {
        Failure::NoDataRoot => return approval_error(Code::Unavailable, NO_DATA_ROOT),
        Failure::DataRootDenied => {
            return approval_error(
                Code::PermissionDenied,
                "The local data directory is not approved.",
            );
        }
        _ => {}
    }
    if let Some(reason) = failure.reason() {
        return super::codec::encode_error_with_text(reason.code(), None, reason.text())
            .map_err(|_| internal_error());
    }
    let code = match failure {
        #[cfg(unix)]
        Failure::ListenerCapacity(_) => failure.details().1,
        Failure::Interface(code) => *code,
        _ => Code::Internal,
    };
    envelope(Err(code))
}

/// Render a locally encoded envelope. Daemon responses are sanitized before
/// reaching this function, including refusals returned during attachment.
pub(super) fn tool_result(body: &[u8]) -> Result<CallToolResult, ErrorData> {
    let structured: Json = serde_json::from_slice(body).map_err(|_| internal_error())?;
    let mut result = if structured["ok"] == true {
        let data = &structured["data"];
        let summary = match (
            data["burn_if_registered"].as_str(),
            data["prepared"].as_str(),
            data["register_by"].as_str(),
        ) {
            (Some(fee), _, register_by) => {
                let mut text = format!(
                    "Registration burns {fee} base units if included. A skip burns zero, and omission earns no refund."
                );
                if let Some(height) = register_by {
                    text.push_str(&format!(" It can register through block {height} only."));
                }
                text
            }
            // The node's automation session signed the prepared core.
            (None, Some(prepared), Some(height)) if data["authority"].is_string() => format!(
                "Prepared commitment {prepared}, signed by the node's automation session. File it with work/commit before block {height} passes."
            ),
            // The prepared core goes to the isolated signer.
            (None, Some(prepared), Some(height)) => format!(
                "Prepared commitment {prepared}. Sign its core with the author's isolated signer, then file it with work/commit before block {height} passes."
            ),
            _ => "Operation completed.".to_owned(),
        };
        CallToolResult::success(vec![ContentBlock::text(summary)])
    } else {
        let error = &structured["error"];
        let code = error["code"]
            .as_str()
            .and_then(Code::parse)
            .ok_or_else(internal_error)?;
        let message = error["message"].as_str().ok_or_else(internal_error)?;
        let hint = error["hint"].as_str().ok_or_else(internal_error)?;
        let show_hint = hint == ASK_HOST
            || RefusalReason::from_hint(code, hint).is_some()
            || matches!(
                code,
                Code::MissingData
                    | Code::Unverified
                    | Code::LimitExceeded
                    | Code::FilingInProgress
                    | Code::FilingUnconfirmed
            );
        let summary = if show_hint && !hint.is_empty() {
            format!("{message}\n{hint}")
        } else {
            message.to_owned()
        };
        CallToolResult::error(vec![ContentBlock::text(summary)])
    };
    result.structured_content = Some(structured);
    Ok(result)
}

impl ServerHandler for Mcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_prompts()
                .enable_resources()
                .build(),
        )
        .with_server_info(Implementation::new("nacre", env!("CARGO_PKG_VERSION")))
    }

    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let reads = match self.launcher.get() {
            Ok(launcher) => launcher.agent_reads().await.unwrap_or_default(),
            Err(_) => AgentReads::default(),
        };
        let tools = tool_registry(reads).map_err(|_| internal_error())?;
        Ok(ListToolsResult::with_all_items(tools))
    }

    async fn call_tool(
        &self,
        _: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let decision = context
            .extensions
            .get::<Decision>()
            .map(|decision| decision.0.as_str());
        let (body, companion) = match context.extensions.get::<PreparedCall>() {
            Some(Ok(Call::Operation { name, body })) => {
                self.request(name, body, true, decision).await?
            }
            Some(Ok(Call::Start(fields))) => (self.start(fields, decision)?, None),
            Some(Err(code)) => (envelope(Err(*code))?, None),
            None => (envelope(Err(Code::Internal))?, None),
        };
        let mut result = tool_result(&body)?;
        if let Some(companion) = companion.filter(|text| !text.is_empty()) {
            result.content.push(ContentBlock::text(companion));
        }
        Ok(result.into())
    }

    async fn list_prompts(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, ErrorData> {
        Ok(ListPromptsResult::with_all_items(prompts::list()))
    }

    /// The prompts are text for the agent. Nothing here reaches the daemon.
    async fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        _: RequestContext<RoleServer>,
    ) -> Result<GetPromptResponse, ErrorData> {
        if request
            .arguments
            .as_ref()
            .is_some_and(|arguments| !arguments.is_empty())
        {
            return Err(ErrorData::invalid_params(
                interface_error_text(Code::InvalidArgument).0,
                None,
            ));
        }
        prompts::get(&request.name)
            .map(Into::into)
            .ok_or_else(|| ErrorData::invalid_params(interface_error_text(Code::NotFound).0, None))
    }

    async fn list_resources(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, ErrorData> {
        Ok(ListResourcesResult::with_all_items(resources::list()))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, ErrorData> {
        let entry = resources::find(&request.uri).ok_or_else(|| {
            ErrorData::resource_not_found(interface_error_text(Code::NotFound).0, None)
        })?;
        let content = match entry.manual {
            Some(text) => text.to_owned(),
            None => {
                let (body, _) = self.request("node/status", b"{}", false, None).await?;
                String::from_utf8(body).map_err(|_| internal_error())?
            }
        };
        Ok(entry.read(content).into())
    }
}

fn envelope(result: Result<Vec<u8>, Code>) -> Result<Vec<u8>, ErrorData> {
    result
        .or_else(|code| encode_error(code, None))
        .map_err(|_| internal_error())
}

fn internal_error() -> ErrorData {
    ErrorData::internal_error(interface_error_text(Code::Internal).0, None)
}

pub(crate) fn run(data: Option<&Path>) -> Result<(), Failure> {
    let launcher = {
        #[cfg(unix)]
        rustix::process::umask(rustix::fs::Mode::RWXG | rustix::fs::Mode::RWXO);
        let setup = LauncherSetup {
            data: data.map(Path::to_path_buf),
            checked: Mutex::new(None),
        };
        let _ = setup.get();
        setup
    };
    let server = Mcp { launcher };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|error| Failure::required_io(error, Code::Unavailable))?;
    runtime.block_on(async {
        let transport = stdio::Stdio::new(tokio::io::stdin(), tokio::io::stdout());
        server
            .serve(transport)
            .await
            .map_err(|_| Failure::Interface(Code::InvalidArgument))?
            .waiting()
            .await
            .map_err(|_| Failure::Interface(Code::Internal))?;
        Ok(())
    })
}

#[cfg(test)]
mod tests;

#[cfg(all(test, unix))]
pub(super) async fn list_once(launcher: Launcher) -> Json {
    let server = Mcp {
        launcher: LauncherSetup::checked(launcher),
    };
    let mut session = tests::Session::start(server).await;
    let result = session.request("tools/list", json!({})).await;
    session.close().await;
    result
}

/// One MCP stdio session against the bound daemon: call `name` once and
/// return the tool result, including its structured envelope.
#[cfg(all(test, unix))]
pub(super) async fn call_once(
    launcher: Launcher,
    name: &str,
    arguments: serde_json::Value,
) -> serde_json::Value {
    call_tools(launcher, [(name, arguments)])
        .await
        .pop()
        .unwrap()
}

#[cfg(all(test, unix))]
pub(super) async fn call_tools<'a>(
    launcher: Launcher,
    calls: impl IntoIterator<Item = (&'a str, Json)>,
) -> Vec<Json> {
    let server = Mcp {
        launcher: LauncherSetup::checked(launcher),
    };
    let mut session = tests::Session::start(server).await;
    let mut replies = Vec::new();
    for (name, arguments) in calls {
        replies.push(session.tool(name, arguments).await);
    }
    session.close().await;
    replies
}

/// `call_once` after the person approved exactly this request on the host
/// console, as `nacre approval approve --client mcp` does once they type yes.
/// MCP calls outside the read allowlist need that one-use decision (spec 16,
/// Admission and launch). The launcher takes four streams: the review's
/// attachment and request, then the call's. The reply of a request that the
/// review itself refuses comes back as the call's envelope.
#[cfg(all(test, unix))]
pub(super) async fn call_approved(
    launcher: Launcher,
    name: &str,
    arguments: serde_json::Value,
) -> serde_json::Value {
    let (_, row) = Binding::Mcp
        .operations()
        .find(|(spelling, _)| spelling == name)
        .unwrap_or_else(|| panic!("no MCP tool {name}"));
    let codec = OperationCodec::new(row.name).unwrap();
    let input = codec
        .decode_request(arguments.to_string().as_bytes())
        .unwrap();
    let body = codec.encode_request(&input).unwrap();
    let review = match launcher
        .review(&codec, &body, super::grants::Client::Mcp)
        .await
    {
        Ok(review) => review,
        Err(failure) => {
            let body = launch_error(&failure).unwrap();
            let envelope: serde_json::Value = serde_json::from_slice(&body).unwrap();
            return json!({"structuredContent": envelope, "isError": true});
        }
    };
    let now = super::auth::unix_ms().unwrap();
    let decision = super::auth::decision::issue(
        launcher.config(),
        review.binding().unwrap(),
        super::auth::decision::expires(now).unwrap(),
        super::auth::unix_ms,
    )
    .unwrap();
    let server = Mcp {
        launcher: LauncherSetup::checked(launcher),
    };
    let mut session = tests::Session::start(server).await;
    let result = session.tool_decided(name, arguments, &decision).await;
    session.close().await;
    result
}
