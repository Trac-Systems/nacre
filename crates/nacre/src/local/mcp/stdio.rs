//! Check the raw tool arguments before passing a request to rmcp.

use std::{future::Future, io, pin::Pin};

use rmcp::{
    RoleServer,
    model::{
        CallToolRequest, CallToolRequestParams, ClientJsonRpcMessage, ClientRequest, ErrorData,
        JsonRpcMessage, RequestId, ServerJsonRpcMessage,
    },
    transport::{Transport, async_rw::AsyncRwTransport},
};
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, BufReader, Empty};

use super::{Decision, PreparedCall, prepare};
use crate::local::manifest::schema::{Code, JSON_BYTES};

// Leave room for rmcp framing around a maximum-sized Nacre operation.
const MAX_LINE_BYTES: usize = JSON_BYTES + 16 * 1024;
type PendingWrite = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;
type FrameError = (ErrorData, Option<RequestId>);

pub(super) struct Stdio<R, W: AsyncWrite> {
    input: BufReader<R>,
    output: AsyncRwTransport<RoleServer, Empty, W>,
    line: Vec<u8>,
    oversized: bool,
    pending_error: Option<PendingWrite>,
}

impl<R, W> Stdio<R, W>
where
    R: AsyncRead + Send + Unpin,
    W: AsyncWrite + Send + Unpin + 'static,
{
    pub(super) fn new(input: R, output: W) -> Self {
        Self {
            input: BufReader::new(input),
            output: AsyncRwTransport::new(tokio::io::empty(), output),
            line: Vec::new(),
            oversized: false,
            pending_error: None,
        }
    }

    async fn read_frame(&mut self) -> io::Result<bool> {
        loop {
            let buffer = self.input.fill_buf().await?;
            if buffer.is_empty() {
                return Ok(false);
            }
            let end = buffer.iter().position(|byte| *byte == b'\n');
            let length = end.map_or(buffer.len(), |index| index + 1);
            // Keep partial frames on the transport across cancelled reads.
            self.oversized |= self.line.len() + length > MAX_LINE_BYTES;
            if !self.oversized {
                self.line.extend_from_slice(&buffer[..length]);
            }
            self.input.consume(length);
            if end.is_some() {
                return Ok(true);
            }
        }
    }
}

impl<R, W> Transport<RoleServer> for Stdio<R, W>
where
    R: AsyncRead + Send + Unpin,
    W: AsyncWrite + Send + Unpin + 'static,
{
    type Error = io::Error;

    fn send(
        &mut self,
        message: ServerJsonRpcMessage,
    ) -> impl Future<Output = io::Result<()>> + Send + 'static {
        self.output.send(message)
    }

    async fn receive(&mut self) -> Option<ClientJsonRpcMessage> {
        loop {
            if let Some(write) = self.pending_error.as_mut() {
                write.await.ok()?;
                self.pending_error = None;
            }
            if !self.read_frame().await.ok()? {
                return None;
            }
            let message = if self.oversized {
                self.oversized = false;
                Err((
                    ErrorData::invalid_request("MCP frame is too large.", None),
                    None,
                ))
            } else {
                decode_frame(&self.line)
            };
            self.line.clear();
            match message {
                Ok(message) => return Some(message),
                Err((error, id)) => {
                    let reply = JsonRpcMessage::error(error, id);
                    self.pending_error = Some(Box::pin(self.output.send(reply)));
                }
            }
        }
    }

    async fn close(&mut self) -> io::Result<()> {
        self.output.close().await
    }
}

// Borrow the raw params instead of materializing their values. Serde rejects
// duplicate envelope and params fields, including escaped spellings.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame<'a> {
    jsonrpc: String,
    id: Option<RequestId>,
    method: Option<String>,
    #[serde(borrow)]
    params: Option<&'a RawValue>,
    #[serde(borrow, default, deserialize_with = "present_raw")]
    result: Option<&'a RawValue>,
    #[serde(borrow, default, deserialize_with = "present_raw")]
    error: Option<&'a RawValue>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Call<'a> {
    name: String,
    #[serde(borrow, default, deserialize_with = "present_raw")]
    arguments: Option<&'a RawValue>,
    #[serde(rename = "_meta")]
    meta: Option<&'a RawValue>,
}

#[derive(Deserialize)]
struct ApprovalMeta<'a> {
    #[serde(
        rename = "nacre/decision",
        borrow,
        default,
        deserialize_with = "present_raw"
    )]
    decision: Option<&'a RawValue>,
}

fn decision(raw: &RawValue) -> Result<Option<Decision>, Code> {
    let meta: ApprovalMeta<'_> =
        serde_json::from_str(raw.get()).map_err(|_| Code::InvalidArgument)?;
    meta.decision
        .map(|raw| {
            let id: String = serde_json::from_str(raw.get()).map_err(|_| Code::InvalidArgument)?;
            crate::local::auth::decision::id(&id)?;
            Ok(Decision(id))
        })
        .transpose()
}

fn present_raw<'de, D: Deserializer<'de>>(de: D) -> Result<Option<&'de RawValue>, D::Error> {
    <&RawValue>::deserialize(de).map(Some)
}

fn decode_frame(raw: &[u8]) -> Result<ClientJsonRpcMessage, FrameError> {
    fn invalid(id: Option<RequestId>) -> FrameError {
        (ErrorData::invalid_request("Invalid MCP request.", None), id)
    }

    let frame: Frame<'_> = serde_json::from_slice(raw).map_err(|_| invalid(None))?;
    if frame.method.as_deref() != Some("tools/call") {
        return serde_json::from_slice(raw).map_err(|_| invalid(frame.id));
    }
    if frame.jsonrpc != "2.0" || frame.result.is_some() || frame.error.is_some() {
        return Err(invalid(frame.id));
    }
    let id = frame.id.ok_or_else(|| invalid(None))?;
    let (params, prepared, approval) = match frame
        .params
        .and_then(|raw| serde_json::from_str::<Call<'_>>(raw.get()).ok())
    {
        Some(call) => {
            let prepared = prepare(
                &call.name,
                call.arguments.map_or(b"{}", |raw| raw.get().as_bytes()),
            );
            let mut params = CallToolRequestParams::new(call.name);
            let approval = call.meta.map(decision).transpose();
            let (prepared, approval) = match approval {
                Ok(approval) => (prepared, approval.flatten()),
                Err(code) => (Err(code), None),
            };
            if let Some(raw) = call.meta {
                params.meta =
                    Some(serde_json::from_str(raw.get()).map_err(|_| invalid(Some(id.clone())))?);
            }
            (params, prepared, approval)
        }
        None => (
            CallToolRequestParams::default(),
            Err(Code::InvalidArgument),
            None,
        ),
    };
    let mut request = CallToolRequest::new(params);
    request.extensions.insert::<PreparedCall>(prepared);
    if let Some(approval) = approval {
        request.extensions.insert(approval);
    }
    Ok(JsonRpcMessage::request(
        ClientRequest::CallToolRequest(request),
        id,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn line_limit_includes_newline_and_drains_an_oversized_frame() {
        const LIMIT: usize = 16_777_216 + 16_384;
        let mut input = Vec::new();
        for (frame, length) in [
            (br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#, LIMIT),
            (br#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#, LIMIT + 1),
            (br#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#, LIMIT - 1),
        ] {
            let end = input.len() + length;
            input.extend_from_slice(frame);
            input.resize(end - 1, b' ');
            input.push(b'\n');
        }
        let (output, client) = tokio::io::duplex(1024);
        let mut wire = Stdio::new(input.as_slice(), output);
        assert_eq!(
            serde_json::to_value(wire.receive().await.unwrap()).unwrap()["id"],
            1
        );
        assert_eq!(
            serde_json::to_value(wire.receive().await.unwrap()).unwrap()["id"],
            3
        );
        let mut line = String::new();
        BufReader::new(client).read_line(&mut line).await.unwrap();
        let reply: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["error"]["code"], -32600);
        assert_eq!(reply["error"]["message"], "MCP frame is too large.");
        assert!(wire.receive().await.is_none());
    }

    #[tokio::test]
    async fn partial_utf8_and_crlf_are_read_as_bytes() {
        let (writer, reader) = tokio::io::duplex(1);
        let mut wire = Stdio::new(reader, tokio::io::sink());
        let write = async move {
            let mut writer = writer;
            writer
                .write_all(
                    "{\"jsonrpc\":\"2.0\",\"id\":\"café 🌐\",\"method\":\"ping\"}\r\n".as_bytes(),
                )
                .await
                .unwrap();
        };
        let ((), frame) = tokio::join!(write, wire.receive());
        assert_eq!(
            serde_json::to_value(frame.unwrap()).unwrap()["id"],
            "café 🌐"
        );
        assert!(wire.receive().await.is_none());
    }

    #[tokio::test]
    async fn rejects_a_utf8_bom_and_ignores_an_unterminated_frame_at_eof() {
        use tokio::io::AsyncReadExt;

        let input = b"\xef\xbb\xbf{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n\
                      {\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n\
                      {\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"ping\"}";
        let (output, mut client) = tokio::io::duplex(1024);
        let mut wire = Stdio::new(input.as_slice(), output);
        assert_eq!(
            serde_json::to_value(wire.receive().await.unwrap()).unwrap()["id"],
            2
        );
        assert!(wire.receive().await.is_none());
        wire.close().await.unwrap();
        drop(wire);
        let mut bytes = Vec::new();
        client.read_to_end(&mut bytes).await.unwrap();
        let reply: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(reply["error"]["code"], -32600);
        assert_eq!(reply["error"]["message"], "Invalid MCP request.");
        assert!(reply["id"].is_null());
    }
}
